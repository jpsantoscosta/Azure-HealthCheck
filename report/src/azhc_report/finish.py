"""Has Microsoft Word fill in the contents list and page numbers of a finished report, and save a PDF of it."""
import ctypes
import io
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from docx import Document
from docx.document import Document as WordDocument
from lxml import etree

from .brand import HC_APPENDIX, HC_HEADING
from .clean import P, TBL, clean_saved, q
from .draft import save
from .model import InputError
from .render import to_bytes

SCRIPT = Path(__file__).with_name("finish.ps1")
LIMIT = 80  # seconds for Word
STOP_LIMIT = 30  # seconds to stop a Word that took too long
DONE, WORD_OPEN, NO_WORD = "done", "skipped: Word is open", "skipped: Word is not installed"
_RESULTS = {0: DONE, 3: WORD_OPEN, 4: NO_WORD}  # exit codes of the script. Any other one is a failure.


class _Failed(Exception):
    """Why Word did not finish the report."""


def finish(docx: Path, pdf: Path | None) -> str:
    """Word works on a copy. The report is replaced when the result has been checked, and the PDF comes
    after it. Returns DONE, WORD_OPEN or NO_WORD. After an error the report is as it was."""
    if sys.platform != "win32":
        return NO_WORD
    folder = ""
    try:
        original = docx.read_bytes()
        with tempfile.TemporaryDirectory(prefix="azhc-", ignore_cleanup_errors=True) as folder:
            copy, copy_pdf = Path(folder, "report.docx"), Path(folder, "report.pdf") if pdf else None
            copy.write_bytes(_without_update_mark(original))
            result = _run_word(copy, copy_pdf, Path(folder, "word.txt"))
            if result != DONE:
                return result
            content, author = _checked(copy, original)
            pdf_content = _clean_pdf(copy_pdf.read_bytes(), author) if pdf else b""
        if docx.read_bytes() != original:
            raise _Failed("The report was changed while Word was working on a copy.")
        save(content, docx)
    except (_Failed, InputError, OSError) as e:
        why = f"{e.strerror}." if isinstance(e, OSError) else e
        left = f" A copy of the report is still in {folder}. Delete it." if folder and os.path.exists(folder) else ""
        raise InputError(f"The report is written, but Word did not finish it. {why} The contents list is filled in when "
                         f"you open the report in Word.{' No PDF was made.' if pdf else ''}{left}") from e
    if pdf:
        try:
            save(pdf_content, pdf)
        except InputError as e:
            raise InputError(f"The report is finished, but no PDF was made. {e}") from e
    return DONE


def run_script(arguments: list[str], limit: float) -> tuple[int, str]:
    """Runs finish.ps1 and returns its exit code and what it says. The arguments go one by one, never
    as a command line made of text."""
    system = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(system, len(system))
    shell = Path(system.value, "WindowsPowerShell", "v1.0", "powershell.exe")
    # The module path of PowerShell 7 makes Windows PowerShell load modules that it cannot use.
    environment = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    done = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT), *arguments],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=limit, env=environment,
        creationflags=subprocess.CREATE_NO_WINDOW)
    return done.returncode, " ".join((done.stdout or done.stderr).decode("utf-8", "replace").split())


def _run_word(copy: Path, pdf: Path | None, state: Path) -> str:
    try:
        code, said = run_script(["-Docx", str(copy), "-State", str(state), *(["-Pdf", str(pdf)] if pdf else [])], LIMIT)
    except subprocess.TimeoutExpired as e:
        raise _Failed(f"Word took longer than {LIMIT} seconds.{_stop_word(state)}") from e
    except BaseException:  # such as Ctrl+C
        _stop_word(state)
        raise
    if code not in _RESULTS:
        left = " A Word process may still be running." if code == 6 else ""
        raise _Failed(f"Word said: {said.rstrip('.') or f'exit code {code}'}.{left}")
    return _RESULTS[code]


def _stop_word(state: Path) -> str:
    """Stops the Word that this step started, and no other. Returns what to tell the user when it could not."""
    try:
        code, said = run_script(["-Stop", "-State", str(state)], STOP_LIMIT)
    except (OSError, subprocess.TimeoutExpired):
        code, said = 6, "it could not be stopped"
    return f" A Word process may still be running: {said.rstrip('.')}." if code else ""


def _without_update_mark(data: bytes) -> bytes:
    """With the mark, Word would ask a question that nobody sees."""
    doc = Document(io.BytesIO(data))
    for mark in doc.settings.element.findall(q("w:updateFields")):
        mark.getparent().remove(mark)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ---------- what Word saved

def _checked(path: Path, original: bytes) -> tuple[bytes, str]:
    """What Word saved, with the properties of the report from before, and the name of its author."""
    old = Document(io.BytesIO(original))
    try:
        new = Document(io.BytesIO(clean_saved(path)))
        same = _outline(new) == _outline(old)
    except (InputError, KeyError, ValueError, etree.XMLSyntaxError) as e:
        raise _Failed("The file that Word saved cannot be read.") from e
    if not same:
        raise _Failed("The file that Word saved does not have the same tables and headings.")
    before, after = old.core_properties, new.core_properties
    after.author, after.created = before.author, before.created
    return to_bytes(new, before.created.date()), before.author


def _outline(doc: WordDocument) -> tuple:
    """The number of tables, and of headings of each kind."""
    names = {s.style_id: s.name for s in doc.styles}
    used = Counter(names.get(p.style) for p in doc.element.body.iter(P))
    return (sum(1 for _ in doc.element.body.iter(TBL)),
            {name: n for name, n in used.items() if name in (HC_HEADING, HC_APPENDIX) or str(name).startswith("Heading ")})


def _clean_pdf(data: bytes, author: str) -> bytes:
    """Word writes its own name and version and the time into a PDF, in two places. Only the author stays.
    Everything keeps its length, because a PDF finds its parts by their position."""
    numbers = re.findall(rb"/Info (\d+) 0 R", data)
    info = numbers and re.search(rb"(?<=[\r\n])%s 0 obj\r?\n<<(.*?)>>\r?\nendobj" % numbers[-1], data, re.S)
    packets = list(re.finditer(rb"<\?xpacket begin=.*?<\?xpacket end=\"w\"\?>", data, re.S))
    if not data.startswith(b"%PDF-") or not data.rstrip().endswith(b"%%EOF") or not info or len(packets) != 1:
        raise _Failed("The PDF that Word saved is not of the kind that the builder knows.")
    text = b"\xfe\xff" + author.encode("utf-16-be")
    for special, code in ((b"\\", b"\\\\"), (b"(", b"\\("), (b")", b"\\)"), (b"\r", b"\\r"), (b"\n", b"\\n")):
        text = text.replace(special, code)
    packet = ('<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
              '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
              f'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator><rdf:Seq><rdf:li>{escape(author)}</rdf:li></rdf:Seq>'
              '</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>').encode()
    end = b'<?xpacket end="w"?>'
    for (start, stop), new, last in ((info.span(1), b"/Author(" + text + b")", b""), (packets[0].span(), packet, end)):
        room = stop - start - len(new) - len(last)
        if room < 0:
            raise _Failed("The PDF that Word saved has no room for the author's name.")
        data = data[:start] + new + b" " * room + last + data[stop:]
    return data
