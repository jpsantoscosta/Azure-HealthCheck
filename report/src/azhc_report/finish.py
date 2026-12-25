"""Has Microsoft Word fill in the contents list and page numbers of a finished report, and save a PDF of it."""
import ctypes
import io
import os
import re
import subprocess
import sys
import tempfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple
from xml.sax.saxutils import escape

from docx import Document
from docx.document import Document as WordDocument
from lxml import etree

from .brand import HC_APPENDIX, HC_HEADING
from .clean import P, PPR, T, TBL, TC, TR, VAL, clean_saved, local, q
from .draft import save
from .model import InputError
from .render import to_bytes
from .word import FIELD_PLACEHOLDER

SCRIPT = Path(__file__).with_name("finish.ps1")
LIMIT = 80  # seconds for the contents list
PDF_LIMIT = 180  # seconds for the PDF. Windows can take a minute to find its printers first.
STOP_LIMIT = 30  # seconds to stop a Word that took too long
DONE, WORD_OPEN, NO_WORD = "done", "skipped: Word is open", "skipped: Word is not installed"
_RESULTS = {0: DONE, 3: WORD_OPEN, 4: NO_WORD}  # exit codes of the script
_WORD_FAILED, _WORD_LEFT = 5, 6


class _Failed(Exception):
    """Why Word did not finish its work."""


def finish(docx: Path) -> str:
    """Has Word fill in the contents list and page numbers. Word works on a copy, which replaces the report
    when it has been checked. Returns DONE, WORD_OPEN or NO_WORD. After an error the report is as it was."""
    def work(original: bytes, copy: Path) -> tuple:
        copy.write_bytes(_without_update_mark(original))
        result = _run_word(copy, None, LIMIT)
        return result, _checked(copy, original) if result == DONE else b""
    return _on_a_copy(docx, docx, work, "The report is written, but its contents list is not filled in.",
                      " Word fills it in when you open the report and answer Yes.")


def make_pdf(docx: Path, pdf: Path) -> str:
    """Has Word save a PDF of the finished report. The report itself is not changed. Returns as finish does."""
    def work(original: bytes, copy: Path) -> tuple:
        copy.write_bytes(original)
        made = copy.with_suffix(".pdf")
        result = _run_word(copy, made, PDF_LIMIT)
        author = Document(io.BytesIO(original)).core_properties.author
        return result, _clean_pdf(made.read_bytes(), author) if result == DONE else b""
    return _on_a_copy(docx, pdf, work, "The contents list is filled in, but no PDF was made.", "")


def _on_a_copy(docx: Path, target: Path, work: Callable, failure: str, advice: str) -> str:
    if sys.platform != "win32":
        return NO_WORD
    folder = ""
    try:
        original = docx.read_bytes()
        with tempfile.TemporaryDirectory(prefix="azhc-", ignore_cleanup_errors=True) as folder:
            result, content = work(original, Path(folder, "report.docx"))
        if result == DONE:
            if docx.read_bytes() != original:
                raise _Failed("The report was changed while Word was working on a copy.")
            save(content, target)
        return result
    except (_Failed, InputError, OSError) as e:
        why = f"{e.strerror}." if isinstance(e, OSError) else e
        if not docx.exists():
            failure, advice = f"{docx}: this report was moved or deleted while Word was working on a copy.", " Run build again."
        left = f" A copy of the report is still in {folder}. Delete it." if folder and os.path.exists(folder) else ""
        raise InputError(f"{failure} {why}{advice}{left}") from e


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
    if done.returncode in (*_RESULTS, _WORD_FAILED, _WORD_LEFT):
        said = done.stdout.decode("utf-8", "replace")
    else:  # PowerShell itself speaks, in the letters of the console, and adds where in the script it stopped
        said = re.split(r"\s+\+ CategoryInfo|\s+At \S[^\n]*:\d+ char:\d+", (done.stderr or done.stdout).decode("oem", "replace"))[0]
    return done.returncode, " ".join(said.split())


def _run_word(copy: Path, pdf: Path | None, limit: int) -> str:
    state = copy.with_name("word.txt")
    try:
        code, said = run_script(["-Docx", str(copy), "-State", str(state), *(["-Pdf", str(pdf)] if pdf else [])], limit)
    except subprocess.TimeoutExpired as e:
        raise _Failed(f"Word took longer than {limit} seconds.{_stop_word(state)}") from e
    except KeyboardInterrupt as e:
        raise _Failed(f"You stopped it with Ctrl+C.{_stop_word(state)}") from e
    if code in _RESULTS:
        if said:
            print(f"Note: {said}")
        return _RESULTS[code]
    said = said.rstrip(".")
    if code == _WORD_LEFT:
        raise _Failed(_left(said))
    if code == _WORD_FAILED:
        raise _Failed(f"Word said: {said}.")
    raise _Failed(f"Windows did not let the script run: {said or f'exit code {code}'}. Use --no-word to build without it.")


def _stop_word(state: Path) -> str:
    """Stops the Word that this step started, and no other. Returns what to tell the user when it could not."""
    try:
        code, said = run_script(["-Stop", "-State", str(state)], STOP_LIMIT)
    except (OSError, subprocess.TimeoutExpired):
        code, said = _WORD_LEFT, "it could not be stopped"
    except KeyboardInterrupt:
        code, said = _WORD_LEFT, "you pressed Ctrl+C while it was being stopped"
    return f" {_left(said.rstrip('.'))}" if code else ""


def _left(why: str) -> str:
    return f"A Word process may still be running, look for it in Task Manager: {why}."


def _without_update_mark(data: bytes) -> bytes:
    """With the mark, Word would ask a question that nobody sees."""
    doc = Document(io.BytesIO(data))
    for mark in doc.settings.element.findall(q("w:updateFields")):
        mark.getparent().remove(mark)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ---------- what Word saved

def _checked(path: Path, original: bytes) -> bytes:
    """What Word saved, with the properties of the report from before. Its text must be the same, and its
    contents list must have every heading."""
    old = Document(io.BytesIO(original))
    try:
        new = Document(io.BytesIO(clean_saved(path)))
        before, after = _read(old), _read(new)
    except (InputError, KeyError, ValueError, etree.XMLSyntaxError) as e:
        raise _Failed("The file that Word saved cannot be read.") from e
    if (before.text, before.around) != (after.text, after.around):
        raise _Failed("The file that Word saved does not have the same text and tables.")
    if not _has_every_heading(before.headings, _our_contents(before.lists, after.lists)):
        raise _Failed("The contents list that Word made does not have a page for every heading.")
    new.core_properties.author, new.core_properties.created = old.core_properties.author, old.core_properties.created
    return to_bytes(new, old.core_properties.created.date())


class _Text(NamedTuple):
    text: list  # the tables, rows, cells and paragraphs with text of the body, in their order
    around: set  # the paragraphs of headers, footers and notes
    headings: list[str]  # those that belong in the contents list
    lists: list["_Field"]  # the contents lists: ours and those of the company's template


def _read(doc: WordDocument) -> _Text:
    """The text outside fields: Word works those out again. The text of a link is part of the text."""
    names = {s.style_id: s.name for s in doc.styles}
    text, lists = _walk(doc.element.body, names)
    around = set()
    for rel in doc.part.rels.values():
        if not rel.is_external and rel.reltype.endswith(("/header", "/footer", "/footnotes", "/endnotes")):
            around |= {line for _, line in _walk(etree.fromstring(rel.target_part.blob), names)[0]}
    headings = []
    for p in doc.element.body.iterchildren(P):
        # Word leaves hidden text out of the contents list, and what a field shows can change.
        if names.get(p.style) in ("Heading 1", "Heading 2", HC_APPENDIX) and not list(p.iter(*_CHANGING)):
            headings.append("".join(_letters(t) for t in p.iter(T, _HYPHEN)))
    return _Text(text, around, headings, lists)


_HYPHEN = q("w:noBreakHyphen")
_CHANGING = (q("w:fldChar"), q("w:fldSimple"), q("w:vanish"))


def _letters(node) -> str:
    """The text of a node, the same for every way in which Word can write it."""
    if node.tag == _HYPHEN:
        return "-"
    text = (node.text or "").replace("\u2011", "-")
    return text if node.get(_SPACE) == "preserve" else text.strip(" \t\r\n")  # Word drops these spaces too


_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


class _Field:
    def __init__(self, code: str = ""):
        self.code = code
        self.lines = {}  # the text of a contents list, by paragraph

    def is_a(self, kind: str) -> bool:
        return self.code.upper().split()[:1] == [kind]


def _walk(root, names: dict) -> tuple[list, list[_Field]]:
    """The text outside fields as (what it is, text), and the contents lists."""
    found, lists, fields, line = [], [], [], None
    simple = {e for field in root.iter(q("w:fldSimple")) if not _Field(field.get(q("w:instr"), "")).is_a("HYPERLINK")
              for e in field.iter(T, _HYPHEN)}
    for e in root.iter():
        if e.tag in (TBL, TR, TC):
            found.append([local(e), ""])
        elif e.tag == P:
            style = e.find(f"{PPR}/{q('w:pStyle')}")
            name = names.get(style.get(VAL)) if style is not None else ""
            line = [""]
            heading = name in (HC_HEADING, HC_APPENDIX) or str(name).startswith("Heading ")
            found.append([name if heading else "text", line])
        elif e.tag == q("w:fldChar"):
            kind = e.get(q("w:fldCharType"))
            if kind == "begin":
                fields.append(_Field())
            elif kind == "end" and fields:
                ended = fields.pop()
                if ended.is_a("TOC"):
                    lists.append(ended)
        elif e.tag == q("w:fldSimple"):  # Word can make this a field of the other kind
            simple_field = _Field(e.get(q("w:instr"), ""))
            if simple_field.is_a("TOC"):
                lists.append(simple_field)
        elif e.tag == q("w:instrText") and fields:
            fields[-1].code += e.text or ""
        elif e.tag in (T, _HYPHEN) and line is not None:
            contents = next((f for f in fields if f.is_a("TOC")), None)
            if contents:
                contents.lines[id(line)] = contents.lines.get(id(line), "") + _letters(e)
            elif e not in simple and all(f.is_a("HYPERLINK") for f in fields):
                line[0] += _letters(e)
    text = [(kind, " ".join("".join(line).split())) for kind, line in found]
    return [(kind, line) for kind, line in text if line or kind in ("tbl", "tr", "tc")], lists


def _our_contents(before: list[_Field], after: list[_Field]) -> list[str]:
    """The lines that Word made for our own contents list. A company's template can have lists of its own, also
    with the same code, so ours is the one in the same place among those with its code."""
    ours = next((f for f in before if FIELD_PLACEHOLDER in "".join(f.lines.values())), None)
    if not ours:
        return []
    place = [f for f in before if f.code.split() == ours.code.split()].index(ours)
    same = [f for f in after if f.code.split() == ours.code.split()]
    return list(same[place].lines.values()) if place < len(same) else []


# The forms that Word has for page numbers, such as 12, iv, b or - 3 -, also with the number of a chapter: A-3
_PAGE = r"(?:-\d+-|(?:\w{1,4}[-.:\u2013\u2014])?(?:\d+|[ivxlcdm]+|[a-z]{1,2}))"


def _has_every_heading(headings: list[str], contents: list[str]) -> bool:
    lines = ["".join(line.split()) for line in contents]
    headings = {"".join(h.split()) for h in headings} - {""}
    if any("Error!" in line for line in lines) and not any("Error!" in h for h in headings):
        return False
    return bool(lines) and "".join(FIELD_PLACEHOLDER.split()) not in lines and all(
        any(re.fullmatch(f".*{re.escape(h)}{_PAGE}", line, re.I) for line in lines) for h in headings)


# ---------- the PDF

def _clean_pdf(data: bytes, author: str) -> bytes:
    """Word writes its own name and version and the time into a PDF, in two places. Only the author stays.
    Everything keeps its length, because a PDF finds its parts by their position."""
    numbers = set(re.findall(rb"/Info (\d+) 0 R", data))
    info = len(numbers) == 1 and re.search(rb"(?<=[\r\n])%s 0 obj\r?\n<<(.*?)>>\r?\nendobj" % min(numbers), data, re.S)
    packets = list(re.finditer(rb"<\?xpacket begin=.*?<\?xpacket end=\"w\"\?>", data, re.S))
    if not info or len(packets) != 1:
        raise _Failed(_UNKNOWN_PDF)
    objects = _objects(data)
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
    if _objects(data) != objects:
        raise _Failed("The PDF was damaged when its properties were taken out.")
    return data


_UNKNOWN_PDF = "The PDF that Word saved is not of the kind that the builder knows."


def _objects(data: bytes) -> dict[int, int]:
    """The position of every object, from the tables at the end of the PDF. Fails when one is not there."""
    found, seen = {}, set()
    try:
        if not data.startswith(b"%PDF-"):
            raise ValueError
        tables = [int(re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", data)[1])]
        while tables:
            at = tables.pop()
            if at in seen:
                continue
            seen.add(at)
            if data.startswith(b"xref", at):
                end = data.index(b"trailer", at)
                rows, head = _table(data[at + 4:end].split()), data[end:data.index(b"startxref", end)]
            else:
                start = re.compile(rb"\d+ 0 obj\s*<<(.*?)>>\s*stream\r?\n", re.S).match(data, at)
                head = start[1]
                rows = _stream(head, data[start.end():start.end() + int(re.search(rb"/Length (\d+)", head)[1])])
            for number, place in rows:
                found.setdefault(number, place)
            tables += [int(n) for n in re.findall(rb"/(?:Prev|XRefStm) (\d+)", head)]
        if not found or any(not re.compile(rb"%d 0 obj\b" % n).match(data, place) for n, place in found.items()):
            raise ValueError
    except (ValueError, TypeError, IndexError, zlib.error) as e:
        raise _Failed(_UNKNOWN_PDF) from e
    return found


def _table(words: list[bytes]) -> list[tuple[int, int]]:
    """A plain table: a first number and a count, then a position, a generation and n (used) or f (free) for each."""
    rows = []
    while words:
        first, count = int(words[0]), int(words[1])
        entries, words = words[2:2 + 3 * count], words[2 + 3 * count:]
        rows += [(first + n, int(entries[3 * n])) for n in range(count) if entries[3 * n + 2] == b"n"]
    return rows


def _stream(head: bytes, packed: bytes) -> list[tuple[int, int]]:
    """The packed form of the table. Each row is a kind, a position and one more number, 1 is a used object."""
    if b"/Index" in head:
        raise ValueError
    kind, place, more = map(int, re.search(rb"/W\s*\[\s*(\d+) (\d+) (\d+)", head).groups())
    data, size = zlib.decompress(packed), kind + place + more
    return [(n, int.from_bytes(data[at + kind:at + kind + place], "big")) for n, at in enumerate(range(0, len(data), size))
            if int.from_bytes(data[at:at + kind], "big") == 1]
