"""The azhc-report command."""
import argparse
import os
import sys
from pathlib import Path

from .brand import Template, open_template
from .draft import DraftResult, draft, save
from .facts import shortened, subscription_name
from .finish import DONE, WORD_OPEN, finish, make_pdf
from .model import (REPO, Brand, Evidence, InputError, check_versions, load_brand, load_catalog,
                    load_engagement, load_evidence, load_findings)
from .render import file_name, render, to_bytes
from .validate import coverage_line, validate

WORD_PATH = 259  # characters: Word does not open a file with a longer path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="azhc-report", description="Builds a Word report from AzHealthCheck evidence.")
    commands = parser.add_subparsers(dest="command")
    command = commands.add_parser("draft", help="write or update the findings file from the evidence")
    command.add_argument("--evidence", type=Path, required=True, help="the .evidence.json file of the collection")
    command.add_argument("--findings", type=Path, required=True, help="the findings file to write or update")
    for name, purpose in (("validate", "check the inputs before building the report"),
                          ("build", "check the inputs and build the Word report")):
        command = commands.add_parser(name, help=purpose)
        command.add_argument("--engagement", type=Path, required=True, help="the engagement file")
        command.add_argument("--findings", type=Path, required=True, help="the findings file")
        command.add_argument("--evidence", type=Path, required=True, help="the .evidence.json file of the collection")
        command.add_argument("--brand", type=Path, help="the brand file of your company")
    command.add_argument("--out", type=Path,
                         help="the folder for the report (default: the folder of the engagement file)")
    command.add_argument("--overwrite", action="store_true", help="replace a report or PDF that has the same file name")
    command.add_argument("--pdf", action="store_true", help="also save a PDF beside the report, which needs Word")
    command.add_argument("--no-word", action="store_true",
                         help="do not have Word fill in the contents list and page numbers now")
    for stream in (sys.stdout, sys.stderr):
        # A path with letters that the console lacks must not stop the command after the file is written.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    arguments = parser.parse_args(argv)
    if arguments.command is None:
        parser.print_help()
        return 0
    try:
        if arguments.command == "validate":
            return 1 if _check(_load(arguments)) else 0
        if arguments.command == "build":
            return _build(arguments)
        _draft(arguments.evidence, arguments.findings)
    except InputError as e:
        print(e, file=sys.stderr)
        return 2
    return 0


def _load(arguments) -> tuple:
    """The engagement, the findings, the evidence, the catalog and the brand, or every broken file at once."""
    loaded, broken = [], []
    for load, path in ((load_engagement, arguments.engagement), (load_findings, arguments.findings),
                       (load_evidence, arguments.evidence), (load_brand, arguments.brand)):
        try:
            loaded.append(load(path))
        except InputError as e:
            broken.append(str(e))
    if broken:
        raise InputError("\n".join(broken))
    engagement, findings, evidence, brand = loaded
    return engagement, findings, evidence, load_catalog(), brand


def _show_source(evidence: Evidence) -> None:
    """Whose evidence it is, so that the files of another client are noticed."""
    names = [shortened(subscription_name(s["id"], evidence), None) for s in evidence.run["subscriptions"]]
    print(f"Tenant: {shortened(evidence.run['tenantId'], None)}")
    print(f"Subscription{'s' if len(names) != 1 else ''}: {', '.join(names) or 'none'}")


def _check(inputs: tuple) -> bool:
    """Shows everything that is wrong with the inputs. True when that stops the report."""
    engagement, _, evidence, *_ = inputs
    print(f"Client: {shortened(engagement.client.name, None)}")
    _show_source(evidence)
    report = validate(*inputs)
    for label, messages in (("Error", report.errors), ("Warning", report.warnings)):
        for message in messages:
            print(f"{label}: {message}")
    print(coverage_line(report.coverage))
    return bool(report.errors)


def _build(arguments) -> int:
    """Exit code 0 when the report is written, 1 when validate finds errors, 2 for anything else. That
    includes a Word step that failed: the report is there then, and the message says so."""
    if arguments.pdf and arguments.no_word:
        raise InputError("--pdf needs Word, so it cannot be used with --no-word. Leave one of them out.")
    folder = arguments.out or arguments.engagement.parent
    _refuse_clone(folder, "report")
    if not folder.is_dir():
        raise InputError(f"{folder}: there is no such folder. Create it, or give another one with --out.")
    inputs = _load(arguments)
    if _check(inputs):
        print("No report was built. Correct the errors and run build again.")
        return 1
    engagement, brand = inputs[0], inputs[-1]
    path = folder / file_name(engagement)
    length = len(os.path.abspath(path))
    if length > WORD_PATH:
        raise InputError(f"{path}: this path has {length} characters, and Word opens no more than {WORD_PATH}. Give a "
                         "folder with a shorter path with --out.")
    _refuse_existing(path, arguments.overwrite)
    pdf = path.with_suffix(".pdf") if arguments.pdf else None
    if pdf and pdf.exists() and not arguments.overwrite:
        raise InputError(f"{pdf}: this PDF exists already. Give --overwrite to replace it, or a new version in the "
                         "engagement file.")
    template = open_template(brand)
    _show_kept(template, brand, engagement.document.status)
    save(to_bytes(render(*inputs, template), engagement.document.date), path)
    print(f"Created {path}")
    made = False
    try:
        made = _word_step(path, pdf, arguments.no_word)
    finally:
        old = path.with_suffix(".pdf")
        if not made and old.exists():
            print(f"{old.name} is from an earlier build and does not match this report.")
    return 0


def _word_step(path: Path, pdf: Path | None, no_word: bool) -> bool:
    """The contents list first and then the PDF, so that a problem with the PDF costs only the PDF. True when
    the PDF is there."""
    try:
        result = "skipped: --no-word" if no_word else finish(path)
    except InputError as e:
        if pdf:
            raise InputError(f"{e} No PDF was made.") from e
        raise
    if result != DONE:
        print(f"Word step {result}. Word fills in the contents list when you open the report and answer Yes."
              f"{_no_pdf(result) if pdf else _HIDDEN_WORD if result == WORD_OPEN else ''}")
        return False
    print("Word filled in the contents list and the page numbers.")
    if not pdf:
        return False
    result = make_pdf(path, pdf)
    if result != DONE:
        print(f"PDF {result}.{_no_pdf(result)}")
        return False
    print(f"Created {pdf}")
    return True


_HIDDEN_WORD = " If you see no Word window, look for a hidden Word in Task Manager."


def _no_pdf(result: str) -> str:
    if result == WORD_OPEN:
        return f" No PDF was made. Close Word and run build again with --pdf and --overwrite.{_HIDDEN_WORD}"
    return " No PDF was made. Open the report on a computer with Word and save it as PDF there."


def _refuse_existing(path: Path, overwrite: bool) -> None:
    # Word marks an open file with a hidden one, named ~$ and the file name without its first two letters.
    for lock in (path.with_name(f"~${path.name[2:]}"), path.with_name(f"~${path.name}")):
        if lock.exists():
            raise InputError(f"{path}: this report is open in Word. Close it and run build again. If it is not open, "
                             f"delete the hidden file {lock.name} beside it.")
    if path.exists() and not overwrite:
        raise InputError(f"{path}: this report exists already. Give --overwrite to replace it, or a new version in "
                         "the engagement file.")


def _show_kept(template: Template, brand: Brand, status: str) -> None:
    """What the template brings into the report, so that an old client name in it is noticed."""
    kept = template.kept
    margins = "".join(t for t in kept if t.startswith(("Header", "Footer"))).replace(" ", "").lower()
    if "{{status}}" not in margins:
        print(f"Warning: the template has no {{{{status}}}} in a header or footer, so its pages do not say {status}.")
    if brand.logo and template.has_marker and "{{logo}}" not in "".join(kept).replace(" ", "").lower():
        print("Warning: the template has no {{logo}}, so the logo of the brand file is not in the report.")
    if brand.template and kept:
        print("Text kept from your template. Check that no old client name is in it:")
        for text in kept:
            print(f"  {text}")


def _is_clone(folder: Path) -> bool:
    """Our own clone, or another clone or worktree. Compares folders, not text: Windows has several
    spellings for one folder."""
    if not folder.exists():
        return False
    return os.path.samefile(folder, REPO) or (
        (folder / ".git").exists() and (folder / "src/AzHealthCheck/catalog/checks.json").is_file())


def _refuse_clone(path: Path, what: str) -> None:
    full = path.resolve()
    if any(map(_is_clone, (full, *full.parents))):
        raise InputError(f"{path}: this is inside a clone of the Azure-HealthCheck repository. The {what} "
                         "holds client data, so save it in a folder outside the clone.")


def _draft(evidence_path: Path, findings: Path) -> None:
    _refuse_clone(findings, "findings file")
    evidence, catalog = load_evidence(evidence_path), load_catalog()
    try:
        warnings = check_versions(evidence, catalog)
    except InputError as e:
        raise InputError(f"{evidence_path}: {e}") from e
    for warning in warnings:
        print(f"Warning: {evidence_path}: {warning}")
    _show_source(evidence)
    existing = findings if findings.exists() else None
    result = draft(evidence, catalog, existing)
    if result.newer:
        print(f"Warning: {evidence_path}: this evidence was collected at {evidence.run['startedUtc']}, which is "
              f"older than the evidence that {findings.name} was written for ({result.newer}). Check that you gave "
              "the right file.")
    if existing and result.text.encode("utf-8") == findings.read_bytes().removeprefix(b"\xef\xbb\xbf"):
        print(f"Nothing to change: {findings} already matches this evidence.")
        return
    save(result.text, findings)
    print(f"{'Updated' if existing else 'Created'} {findings}")
    _summary(result)


def _summary(result: DraftResult) -> None:
    for label, ids in (("New findings", result.added),
                       ("Changed, now recheck: true", result.changed),
                       ("Gone from the evidence, now include: false", result.gone),
                       ("Counted for the first time", result.counted)):
        if ids:
            print(f"{label}: {', '.join(ids)}")
    if result.questions_added:
        print(f"Open questions added: {result.questions_added}")
    if result.questions_answered:
        print(f"Open questions about something that has now been read: {result.questions_answered}. "
              "Remove them if they are answered.")
    if result.review_cleared:
        print("reviewedBy has been cleared, because the file needs to be reviewed again.")
    if result.questions_reopened:
        print(f"Open questions that apply again: {result.questions_reopened}. Check what they say.")
    if not (result.added or result.changed or result.gone or result.counted or result.questions_added
            or result.questions_answered or result.questions_reopened):
        print("The findings and open questions are the same as before, but the evidence is from another collection."
              if result.new_run else "No finding or question changed.")
    if result.new_run:
        print("Read these again, because they were written for another collection: the opening, the environment "
              "summary, the section introductions, and any dates and percentages in your text.")
    steps = []
    if result.added:
        steps.append("write the empty wording")
    if result.changed:
        steps.append("check the wording of each changed finding against the evidence, then set recheck: false")
    if result.gone:
        steps.append("remove the text and actions that still mention a finding that is gone, and check the numbers "
                     "under after in the later steps")
    if steps:
        print(f"Next: {'; '.join(steps)}.")
