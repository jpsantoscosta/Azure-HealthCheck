"""The azhc-report command."""
import argparse
import os
import sys
from pathlib import Path

from .draft import DraftResult, draft, save
from .model import (REPO, InputError, check_versions, load_brand, load_catalog, load_engagement, load_evidence,
                    load_findings)
from .validate import coverage_line, validate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="azhc-report", description="Builds a Word report from AzHealthCheck evidence.")
    commands = parser.add_subparsers(dest="command")
    command = commands.add_parser("draft", help="write or update the findings file from the evidence")
    command.add_argument("--evidence", type=Path, required=True, help="the .evidence.json file of the collection")
    command.add_argument("--findings", type=Path, required=True, help="the findings file to write or update")
    command = commands.add_parser("validate", help="check the inputs before building the report")
    command.add_argument("--engagement", type=Path, required=True, help="the engagement file")
    command.add_argument("--findings", type=Path, required=True, help="the findings file")
    command.add_argument("--evidence", type=Path, required=True, help="the .evidence.json file of the collection")
    command.add_argument("--brand", type=Path, help="the brand file of your company")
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
            return _validate(arguments)
        _draft(arguments.evidence, arguments.findings)
    except InputError as e:
        print(e, file=sys.stderr)
        return 2
    return 0


def _validate(arguments) -> int:
    """Exit code 0 without errors, 1 with errors, 2 when a file cannot be read."""
    loaded, broken = [], []
    for load, path in ((load_engagement, arguments.engagement), (load_findings, arguments.findings),
                       (load_evidence, arguments.evidence), (load_brand, arguments.brand)):
        try:
            loaded.append(load(path))
        except InputError as e:
            broken.append(str(e))
    if broken:  # every broken file at once
        raise InputError("\n".join(broken))
    engagement, findings, evidence, brand = loaded
    report = validate(engagement, findings, evidence, load_catalog(), brand)
    for label, messages in (("Error", report.errors), ("Warning", report.warnings)):
        for message in messages:
            print(f"{label}: {message}")
    print(coverage_line(report.coverage))
    return 1 if report.errors else 0


def _inside_repo(path: Path) -> bool:
    """Compares folders, not text: Windows has several spellings for one folder."""
    full = path.resolve()
    return any(os.path.exists(p) and os.path.samefile(p, REPO) for p in (full, *full.parents))


def _draft(evidence_path: Path, findings: Path) -> None:
    if _inside_repo(findings):
        raise InputError(f"{findings}: this is inside the clone of the Azure-HealthCheck repository. The "
                         "findings file holds client data, so save it in a folder outside the clone.")
    evidence, catalog = load_evidence(evidence_path), load_catalog()
    try:
        warnings = check_versions(evidence, catalog)
    except InputError as e:
        raise InputError(f"{evidence_path}: {e}") from e
    for warning in warnings:
        print(f"Warning: {evidence_path}: {warning}")
    existing = findings if findings.exists() else None
    result = draft(evidence, catalog, existing)
    if existing and result.text.encode("utf-8") == findings.read_bytes().removeprefix(b"\xef\xbb\xbf"):
        print(f"Nothing to change: {findings} already matches this evidence.")
        return
    save(result.text, findings)
    print(f"{'Updated' if existing else 'Created'} {findings}")
    _summary(result)


def _summary(result: DraftResult) -> None:
    for label, ids in (("New findings", result.added),
                       ("Changed, now recheck: true", result.changed),
                       ("Gone from the evidence, now include: false", result.gone)):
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
    if not (result.added or result.changed or result.gone or result.questions_added
            or result.questions_answered or result.questions_reopened):
        print("No finding or question changed.")
    steps = []
    if result.added:
        steps.append("write the empty wording")
    if result.changed:
        steps.append("check the wording of each changed finding against the evidence, then set recheck: false")
    if result.gone:
        steps.append("look for text and actions that still mention a finding that is gone")
    if steps:
        print(f"Next: {'; '.join(steps)}.")
