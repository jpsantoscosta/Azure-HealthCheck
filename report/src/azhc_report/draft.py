"""Writes the findings file from the evidence, and brings it up to date without losing a word."""
import hashlib
import json
import os
import re
import tempfile
import textwrap
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .facts import SEVERITY_ORDER, consultant_check, fingerprint
from .model import Catalog, Check, Evidence, InputError, check_versions, load_findings
from .yamlpatch import CannotPatch, Patch

_GONE = "# Gone: not in the evidence collected on {}."
_GONE_LINE = re.compile(r"# Gone: not in the evidence collected on \d{4}-\d{2}-\d{2}\.")
_RAN = ("Fail", "Pass", "NotApplicable")

_NEW_FILE = """\
# Findings for the health check report. Fill in the empty wording.
# After a new collection, run draft again on this file: your text and comments stay.
# The lines "asked" and "draftKey" belong to draft. Leave them as they are.
formatVersion: "1.0"
evidence:
  startedUtc: "{started}"
  catalogVersion: "{version}"
reviewedBy: null
executiveSummary:
  opening: []
  priorities: []   # one entry is: - {{text: "", checks: [STG-003]}}
environmentSummary: []
sections:
{sections}findings: {{}}
actionPlan: []
openQuestions: []
"""


@dataclass(frozen=True)
class DraftResult:
    text: str
    added: list[str]  # IDs of new findings
    gone: list[str]  # IDs that left the evidence on this run
    changed: list[str]  # IDs set to recheck: true on this run
    questions_added: int
    questions_answered: int  # earlier questions about something that has now been read
    review_cleared: bool
    questions_reopened: int  # earlier questions that apply again


def _clean(text: str, limit: int = 500) -> str:
    """Text from outside as one printable line, without the dashes that the report may not use."""
    text = " ".join(text.replace("\u2013", "-").replace("\u2014", "-").split())
    text = "".join(c for c in text if c.isprintable())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _catalog_comment(entry) -> list[str]:
    parts = (f"{entry.id}: {entry.title}", f"Criterion: {entry.criterion}",
             f"Recommendation: {entry.recommendation}")
    return [f"# {line}" for part in parts
            for line in textwrap.wrap(_clean(part, 2000), 96, break_on_hyphens=False)]


def _scope_question(written: str, where: str, ids: list[str], reasons: list[str]) -> dict:
    checks = f"check {ids[0]}" if len(ids) == 1 else f"checks {', '.join(ids)}"
    return {
        "question": _clean(f"Could not read {written} in {where}. What would the {checks} find there?"),
        "how": _clean("Collect the evidence again once it can be read. "
                      f"The reason given was: {' '.join(reasons)}", 600),
        "related": ids[0],
    }


def _unread_scopes(evidence: Evidence, catalog: Catalog) -> dict[str, tuple]:
    """Each part of the estate that could not be read: its key, the checks that needed it, and its question.

    The question is a function of the check IDs it is to name.
    """
    scopes: dict[tuple[str, str], tuple[str, list[str], list[str]]] = {}
    for id in catalog.entries:
        for gap in evidence.checks[id].not_assessed if id in evidence.checks else []:
            key = (gap["subscriptionId"].lower(), gap["scope"].lower())
            _, ids, reasons = scopes.setdefault(key, (gap["scope"], [], []))
            if id not in ids:
                ids.append(id)
            if gap["reason"] not in reasons:
                reasons.append(gap["reason"])
    names = {s["id"].lower(): s["name"] for s in evidence.run["subscriptions"]}
    found = {}
    for (subscription, scope), (written, ids, reasons) in scopes.items():
        where = f"the subscription {names.get(subscription) or subscription}" if subscription else "the tenant"
        key = "scope:" + hashlib.sha256(json.dumps([subscription, scope]).encode("ascii")).hexdigest()[:12]
        found[key] = (ids, partial(_scope_question, written, where, reasons=reasons))
    return found


def _unchecked_question(id: str, title: str, state: str = "true") -> dict:
    return {
        "question": _clean(f"Is the finding {id}, {title}, still {state}? "
                           "This collection could not check it in full."),
        "how": "Collect the evidence again with read access to everything the check needs, "
               "or confirm the setting in the Azure portal.",
        "related": id,
    }


_BLOB_QUESTION = {
    "question": "Is blob soft delete on for the storage accounts that support file shares?",
    "how": "Look at the data protection settings of each of those accounts. On them, STG-004 reports the "
           "file share setting, so it does not show whether blob soft delete is on.",
    "related": "STG-004",
}


class _Update:
    """One run of draft over the text of a findings file."""

    def __init__(self, text: str, evidence: Evidence, new_run: bool):
        self.patch, self.evidence, self.new_run = Patch(text), evidence, new_run
        # What the last run called for: draftKey, and for a part not read, the checks that needed it.
        self.asked = {key: set(filter(None, ids.split(","))) for key, _, ids in
                      (a.partition("=") for a in self.patch.data["evidence"].get("asked") or [] if a)}
        self.wanted: dict[str, dict] = {}  # open questions that the evidence calls for, by draftKey
        self.gone: list[str] = []
        self.changed: list[str] = []

    def entries(self, block: str) -> dict:
        return self.patch.data.get(block) or {}

    def finding(self, block: str, id: str, check: Check | None, title: str) -> None:
        """Compares one finding in the file with what the evidence now says about it."""
        path = (block, id)
        entry = self.patch.data[block][id]
        basis = entry.get("basis")
        rows = len(check.rows) if check else 0
        unknown = check is None or check.status not in _RAN or (not rows and bool(check.not_assessed))
        if unknown:
            # Not run is not the same as fixed: the finding stays, to be looked at.
            key = f"unchecked:{id}"
            if basis and not basis["rows"]:  # gone before: it stays out, but someone should know
                self.wanted[key] = _unchecked_question(id, title, "fixed")
                return
            if not entry.get("include", True):
                if key in self.asked:
                    self.wanted[key] = _unchecked_question(id, title)
                return
            self.wanted[key] = _unchecked_question(id, title)
            if key not in self.asked or self.new_run:
                self.flag(path, id)
            return

        numbers = {"rows": rows, "evaluated": check.evaluated, "fingerprint": fingerprint(check.rows)}
        if not basis:  # a consultant finding that draft has not seen before
            self.patch.put(path, "basis", numbers)
            if not rows:
                self.exclude(path, id)
            return
        if not rows:
            if basis["rows"]:
                self.write_basis(path, numbers)
                self.exclude(path, id)
            return
        returned = not basis["rows"]
        differs = (returned or (basis["rows"], basis["evaluated"]) != (rows, check.evaluated)
                   or basis.get("fingerprint") not in (None, "", numbers["fingerprint"]))
        self.write_basis(path, numbers)
        if returned:
            self.patch.put(path, "include", True)
            self.patch.remove_comment_above(path, _GONE_LINE)
        if differs:
            self.flag(path, id)

    def write_basis(self, path: tuple, numbers: dict) -> None:
        for key, value in numbers.items():
            self.patch.put((*path, "basis"), key, value)

    def flag(self, path: tuple, id: str) -> None:
        self.patch.put(path, "recheck", True)
        self.changed.append(id)

    def exclude(self, path: tuple, id: str) -> None:
        self.patch.put(path, "include", False)
        if self.patch.data[path[0]][path[1]].get("recheck"):
            self.patch.put(path, "recheck", False)
        self.patch.comment_above(path, _GONE.format(self.evidence.run["startedUtc"][:10]))
        self.gone.append(id)


def draft(evidence: Evidence, catalog: Catalog, existing: Path | None) -> DraftResult:
    """The new text of the findings file. `existing` is the file to bring up to date; it is only read."""
    check_versions(evidence, catalog)
    started, version = evidence.run["startedUtc"], evidence.catalog_version
    consultant_findings = {}
    if existing is None:
        text = _NEW_FILE.format(started=started, version=version,
                                sections="".join(f"  {s}: []\n" for s in catalog.sections))
        new_run = True
    else:
        existing = Path(existing)
        current = load_findings(existing)
        ours, theirs = evidence.run["tenantId"], current.tenant_id
        if theirs and theirs.lower() != ours.lower():
            raise InputError(f"{existing}: this findings file belongs to another tenant. It was written for "
                             f"tenant {theirs}, and the evidence is from tenant {ours}. Use a new findings "
                             "file for this evidence.")
        new_run, consultant_findings = current.evidence_started_utc != started, current.consultant_findings
        text = existing.read_bytes().decode("utf-8-sig")
    try:
        return _draft(_Update(text, evidence, new_run), catalog, consultant_findings, existing)
    except CannotPatch as e:
        raise InputError(f"{existing}: draft cannot update field {e} safely, so it has not changed the file. "
                         "Look for YAML anchors (&), aliases (*) and blocks marked |+ there, and write "
                         "that part out by hand.") from e


def _draft(update: _Update, catalog: Catalog, consultant_findings: dict, existing: Path | None) -> DraftResult:
    patch, evidence = update.patch, update.evidence
    failed = [id for id, entry in catalog.entries.items()
              if entry.kind == "check" and id in evidence.checks and evidence.checks[id].status == "Fail"]

    in_file = list(update.entries("findings"))
    for id in in_file:
        entry = catalog.entries.get(id)
        update.finding("findings", id, evidence.checks.get(id), entry.title if entry else id)
    for id, finding in consultant_findings.items():
        if finding.query is None:
            continue
        check = None  # a check that the evidence lacks was not run, which is not an error in the query
        if finding.query.source in evidence.checks or finding.query.source not in catalog.entries:
            try:
                check = consultant_check(id, finding, evidence)
            except InputError as e:
                raise InputError(f"{existing}: {e}") from e
        update.finding("consultantFindings", id, check, finding.title or "no title")

    added = [id for id in failed if id not in in_file]
    patch.add(("findings",), {
        id: {"include": True, "severity": catalog.entries[id].severity,
             "basis": {"rows": len(evidence.checks[id].rows), "evaluated": evidence.checks[id].evaluated,
                       "fingerprint": fingerprint(evidence.checks[id].rows)},
             "recheck": False, "observation": [], "recommendation": []}
        for id in added}, {id: _catalog_comment(catalog.entries[id]) for id in added})

    # A lone "-" in a list is an empty entry, which the file format allows.
    planned = {id for action in patch.data.get("actionPlan") or [] for id in (action or {}).get("findings") or []}
    _append(patch, "actionPlan", [
        {"action": "", "findings": [id], "after": []}
        for id in sorted(added, key=lambda i: SEVERITY_ORDER.index(catalog.entries[i].severity))
        if id not in planned])

    soft_delete = evidence.checks.get("STG-004")
    if soft_delete and (soft_delete.status in ("Pass", "Fail") or soft_delete.evaluated):
        update.wanted["blob:STG-004"] = _BLOB_QUESTION
    questions, reopened, asked, answered = _questions(update, _unread_scopes(evidence, catalog))
    _append(patch, "openQuestions", questions)

    patch.put(("evidence",), "startedUtc", evidence.run["startedUtc"])
    patch.put(("evidence",), "catalogVersion", evidence.catalog_version)
    patch.put(("evidence",), "tenantId", evidence.run["tenantId"])
    if asked or update.asked:
        patch.put(("evidence",), "asked", sorted(asked))

    review_cleared = bool(patch.data.get("reviewedBy")) and bool(
        added or update.gone or update.changed or questions or reopened or answered)
    if review_cleared:
        patch.put((), "reviewedBy", None)
    return DraftResult(patch.result(), added, update.gone, update.changed, len(questions), answered,
                       review_cleared, reopened)


def _questions(update: _Update, scopes: dict[str, tuple]) -> tuple[list[dict], int, list[str], int]:
    """The questions to add, how many apply again, what this run calls for, and how many are answered.

    A question is added once. The consultant may reword it, or delete it, and it does not come back
    while the same thing is called for.
    """
    covered: dict[str, set[str]] = {}  # the questions in the file that draft wrote
    for question in update.patch.data.get("openQuestions") or []:
        key, _, ids = ((question or {}).get("draftKey") or "").partition("=")
        covered.setdefault(key, set()).update(filter(None, ids.split(",")))
    questions, reopened, asked = [], 0, list(update.wanted)
    for key, question in update.wanted.items():
        if key in update.asked:
            continue
        if key in covered:
            reopened += 1
        else:
            questions.append({**question, "draftKey": key})
    for key, (ids, question) in scopes.items():
        asked.append(f"{key}={','.join(ids)}")
        before = update.asked.get(key)
        new = [i for i in ids if i not in (before or ())]
        missing = [i for i in new if i not in covered.get(key, ())]
        if missing:
            questions.append({**question(ids=missing), "draftKey": f"{key}={','.join(missing)}"})
        if key in covered and new and (before is None or not missing):
            reopened += 1
    gone = set(update.asked) - set(update.wanted) - set(scopes)
    answered = sum(key in covered for key in gone if not key.startswith("blob:"))
    return questions, reopened, asked, answered


def _append(patch: Patch, key: str, items: list[dict]) -> None:
    if items and key not in patch.data:
        patch.add((), {key: []})
    patch.append((key,), items)


def save(text: str, path: Path) -> None:
    """Writes to a temporary file and swaps it in, so that a failure leaves the old file as it was."""
    path = Path(path).resolve()
    try:
        handle, temporary = tempfile.mkstemp(prefix=".draft-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(text.encode("utf-8"))
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
    except OSError as e:
        raise InputError(f"{path}: the file cannot be written ({e.strerror}). Check that the folder exists "
                         "and that the file is not open or read only.") from e
