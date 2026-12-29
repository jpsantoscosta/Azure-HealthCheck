"""The rules that stop a report from being built, and the ones that only warn."""
import difflib
import itertools
import re
from dataclasses import asdict, dataclass

from .clean import is_web_address
from .facts import REGIONS, acceptance, consultant_check, fingerprint, lowered, shortened, unassessed, unread
from .model import (Brand, Catalog, Check, Engagement, Evidence, Findings, InputError, check_versions, moment)

# The words that docs/writing-style.md says to avoid. A test compares this with the document.
AVOID = (
    "additionally", "crucial", "delve", "enhance", "foster", "landscape", "pivotal", "showcase", "testament",
    "underscore", "vibrant", "robust", "seamless", "comprehensive", "holistic", "streamline", "empower",
    "ensure",
    "utilise", "leverage", "serves as", "stands as", "boasts", "in order to", "it is important to note",
    "it should be noted", "in today's cloud environment", "experts recommend", "industry best practice",
    "posture", "journey", "north star", "attack surface", "significantly", "highly", "truly", "critically",
)

# Where a message comes in the list.
_INPUTS, _ENGAGEMENT, _SUMMARY, _FINDING, _ACTION, _QUESTION, _BRAND = range(7)

_ID = re.compile(r"(?<![\w.])(?:GOV|CMP|STG|NET|BCR|SEC|ENT|CON)-\d+(?!\w)", re.I)
# Names of things that hold a word to avoid.
_TERMS = re.compile(r"(?i:\bhighly[ -]available\b|\bcloud security posture management\b)"
                    r"|\bEnhanced (?i:(?:backup )?policy)\b")
_ADDRESS = re.compile(r"https?://\S+|www\.\S+|\S+@\S+")
# A blank of the guide or an example, such as <What was read>. In "< 5 ms and > 2 GB" a space or a number stands
# where a blank has its first or last letter.
_PLACEHOLDER = re.compile(r"(?<![\w<>])<(?=[^<>]*[^\W\d_]{2})\w(?:[^<>]*[^\s<>])?>(?!\s*[\d=>])(?!\w)")
_WORD = re.compile(r"[^\W_](?:[\w-]*[^\W_])?")
_DASHES = ("\u2013", "\u2014")

# What tells a resource name from an ordinary word. See _looks_like_name.
_NAME_PARTS = frozenset("rg st kv vm vnet snet nsg pip nic agw afw lb rsv aks acr asp apim appi func sqldb law "
                        "prod prd uat tst uks ukw weu neu eus".split())
_PHRASE_PARTS = frozenset("to and or of in on non pre level based wide side only specific like type backed scale "
                          "style managed enabled facing hosted attached related ready series size scoped "
                          "single multi per cross inter intra by".split())
_PRODUCTS = frozenset("tls tlsv ssl sslv sha aes rsa md utf ipv ikev ntlmv smbv oauth http https iso soc nist pci "
                      "dss win windows sql server microsoft office gen cve kb net dotnet java python node php "
                      "ubuntu rhel centos debian powershell log az fido ws postgresql mysql vpngw ergw cis des rc fy "
                      "smb tier".split())
_SKU = re.compile(r"(?:(?:Standard|Premium|Basic)_\w+|(?:A|B|D|DS|E|F|G|H|L|M|N|NC|ND|NV|P|S|I|Y|EP|DC|EC|FX|HB|HC)"
                  r"\d+[a-z]*(?:-\d+[a-z]*)?(?:_v\d+)?)")
_NUMBERED = re.compile(r"([A-Za-z]{2,})(\d+)[A-Za-z]*")

_NOT_FAILED = {
    "Pass": "the check passed",
    "NotApplicable": "there was nothing to assess",
    "NotAssessed": "the check could not be assessed",
    "Info": "this is a list of resources and not a check",
    None: "the check is not in the evidence file",
}


@dataclass(frozen=True)
class Report:
    errors: list[str]
    warnings: list[str]
    coverage: dict


@dataclass(frozen=True)
class _Text:
    """One piece of text that a person wrote."""
    rank: int
    key: str
    where: str
    value: str
    wording: bool = True  # prose: checked for words to avoid and resource names. Names and titles are not
    about: str = ""  # the check or finding that an open question is related to


def _natural(text: str) -> list:
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text)]


class _Messages:
    def __init__(self):
        self.found: dict[str, tuple] = {}  # message to its place, so that none is repeated

    def add(self, rank: int, key: str, message: str) -> None:
        self.found.setdefault(message, (rank, _natural(key), message))

    def sorted(self) -> list[str]:
        return sorted(self.found, key=self.found.get)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _evidence_names(evidence: Evidence) -> set[str]:
    """Every piece of text in the evidence that can be a name, and each part of each resource ID."""
    found = set(_strings(evidence.run))
    for check in evidence.checks.values():
        for row in check.rows:
            found.update(_strings(row.values))
            found.update((row.resource_id or "").split("/"))
        for gap in check.not_assessed:
            # Azure's reason is quoted in the question that draft writes, cleaned as draft cleans it.
            found.update((gap["scope"], gap["reason"], shortened(gap["reason"], 600)))
    # A dash or other punctuation on its own is not a name.
    return {name.strip() for name in found if any(c.isalnum() for c in name)}


def _engagement_texts(e: Engagement) -> list[_Text]:
    fields = [("client.name", e.client.name), ("client.shortName", e.client.short_name),
              ("client.reference", e.client.reference), ("consultancy.name", e.consultancy_name),
              ("document.title", e.document.title), ("document.version", e.document.version),
              ("document.author", e.document.author),
              *[(f"revisions.{key}", value) for r in e.revisions
                for key, value in (("version", r.version), ("author", r.author), ("change", r.change))],
              *[(key, v) for key, people in (("approvers", e.approvers), ("distribution", e.distribution))
                for p in people for v in (p.organisation, p.name, p.title, p.type)],
              *[(key, v) for key, values in (("scope.included", e.included), ("scope.excluded", e.excluded),
                                             ("requirements", e.requirements), ("assumptions", e.assumptions))
                for v in values]]
    prose = ("revisions.change", "scope.included", "scope.excluded", "requirements", "assumptions")
    return [_Text(_ENGAGEMENT, key, f"Engagement file, {key}", value, key in prose) for key, value in fields]


def _word_pattern(word: str) -> str:
    if " " in word:
        return r"\s+".join(map(re.escape, word.split()))
    if word.endswith("e"):
        return re.escape(word[:-1]) + r"(?:e|es|ed|ing|ely)"
    return re.escape(word) + r"(?:s|es|ed|ing|ly|ally|ness)?"


_AVOIDED = re.compile(rf"(?<![\w-])(?:{'|'.join(map(_word_pattern, AVOID))})(?![\w-])", re.I)


def _looks_like_name(word: str, near: list[str]) -> bool:
    """Whether a word that neither the evidence nor the engagement has reads like the name of a resource.

    It does when it holds letters and then a number (stapp01, vm2), unless that is a product, a version,
    a size or a region. A hyphenated word does when it starts or ends with a part that only names use
    (rg-, -prod), unless it is a phrase (VM-level, non-prod), or when it is nearly a name in the evidence.
    """
    if not word[0].isalpha() or _SKU.fullmatch(word) or word.lower() in REGIONS:
        return False
    parts = re.split(r"[-_]", word)
    for part in parts:
        numbered = _NUMBERED.fullmatch(part)
        if numbered and part.lower() not in REGIONS:
            # A number such as 01 is a counter in a name, also after a product word: sql01.
            letters, digits = numbered[1], numbered[2]
            # Dv2, GPv2 and StorageV2 are versions. Names of resources are rarely written with capitals.
            version = len(digits) == 1 and letters[-1] in "vV" and letters != letters.lower()
            # A single 0 is not a counter: tier0.
            if re.match(r"0\d", digits) or not (version or letters.lower() in _PRODUCTS):
                return True
    if len(parts) == 1:
        return False
    lower = [part.lower() for part in parts]
    if {lower[0], lower[-1]} & _NAME_PARTS and not set(lower) & _PHRASE_PARTS:
        return True
    return bool(difflib.get_close_matches(word.lower(), near, 1, 0.85))


class _Validation:
    def __init__(self, engagement, findings, evidence, catalog, brand):
        self.engagement, self.findings, self.evidence, self.catalog, self.brand = (
            engagement, findings, evidence, catalog, brand)
        self.errors, self.warnings = _Messages(), _Messages()
        self.texts: list[_Text] = _engagement_texts(engagement)
        everything = {**findings.findings, **findings.consultant_findings}
        self.ids = set(catalog.entries) | set(findings.consultant_findings)
        self.included = {id for id, f in everything.items() if f.include and id in self.ids}
        self.excluded = {id for id, f in everything.items() if not f.include and id in self.ids}
        self.same_tenant = True

    # The inputs

    def inputs(self) -> None:
        try:
            for warning in check_versions(self.evidence, self.catalog):
                self.warnings.add(_INPUTS, "catalog", f"Evidence: {warning}")
        except InputError as e:
            self.errors.add(_INPUTS, "catalog", f"Evidence: {e}")
        ours, theirs = self.evidence.run["tenantId"], self.findings.tenant_id
        if not theirs:
            self.errors.add(_INPUTS, "tenant", "Findings file: evidence.tenantId is missing, so it cannot be "
                            "matched to the evidence. Run draft again.")
        elif theirs.lower() != ours.lower():
            self.same_tenant = False
            # Rank before the catalog: nothing else matters if this is another client's file.
            self.errors.add(_INPUTS, "", f"Findings file: it was written for tenant {theirs}, and the "
                            f"evidence is from tenant {ours}. Use the evidence and findings of one client.")
        theirs = self.engagement.client.tenant_id.strip()
        if theirs and theirs.lower() != ours.lower():
            self.errors.add(_INPUTS, "", f"Engagement file, client.tenantId: it is {theirs}, and the evidence is from "
                            f"tenant {ours}. Use the evidence of this client, or correct the ID.")
        ours, theirs = self.evidence.run["startedUtc"], self.findings.evidence_started_utc
        if self.same_tenant and moment(ours) != moment(theirs):
            self.errors.add(_INPUTS, "started", f"Findings file: evidence.startedUtc is {theirs}, and the evidence "
                            f"was collected at {ours}. Run draft again.")
        day = self.engagement.document.date
        if not 1980 <= day.year <= 2107:  # what the dates in a Word file, which is a zip file, can hold
            self.errors.add(_ENGAGEMENT, "", f"Engagement file, document.date: a Word file cannot have the date {day}. "
                            "Correct the year.")
        collected = moment(ours)
        if collected and day < collected.date():
            self.warnings.add(_ENGAGEMENT, "", f"Engagement file, document.date: {day} is before the evidence was "
                              f"collected, on {collected.date()}. Check the date.")
        version = self.engagement.document.version
        if version not in [r.version for r in self.engagement.revisions]:
            self.warnings.add(_ENGAGEMENT, "", f"Engagement file, document.version: {version} is not in revisions. "
                              "Add a revision for it.")
        if self.engagement.document.status == "Final" and not (self.findings.reviewed_by or "").strip():
            self.errors.add(_ENGAGEMENT, "", "Findings file: reviewedBy is empty and document.status is Final. "
                            "Write who reviewed the report, or set the status to Draft.")

    # Wording

    def wording(self, rank: int, key: str, where: str, values: list[str], required: bool = True,
                about: str = "") -> None:
        if required and not any(v.strip() for v in values):
            self.errors.add(rank, key, f"{where}: the text is empty. Write it.")
        self.texts += [_Text(rank, key, where, value, about=about) for value in values]

    def summaries(self) -> None:
        f = self.findings
        self.wording(_SUMMARY, "1", "executiveSummary.opening", f.opening)
        if not f.priorities and self.included:
            self.errors.add(_SUMMARY, "2", "executiveSummary.priorities: there are none. Say what to fix first.")
        for number, priority in enumerate(f.priorities, 1):
            where = f"executiveSummary.priorities {number}"
            self.wording(_SUMMARY, f"2.{number}", where, [priority.text])
            for id in priority.checks:
                self.reference(_SUMMARY, f"2.{number}", where, id)
        self.wording(_SUMMARY, "3", "environmentSummary", f.environment_summary)
        for number, section in enumerate(self.catalog.sections, 1):
            self.wording(_SUMMARY, f"4.{number}", f"sections.{section}", f.sections.get(section, []))

    def reference(self, rank: int, key: str, where: str, id: str) -> None:
        """A priority or an action names a finding, which must be in the report."""
        if not id.strip():
            self.errors.add(rank, key, f"{where}: there is an empty entry in its list of IDs. Remove it.")
            return
        if id not in self.ids:
            problem = "is not a check or a finding. Correct the ID or remove it."
        elif id in self.excluded:
            problem = "is left out of the report (include: false). Remove it here"
            problem += (", or remove the step and check the numbers under after in the later steps."
                        if rank == _ACTION else ".")
        elif id not in self.included:
            problem = "has no finding in this file. Remove it or correct the ID."
        else:
            return
        self.errors.add(rank, key, f"{where}: {id} {problem}")

    # Findings

    def findings_block(self) -> None:
        empty = {id for id, c in self.evidence.checks.items() if c.status == "Fail" and not c.rows}
        for id in empty if self.same_tenant else ():
            self.errors.add(_FINDING, id, f"{id}: the evidence says that this check failed, and lists nothing that "
                            "failed. Collect the evidence again.")
        for id, finding in self.findings.findings.items():
            if id in empty:
                continue
            if id not in self.catalog.entries:
                self.errors.add(_FINDING, id, f"{id}: this is not a check ID that the builder knows. "
                                "Correct it or remove the finding.")
                continue
            check = self.evidence.checks.get(id)
            status = check.status if check else None
            if not finding.include:
                if finding.rows:
                    self.left_out(id)
                elif self.same_tenant and status == "Fail":
                    self.run_draft(id, "it is marked as gone, and the evidence shows the check failing")
                continue
            self.common(id, finding)
            default = self.catalog.entries[id].severity
            if lowered(finding.severity, default):
                if not finding.severity_reason.strip():
                    self.errors.add(_FINDING, id, f"{id} is {finding.severity}, and the default is {default}. Say why "
                                    "in severityReason. The report shows the reason to the client.")
                self.texts.append(_Text(_FINDING, id, f"{id} severityReason", finding.severity_reason))
            elif finding.severity_reason.strip():
                self.warnings.add(_FINDING, id, f"{id} has a severityReason, and its severity is not lower than the "
                                  "default. The reason is not in the report.")
            for risk in finding.exceptions:
                self.texts += [_Text(_FINDING, id, f"{id} exceptions", risk.reason),
                               _Text(_FINDING, id, f"{id} exceptions", risk.accepted_by, False)]
            if not self.same_tenant:
                continue
            if status != "Fail":
                advice = (" and keep an open question, or collect the evidence again"
                          if status == "NotAssessed" else "")
                self.errors.add(_FINDING, id, f"{id}: {_NOT_FAILED[status]}. Set include: false{advice}.")
                continue
            self.basis(id, finding, check)
            self.exceptions(id, finding, check)
        if self.same_tenant:
            for id, entry in self.catalog.entries.items():
                check = self.evidence.checks.get(id)
                if entry.kind == "check" and check and check.status == "Fail" and id not in empty \
                        and id not in self.findings.findings:
                    self.run_draft(id, "the check failed and the findings file does not have it")

    def left_out(self, id: str) -> None:
        self.warnings.add(_FINDING, id, f"{id} is left out of the report (include: false).")

    def run_draft(self, id: str, problem: str) -> None:
        self.errors.add(_FINDING, id, f"{id}: {problem}. Run draft again.")

    def common(self, id: str, finding) -> None:
        """What every included finding needs, from a check or from the consultant."""
        for key in ("observation", "recommendation"):
            self.wording(_FINDING, id, f"{id} {key}", getattr(finding, key))
        if finding.recheck:
            self.errors.add(_FINDING, id, f"{id}: recheck is true. Check the wording against the evidence, "
                            "then set recheck: false.")
        if not any(id in action.findings for action in self.findings.action_plan):
            self.errors.add(_FINDING, id, f"{id}: no action in actionPlan names it. Add one.")

    def basis(self, id: str, finding, check: Check) -> None:
        if (finding.rows, finding.evaluated, finding.fingerprint) != (
                len(check.rows), check.evaluated, fingerprint(check.rows)):
            self.run_draft(id, "the wording was written for different evidence (basis does not match)")

    def exceptions(self, id: str, finding, check: Check) -> None:
        for risk in finding.exceptions:
            if risk.review_date < self.engagement.document.date:
                self.errors.add(_FINDING, id, f"{id}: the review date {risk.review_date} of the exception for "
                                f"{risk.resource!r} is before the document date. Review it again or remove it.")
        for problem in acceptance(finding, check)[1]:
            self.errors.add(_FINDING, id, f"{id}: {problem}")

    # Consultant findings

    def consultant_findings(self) -> None:
        for id, finding in self.findings.consultant_findings.items():
            query, check, problem = finding.query, None, ""
            # A check that the evidence lacks was not run, which is not a mistake in the query.
            missing = bool(query) and query.source in self.catalog.entries and query.source not in self.evidence.checks
            if query and self.same_tenant and not missing:
                try:
                    check = consultant_check(id, finding, self.evidence)
                except InputError as e:
                    problem = str(e)
            if not finding.include:
                if check and finding.rows == 0 and check.rows:
                    self.run_draft(id, "it is marked as gone, and its query picks rows again")
                elif finding.rows != 0:
                    self.left_out(id)
                continue
            self.common(id, finding)
            self.wording(_FINDING, id, f"{id} title", [finding.title])
            self.wording(_FINDING, id, f"{id} why", [finding.why])
            self.wording(_FINDING, id, f"{id} affected", [finding.affected], required=False)
            self.texts += [_Text(_FINDING, id, f"{id} ncsc", value, False) for value in finding.ncsc]
            for number, reference in enumerate(finding.references, 1):
                for key in ("title", "url"):
                    value, where = getattr(reference, key), f"{id} references {number} {key}"
                    if not value.strip():
                        self.errors.add(_FINDING, id, f"{where}: it is empty. Fill it in or remove the reference.")
                    elif key == "url" and not is_web_address(value):
                        self.errors.add(_FINDING, id, f"{where}: {value!r} is not a web address. Write the whole "
                                        "address, starting with https://.")
                    self.texts.append(_Text(_FINDING, id, where, value, False))
            if problem:
                self.errors.add(_FINDING, id, f"{id}: {problem} Correct the query.")
            elif check:
                self.query(id, finding, check)
            elif missing and self.same_tenant:
                self.unread(id, f"{query.source} is not in the evidence file")

    def unread(self, id: str, problem: str) -> None:
        self.errors.add(_FINDING, id, f"{id}: {problem}, so what its query picks is not known. Set include: false "
                        "and keep an open question, or collect the evidence again.")

    def query(self, id: str, finding, check: Check) -> None:
        source = self.evidence.checks[finding.query.source]
        if unassessed(check):
            self.unread(id, f"{source.id} could not be assessed in full")
            return
        if source.rows:
            known = {name for row in source.rows for name in row.values}
            unknown = [c for c in finding.query.columns if c not in known]
            if unknown:
                self.errors.add(_FINDING, id, f"{id}: evidence.columns names {', '.join(unknown)}, which the rows "
                                f"of {source.id} do not have. Use one of: {', '.join(sorted(known))}.")
        else:
            self.warnings.add(_FINDING, id, f"{id}: {source.id} has no rows, so a mistyped field in its query "
                              "cannot be seen. Check the spelling.")
        if finding.rows is None:
            self.run_draft(id, "draft has not yet counted what its query picks")
            return
        self.basis(id, finding, check)
        if not check.rows:
            self.errors.add(_FINDING, id, f"{id}: its query picks no rows, so there is nothing "
                            "to report. Correct evidence.where or set include: false.")

    # Action plan and open questions

    def action_plan(self) -> None:
        plan = self.findings.action_plan
        for step, action in enumerate(plan, 1):
            where, key = f"actionPlan step {step}", str(step)
            self.wording(_ACTION, key, where, [action.action])
            for id in action.findings:
                self.reference(_ACTION, key, where, id)
                if id.strip() and action.findings.count(id) > 1:
                    self.errors.add(_ACTION, key, f"{where}: it names {id} twice. Remove one.")
            if not action.findings:
                self.warnings.add(_ACTION, key, f"{where}: it names no finding. Check that this is what you mean.")
            for other in action.after:
                if other > len(plan):
                    problem = f"there is no step {other}"
                elif other == step:
                    problem = "it waits for itself"
                elif other > step:
                    problem = f"it waits for step {other}, which comes later"
                else:
                    continue
                self.errors.add(_ACTION, key, f"{where}: {problem}. Correct after, or move the step.")

    def open_questions(self) -> None:
        for number, question in enumerate(self.findings.open_questions, 1):
            where, key = f"openQuestions {number}", str(number)
            self.wording(_QUESTION, key, f"{where} question", [question.question], about=question.related)
            self.wording(_QUESTION, key, f"{where} how", [question.how], about=question.related)
            if question.related and question.related not in self.ids:
                self.errors.add(_QUESTION, key, f"{where} related: {question.related} is not a check or a "
                                "finding. Correct the ID or remove it.")

    # The brand

    def labels(self) -> None:
        """Two severities must not look like one another in the report."""
        shown = {name: " ".join(style.label.split()) or name for name, style in self.brand.severity.items()}
        for name, label in shown.items():
            other = next((o for o in shown if o != name and o.lower() == label.lower()), None)
            if other:
                self.errors.add(_BRAND, name, f"Brand file, severity.{name}.label: {label} is the name of another "
                                "severity. Use a different name.")
        for (one, label), (two, same) in itertools.combinations(shown.items(), 2):
            if label.lower() == same.lower() and label.lower() not in map(str.lower, shown):
                self.errors.add(_BRAND, one, f"Brand file, severity: {one} and {two} are both called {label}. "
                                "Give each its own name.")

    # All the text

    def text_rules(self) -> None:
        self.texts.append(_Text(_ENGAGEMENT, "", "Findings file, reviewedBy", self.findings.reviewed_by or "", False))
        self.texts += [_Text(_BRAND, name, f"Brand file, severity.{name}.label", style.label, False)
                       for name, style in self.brand.severity.items()]
        names = _evidence_names(self.evidence)
        in_evidence = {word.lower() for name in names for word in _WORD.findall(name)}
        engagement = {t.value for t in _engagement_texts(self.engagement)}
        known = in_evidence | {word.lower() for value in engagement for word in _WORD.findall(value)}
        near = sorted(word for word in known if "-" in word or any(c.isdigit() for c in word))
        # Names from the evidence are not the consultant's words, so the rules for words leave them out.
        # So do the client and the consultancy, whose names may be words such as Vibrant.
        e = self.engagement
        others = {n for n in (e.client.name, e.client.short_name, e.consultancy_name)
                  if not any(d in n for d in _DASHES)}
        longest = sorted((n for n in names | others if len(n) > 3 or any(d in n for d in _DASHES)),
                         key=len, reverse=True)
        quoted = re.compile(rf"(?<![\w-])(?:{'|'.join(map(re.escape, longest)) or '(?!)'})(?![\w-])", re.I)
        # A finding that is left out is not printed. Only its IDs are still looked at.
        for id in self.excluded:
            finding = self.findings.findings.get(id) or self.findings.consultant_findings[id]
            for value in _strings(asdict(finding)):  # every text field, and evidence.from
                self.unknown_ids(_Text(_FINDING, id, id, value), in_evidence)
        for text in self.texts:
            self.unknown_ids(text, in_evidence)
            self.no_finding(text, in_evidence)
            blanks = dict.fromkeys(_PLACEHOLDER.findall(_ADDRESS.sub(" ", text.value)))
            if blanks:
                self.warnings.add(text.rank, text.key, f"{text.where}: {', '.join(blanks)} looks like a placeholder. "
                                  "Write your own text there.")
            own = quoted.sub(" ", _ADDRESS.sub(" ", text.value))
            if any(dash in own for dash in _DASHES):
                self.errors.add(text.rank, text.key, f"{text.where}: there is a long dash. Use a comma, "
                                "a full stop or the word 'to'.")
            prose = _TERMS.sub(" ", own) if text.wording else ""
            avoided = sorted({m.group().lower() for m in _AVOIDED.finditer(prose)})
            if avoided:
                self.warnings.add(text.rank, text.key, f"{text.where}: the writing style avoids "
                                  f"{', '.join(map(repr, avoided))}. Say it another way.")
            if text.wording and text.rank != _ENGAGEMENT:
                for word in _WORD.findall(_ADDRESS.sub(" ", text.value)):
                    if word.lower() not in known and not _ID.fullmatch(word) and _looks_like_name(word, near):
                        self.warnings.add(text.rank, text.key, f"{text.where}: {word!r} looks like a resource "
                                          "name and is not in the evidence. Check the spelling.")

    def unknown_ids(self, text: _Text, known: set[str]) -> None:
        for id in self.ids_in(text, known):
            if id.upper() not in self.ids:
                self.errors.add(text.rank, text.key, f"{text.where}: {id} is not a check or a finding. "
                                "Correct the ID or remove it.")

    def no_finding(self, text: _Text, known: set[str]) -> None:
        """The text names a check or a finding that the reader will not find in the report."""
        for id in map(str.upper, self.ids_in(text, known) if self.same_tenant else ()):
            entry, check = self.catalog.entries.get(id), self.evidence.checks.get(id)
            if id not in self.ids or id in self.included or entry and entry.kind != "check" or id == text.about:
                continue
            if entry and unassessed(check):
                if text.rank == _QUESTION:  # what an open question is for
                    continue
                reason = _NOT_FAILED["NotAssessed" if check else None]
            elif entry and check.status != "Fail":
                reason = _NOT_FAILED[check.status]
            elif id in self.excluded:
                reason = "it is left out (include: false)"
            else:  # it failed and is not in the file, which is an error of its own
                continue
            self.warnings.add(text.rank, text.key, f"{text.where}: {id} has no finding in the report, because "
                              f"{reason}. Check that the text is right.")

    def ids_in(self, text: _Text, known: set[str]) -> list[str]:
        """The IDs in the text, without those that are part of a resource name in the evidence."""
        found = []
        value = _ADDRESS.sub(" ", text.value)
        names = [word.span() for word in _WORD.finditer(value) if word.group().lower() in known]
        for match in _ID.finditer(value):
            id, start = match.group(), match.start()
            # After a hyphen, small letters are the end of a resource name (rg-sec-042), capitals are an ID.
            if value[start - 1:start] == "-" and not id[:3].isupper():
                continue
            if not any(a <= start and match.end() <= b for a, b in names):
                found.append(id)
        return found

    # Coverage

    def coverage(self) -> dict:
        counts = dict.fromkeys(("run", "passed", "failed", "nothing_to_assess", "not_assessed", "partly"), 0)
        for id, entry in self.catalog.entries.items():
            check = self.evidence.checks.get(id)
            unknown, gaps = unassessed(check), unread(id, self.evidence)
            if gaps:
                reason = shortened("; ".join(": ".join(filter(None, gap)) for gap in gaps), 300)
                state = "was not assessed" if unknown else "was assessed only in part"
                self.warnings.add(_FINDING, id, f"{id} {state}. {reason}")
            if entry.kind != "check":
                continue
            if unknown:
                counts["not_assessed"] += 1
                continue
            counts["run"] += 1
            counts[{"Fail": "failed", "NotApplicable": "nothing_to_assess"}.get(check.status, "passed")] += 1
            counts["partly"] += bool(gaps)
        return counts


def validate(engagement: Engagement, findings: Findings, evidence: Evidence, catalog: Catalog,
             brand: Brand) -> Report:
    """Everything that is wrong with the inputs, all at once. A report is built only when errors is empty."""
    v = _Validation(engagement, findings, evidence, catalog, brand)
    v.inputs()
    v.summaries()
    v.findings_block()
    v.consultant_findings()
    v.action_plan()
    v.open_questions()
    v.labels()
    v.text_rules()
    coverage = v.coverage()
    return Report(v.errors.sorted(), v.warnings.sorted(), coverage)


def coverage_line(coverage: dict) -> str:
    return ("Coverage: {run} checks run, {passed} passed, {failed} failed, {nothing_to_assess} with nothing to "
            "assess, {not_assessed} not assessed, {partly} assessed only in part.".format(**coverage))
