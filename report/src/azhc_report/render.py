"""Puts the report together: which section comes where, and what each table holds."""
import io
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, time

from docx.document import Document as WordDocument
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Cm, Pt, Twips
from docx.table import Table
from docx.text.paragraph import Paragraph

from .brand import (HC_CAPTION, HC_COVER_DETAIL, HC_COVER_SUBTITLE, HC_COVER_TITLE, HC_HEADING, HC_LABEL, HC_NOTE,
                    Template, cover_logo, fill_tokens, open_template)
from .clean import P, one_line
from .facts import (CPU_CHECK, LOCK_CHECK, NOT_ASSESSED, NOT_CHECKED, NOTHING_TO_ASSESS, SEVERITY_ORDER, Column,
                    accepted_rows, affected, columns, consultant_check, cut_subscriptions, display, format_date,
                    hot_groups, lowered, production_only, recovery_table, shortened, subscription_name, unassessed,
                    unread)
from .model import (PRESENTATION, AcceptedRisk, Brand, Catalog, Check, ConsultantFinding, Engagement, Evidence, Finding,
                    Findings, Row)
from .word import Unlinked, Writer

BODY_ROWS = 10  # a longer table goes to Appendix C only

# The results in Appendix B. NOT_ASSESSED and NOTHING_TO_ASSESS are the other two.
PASSED, FINDING, LIST_ONLY, LEFT_OUT = "Passed", "Finding", "List only", "Not in this report"

MEANING = {
    "Red": "High priority. Fix it first.",
    "Amber": "Medium priority. Plan the fix.",
    "Green": "Low priority, or a point to be aware of. {label} does not mean passed.",
}
PRINCIPLES = (  # the UK National Cyber Security Centre's cloud security principles, 1 to 14
    "Data in transit protection", "Asset protection and resilience", "Separation between customers",
    "Governance framework", "Operational security", "Personnel security", "Secure development",
    "Supply chain security", "Secure user management", "Identity and authentication", "External interface protection",
    "Secure service administration", "Audit information and alerting for customers", "Secure use of the service",
)
# Each resource, and the check that counts all of them.
RESOURCES = (("Subscriptions", "GOV-001"), ("Resource groups", "GOV-002"), ("Virtual machines", "CMP-003"),
             ("Storage accounts", "STG-001"), ("App Service apps", "SEC-004"), ("Key vaults", "SEC-001"),
             ("SQL servers and Managed Instances", "SEC-005"))
# The list also holds what a management group assigns, which the title in the catalog leaves out.
# By check: for one subscription, and for several.
LIST_TITLES = {"GOV-004": ("Policy assignments that apply to the subscription",
                           "Policy assignments that apply in each subscription")}
# Names from the evidence that go bold in running text. Others, such as a subnet called default, are also words.
NAME_FIELDS = ("ResourceGroup", "StorageAccountName", "VaultName", "AppServiceName", "VMName", "DiskName",
               "PublicIpName", "NicName", "NsgName", "VNetName")
# What tells two items with one name apart, such as the subnets called default.
ITEM_FIELDS = ("RuleName", "Role", "VaultName", "VNetName", "ResourceGroup")
UNKNOWN = "Unknown"  # what the collector writes when it could not read a soft delete setting
HERE, THERE = "this table", "that table"  # what a note calls its table, below it and in front of Appendix C
Note = Callable[[str], str]  # the text of a note, given one of these


@dataclass(frozen=True)
class _Item:
    """One finding of the report, from a check or from the consultant."""
    id: str
    title: str
    section: str
    severity: str
    affected: str
    control: str
    ncsc: list[str]
    why: list[str]
    wording: Finding | ConsultantFinding
    links: list[tuple[str, str]]
    links_label: str
    source: str = ""  # the check that the rows come from
    check: Check | None = None  # None when the consultant gave no evidence
    columns: list[Column] = field(default_factory=list)
    accepted: list[tuple[AcceptedRisk, Row]] = field(default_factory=list)


@dataclass(frozen=True)
class _Listing:
    title: str
    headers: list[str]
    rows: list[list]
    weights: list[float]
    note: Note


def render(engagement: Engagement, findings: Findings, evidence: Evidence, catalog: Catalog, brand: Brand,
           template: Template | None = None) -> WordDocument:
    """The finished report. The inputs must have passed validate(). `template` is the opened template
    of the brand, for a caller that has opened it to show the text it keeps."""
    template = template or open_template(brand)
    doc, document = template.doc, engagement.document
    fill_tokens(doc, {
        "title": document.title, "client": engagement.client.name, "version": document.version,
        "status": document.status, "date": format_date(document.date), "author": document.author,
        "consultancy": engagement.consultancy_name, "reference": engagement.client.reference}, brand.logo)
    _Report(engagement, findings, evidence, catalog, brand, template).write()
    doc.core_properties.author = one_line(document.author)[:255]  # the file format allows no more
    doc.core_properties.created = datetime.combine(document.date, time())
    # Until Word has filled in the contents list, Word does so when the report is opened.
    doc.settings.element.insert_element_before(
        parse_xml(f'<w:updateFields {nsdecls("w")} w:val="true"/>'), "w:footnotePr", "w:endnotePr", "w:compat", "m:mathPr",
        "w:themeFontLang", "w:clrSchemeMapping", "w:decimalSymbol", "w:listSeparator")
    return doc


def to_bytes(doc: WordDocument, day: date) -> bytes:
    """The file. Its parts carry the date of the document, not the time of the build."""
    saved, out = io.BytesIO(), io.BytesIO()
    doc.save(saved)
    with zipfile.ZipFile(saved) as old, zipfile.ZipFile(out, "w") as new:
        for name in old.namelist():
            entry = zipfile.ZipInfo(name, (day.year, day.month, day.day, 0, 0, 0))
            new.writestr(entry, old.read(name), zipfile.ZIP_DEFLATED)
    return out.getvalue()


def file_name(engagement: Engagement) -> str:
    """Client, title, month and version, without the characters that Windows does not allow. Long
    names are cut, so that the path stays within what Word can open."""
    def allowed(text: str, limit: int) -> str:
        text = "".join(c for c in text if c not in '<>:"/\\|?*' and (c.isprintable() or c.isspace()))
        return " ".join(text.split())[:limit].strip()

    document = engagement.document
    parts = (allowed(engagement.client.name, 60), allowed(document.title, 60), f"{document.date:%b %Y}",
             f"v{allowed(document.version, 20)}")
    return " - ".join(filter(None, parts)) + ".docx"


def _join(items: list[str]) -> str:
    """'A, B and C'"""
    return " and ".join(filter(None, [", ".join(items[:-1]), *items[-1:]]))


def _sentence(text: str) -> str:
    """The text with a full stop, unless it ends in punctuation, also inside quotes or brackets."""
    text = text.strip()
    return text if text.rstrip("\"')]\u2019\u201d").endswith(tuple(".!?:;,\u2026")) else f"{text}."


def _no_note(table: str) -> str:
    return ""


def _heading_of(name: str) -> str:
    """'AllowBlobPublicAccess' as 'Allow blob public access', for a field that has no heading of ours."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name).capitalize()


class _Report:
    def __init__(self, engagement, findings, evidence, catalog, brand: Brand, template: Template):
        self.engagement, self.findings, self.evidence, self.catalog = engagement, findings, evidence, catalog
        self.look, self.logo, self.own_cover = template.look, brand.logo, not template.has_marker
        self.w = Writer(template.doc, template.look, template.at)
        self.subscriptions = evidence.run["subscriptions"]
        self.multi = len(self.subscriptions) > 1
        self.names = {str(v) for check in evidence.checks.values() for row in check.rows for key in NAME_FIELDS
                      if (v := row.values.get(key)) and len(str(v)) > 3}
        self.items = {id: self._from_check(id, f) for id, f in findings.findings.items() if f.include}
        self.items |= {id: self._from_consultant(id, f) for id, f in findings.consultant_findings.items() if f.include}
        order = [*catalog.entries, *findings.consultant_findings]
        self.items = {id: self.items[id] for id in order if id in self.items}
        self.worst_first = sorted(self.items.values(), key=lambda i: SEVERITY_ORDER.index(i.severity))
        self.results = {id: self._result(id) for id in catalog.entries}
        self.missing = [id for id, (result, _) in self.results.items() if result == NOT_ASSESSED]
        self.partly = [id for id, (result, _) in self.results.items()
                       if result not in (NOT_ASSESSED, LEFT_OUT) and unread(id, evidence)]
        self.cut = cut_subscriptions(evidence)
        self.cut_shown = bool(self.cut) and any(i.source == CPU_CHECK for i in self.items.values())
        self.cut_note = (f"lists at most {evidence.run['parameters']['cpuTopNPerSubscription']} virtual "
                         "machines for each subscription, the busiest ones, so more may be affected.")
        self.long: list[_Listing] = []  # the tables for Appendix C

    def write(self) -> None:
        if self.own_cover:
            self.cover()
        self.w.text("Contents", HC_HEADING)
        self.w.field(r'TOC \o "1-2" \h \z \u')  # \u brings in the appendices, by the level of their style
        self.document_control()
        self.executive_summary()
        self.introduction()
        self.all_findings()
        for section in self.catalog.sections:
            self.area(section)
        self.principles()
        self.coverage()
        self.full_tables()
        self.w.finish()

    # ---------- what the evidence says

    def _from_check(self, id: str, finding: Finding) -> _Item:
        entry, check = self.catalog.entries[id], self.evidence.checks[id]
        accepted = accepted_rows(finding, check)
        control = [f"NCSC {', '.join(entry.ncsc)}"] if entry.ncsc else []
        control += [f"MCSB {entry.mcsb}"] if entry.mcsb else []
        titles = PRESENTATION["referenceTitles"]
        return _Item(
            id, entry.title, entry.section, finding.severity,
            affected(check, entry, self.evidence) + (f", {len(accepted)} accepted" if accepted else ""),
            ", ".join(control), entry.ncsc, [entry.justification], finding,
            # A title of Microsoft's ends with the name of the product.
            [(titles.get(url, url).rsplit(" - ", 1)[0], url) for url in entry.references], "Microsoft guidance: ",
            id, check, columns(id, self.multi), accepted)

    def _from_consultant(self, id: str, finding: ConsultantFinding) -> _Item:
        source, check, shown, count = "", None, [], finding.affected
        if finding.query:
            source, check = finding.query.source, consultant_check(id, finding, self.evidence)
            count = affected(check, self.catalog.entries[source], self.evidence)
            shown = columns(source, self.multi)
            if finding.query.columns:
                known = {c.field: c for c in columns(source, True)}
                wanted = list(finding.query.columns)
                if self.multi and "SubscriptionName" not in wanted:
                    wanted.insert(0, "SubscriptionName")
                shown = [known.get(name) or Column(name, _heading_of(name), 4) for name in wanted]
        return _Item(id, finding.title, finding.section, finding.severity, count,
                     f"NCSC {', '.join(finding.ncsc)}" if finding.ncsc else "", finding.ncsc, [finding.why], finding,
                     [(r.title, r.url) for r in finding.references], "References: ", source, check, shown)

    def _result(self, id: str) -> tuple[str, str]:
        """The result of a check and what it affects. Nothing that was not read counts as passed."""
        entry, check = self.catalog.entries[id], self.evidence.checks.get(id)
        if id in self.items:
            return FINDING, self.items[id].affected
        if unassessed(check):
            return NOT_ASSESSED, ""
        if check.status == "Info":
            return LIST_ONLY, f"{len(check.rows) or 'None'} listed"
        if check.status == "NotApplicable":
            return NOTHING_TO_ASSESS, ""
        return LEFT_OUT if check.status == "Fail" else PASSED, affected(check, entry, self.evidence)

    def _quiet(self, ids: list[str]) -> str:
        """What to say about checks that have no finding in the report."""
        results = {self.results[id][0] for id in ids}
        if LEFT_OUT in results:
            return "See Appendix B"
        if NOT_ASSESSED in results:
            return NOT_ASSESSED if results == {NOT_ASSESSED} else "Not fully assessed"
        return NOTHING_TO_ASSESS if results == {NOTHING_TO_ASSESS} else "No finding"

    def _checks(self, section: str | None = None, kind: str = "check") -> list[str]:
        return [id for id, e in self.catalog.entries.items() if e.kind == kind and section in (None, e.section)]

    def _cell(self, source: str, name: str, row: Row) -> str:
        value = row.values.get(name)
        if name == "SubscriptionName" and not value:
            value = subscription_name(row.subscription_id, self.evidence)
        return Unlinked(display(source, name, value, self.evidence, row))

    def _note(self, source: str, check: Check) -> Note:
        """What to say with a table that may not show everything."""
        def note(table: str) -> str:
            parts = [f"The collector could not read everything, so items may be missing from {table}. Appendix B lists "
                     "what it could not read."] if check.not_assessed else []
            return " ".join(parts + ([f"The collector {self.cut_note}"] if source == CPU_CHECK and self.cut else []))
        return note

    # ---------- blocks

    def _text(self, *texts: str, style: str = "Normal") -> None:
        for text in texts:
            if text.strip():
                self.w.text(text, style, frozenset(name for name in self.names if name in text))

    def _table(self, title: str, headers, rows, weights, caption: str = "", **options) -> None:
        if caption:
            self.w.text(caption, HC_CAPTION)
        self.w.table(headers, rows, weights, title=title, **options)

    def _listing(self, title: str, headers, rows, weights, caption: str = "", moved: str = "",
                 note: Note = _no_note) -> None:
        """A table from the evidence: here when it is short, and in Appendix C when it is long."""
        if len(rows) <= BODY_ROWS:
            self._table(title, headers, rows, weights, caption or title)
            self._text(note(HERE), style=HC_NOTE)
            return
        self.long.append(_Listing(title, headers, rows, weights, note))
        self.w.text(moved or f'The table "{title}" has {len(rows)} rows and is in Appendix C.', HC_NOTE)
        if note(THERE):  # on the same page as the line above
            Paragraph(self.w.added[-1], None).paragraph_format.keep_with_next = True
            self._text(note(THERE), style=HC_NOTE)
            Paragraph(self.w.added[-1], None).paragraph_format.keep_together = True

    def _evidence(self, source: str, rows: list[Row], shown: list[Column], title: str, **options) -> None:
        cells = [[self._cell(source, c.field, row) for c in shown] for row in rows]
        self._listing(title, [c.heading for c in shown], cells, [c.weight for c in shown], **options)

    # ---------- the front

    def cover(self) -> None:
        document, client = self.engagement.document, self.engagement.client
        if self.logo:
            self.w.text("", HC_COVER_DETAIL)
            Paragraph(self.w.added[-1], None).add_run()._r.append(
                cover_logo(self.w.doc, self.logo, self.engagement.consultancy_name))
            Paragraph(self.w.added[-1], None).paragraph_format.space_after = Pt(24)
        self.w.text(document.title, HC_COVER_TITLE)
        Paragraph(self.w.added[0], None).paragraph_format.space_before = Twips(self.w.text_height // 4)
        self.w.text(client.name, HC_COVER_SUBTITLE)
        self.w.added[-1].pPr.append(parse_xml(
            f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="18" w:space="14" w:color="{self.look.accent}"/>'
            "</w:pBdr>"))
        author = ", ".join(filter(None, [document.author, self.engagement.consultancy_name]))
        lines = [format_date(document.date), f"{document.status}, version {document.version}",
                 f"Reference {client.reference}" if client.reference else "", f"Prepared by {author}",
                 f"Reviewed by {self.findings.reviewed_by}" if document.status == "Final" else ""]
        for line in filter(None, lines):
            self.w.text(line, HC_COVER_DETAIL)

    def document_control(self) -> None:
        engagement = self.engagement
        self.w.heading("Document Control", 1, new_page=True)
        self.w.text(f"{self.findings.reviewed_by} reviewed this version of the report."
                    if engagement.document.status == "Final" else "This version of the report is a draft.")
        self.w.text("Revision history", HC_LABEL)
        self._table("Revision history", ["Version", "Date", "Author", "Change"],
                    [[r.version, format_date(r.date), r.author, r.change] for r in engagement.revisions],
                    [2, 3.6, 4, 7])
        people = [(p, "Approval") for p in engagement.approvers]
        people += [(p, "For information") for p in engagement.distribution]
        if people:
            self.w.text("Approval and distribution", HC_LABEL)
            self._table("Approval and distribution", ["Organisation", "Purpose", "Name", "Title", "Signature and date"],
                        [[p.organisation, p.type or purpose, p.name, p.title, ""] for p, purpose in people],
                        [3.2, 3, 3.4, 3, 4])
            for row in Table(self.w.added[-1], None).rows[1:]:
                row.height = Cm(1.1)  # room to sign

    def executive_summary(self) -> None:
        self.w.heading("Executive Summary", 1, new_page=True)
        self._text(*self.findings.opening)
        rows, total = [], [0] * 4
        for section in self.catalog.sections:
            found = [i.severity for i in self.items.values() if i.section == section]
            numbers = [*map(found.count, SEVERITY_ORDER), len(found)]
            total = [a + b for a, b in zip(total, numbers)]
            rows.append([section, *(numbers if found else ["", "", "", self._quiet(self._checks(section))])])
        self._table("Findings by area", ["Area", *(self.look.severity[s][0] for s in SEVERITY_ORDER), "Findings"],
                    [*rows, ["Total", *total]], [7.4, 2.2, 2.2, 2.2, 2.6], "Findings by area", center=(1, 2, 3, 4),
                    total=True)
        missing, partly = ([id for id in ids if id in self._checks()] for ids in (self.missing, self.partly))
        lists = [i.id for i in self.items.values()  # a finding on a check that was read in part is in partly
                 if i.id not in self.catalog.entries and i.source not in self._checks() and i.check
                 and i.check.not_assessed]
        doubts = [f"Checks not assessed: {len(missing)}. Checks read only in part: {len(partly)}."
                  ] if missing or partly else []
        doubts += [f"Findings on a list that was read only in part: {', '.join(lists)}."] if lists else []
        doubts += [f"{CPU_CHECK} lists only the busiest virtual machines, so more may be affected."
                   ] if self.cut_shown else []
        if doubts:
            self.w.text(f"These numbers may not be complete. {' '.join(doubts)} Appendix B gives the reasons.", HC_NOTE)
        left_out = [result for result, _ in self.results.values()].count(LEFT_OUT)
        if left_out:
            self.w.text(("1 check failed and is" if left_out == 1 else f"{left_out} checks failed and are")
                        + " not in this report. See Appendix B.", HC_NOTE)
        if self.findings.priorities:
            self.w.heading("What to fix first", 3)
            texts = []
            for priority in self.findings.priorities:
                texts.append(_sentence(priority.text) + (f" See {_join(priority.checks)}." if priority.checks else ""))
            self.w.numbered(texts, frozenset(name for name in self.names if any(name in t for t in texts)))

    def introduction(self) -> None:
        engagement, tool, checks = self.engagement, self.evidence.tool["name"], len(self._checks())
        self.w.heading("Introduction", 1, new_page=True)
        self.w.heading("Purpose and scope", 2)
        what = (f"{len(self.subscriptions)} Azure subscriptions compare" if len(self.subscriptions) != 1
                else f"the Azure subscription {subscription_name(self.subscriptions[0]['id'], self.evidence)} compares")
        self.w.text(Unlinked(f"This report shows how {what} with {checks} checks for governance, compute, storage, "
                             "networking, backup, identity and security. It lists what does not meet a check, why "
                             "that matters and what to do about it."))
        self.w.text("The report covers only what those checks read. It is not a penetration test, a cost review or a "
                    "full audit. Appendix B lists every check with its result.")
        self._bullets("In scope", engagement.included)
        self._bullets("Out of scope", engagement.excluded)
        if engagement.requirements or engagement.assumptions:
            self.w.heading("Requirements and assumptions", 2)
            self._bullets("Requirements", engagement.requirements)
            self._bullets("Assumptions", engagement.assumptions)
        self.w.heading("Method", 2)
        self.method(tool)
        self.w.heading("Environment summary", 2)
        self._text(*self.findings.environment_summary)
        self._table("Resources the collector found", ["Resource", "Count"], self._resources(), [10.6, 6],
                    "Resources the collector found")

    def _bullets(self, label: str, entries: list[str]) -> None:
        if entries:
            self.w.text(label, HC_LABEL)
            self._text(*entries, style="List Bullet")

    def method(self, tool: str) -> None:
        run, plural = self.evidence.run, "s" if len(self.subscriptions) != 1 else ""
        exception = any(i.check is None for i in self.items.values())
        self.w.text(f"The evidence comes from the {tool} PowerShell module, called the collector in this report. It "
                    f"read the subscription{plural} and wrote the results to an evidence file. The collector only "
                    "reads, so it changed nothing in Azure. The numbers in the tables of this report come from that "
                    "file"
                    + (", except in a finding that says it is an observation by the consultant." if exception else "."))
        if any(id not in self.catalog.entries for id in self.items):
            self.w.text("Findings whose ID starts with CON were added by the consultant. No check in the catalog "
                        "tests for them.")
        subscriptions = self.evidence.checks.get("GOV-001")
        if self.multi and subscriptions and len(subscriptions.rows) == len(self.subscriptions):
            shown = f"{len(self.subscriptions)}, listed in the section {self.catalog.entries['GOV-001'].section}"
        else:
            names = {s["id"]: subscription_name(s["id"], self.evidence) for s in self.subscriptions}
            shown = [Unlinked(id if name == id else f"{name} ({id})") for id, name in names.items()]
        started = datetime.fromisoformat(run["startedUtc"].replace("Z", "+00:00"))
        parameters, limit = run["parameters"], run["parameters"]["cpuTopNPerSubscription"]
        rows = [["Subscriptions" if plural else "Subscription", shown],
                ["Collector", f"{tool} {self.evidence.tool['version']}"],
                ["Check catalog", self.evidence.catalog_version],
                ["Run started", f"{format_date(started)}, {started:%H:%M} UTC"],
                ["Tenant ID", run["tenantId"]], ["Run by", Unlinked(run["executedBy"])],
                ["Required tags", Unlinked(", ".join(parameters["requiredTags"]) or "None given")],
                ["High CPU threshold", f"{parameters['cpuHighThresholdPercent']}%"
                 + (f", with at most {limit} virtual machines listed for each subscription" if limit > 0 else "")]]
        if production_only(self.evidence):
            rows.append(["Management locks", "Checked on production resource groups only"])
        self._table("How the evidence was collected", ["Item", "Value"], rows, [4.4, 12.2])

    def _resources(self) -> list[list[str]]:
        rows = []
        for name, id in RESOURCES:
            check, count = self.evidence.checks.get(id), 0
            if check:
                count = len(check.rows) if check.evaluated is None else check.evaluated
            if check is None or check.status == "NotAssessed" or check.not_assessed:
                count = f"At least {count}" if count else "Not known"
            if id == LOCK_CHECK and production_only(self.evidence):
                name = "Production resource groups"
            rows.append([name, count])
        return rows

    # ---------- the findings

    def all_findings(self) -> None:
        label = {name: style[0] for name, style in self.look.severity.items()}
        self.w.heading("Findings and Recommendations", 1)
        self.w.text("Each finding has one of three severities. Work through them in that order.")
        self._table("Severities", ["Severity", "Meaning"],
                    [[s, MEANING[s].format(label=label[s])] for s in SEVERITY_ORDER], [2.4, 14.2], severity_col=0)
        if self.items:
            self._table("All findings", ["ID", "Severity", "Finding", "Affected", "Area"],
                        [[i.id, i.severity, i.title, i.affected, i.section] for i in self.worst_first],
                        [1.9, 1.9, 5.8, 3.4, 3.6], "All findings, most severe first", severity_col=1, splits=True)
            self.where_they_meet(label["Red"])
        else:
            self.w.text("This report has no findings.")
        if self.findings.action_plan:
            self.w.heading("Action plan", 2)
            self.w.text("The steps are in a suggested order. Some must wait for others, as the table shows. Agree an "
                        "owner and a date for each step.")
            self._table("Action plan", ["Step", "Action", "After step", "Findings", "Owner", "Date"],
                        [[n, a.action, ", ".join(map(str, a.after)), ", ".join(a.findings), "", ""]
                         for n, a in enumerate(self.findings.action_plan, 1)], [1.2, 7.3, 1.4, 1.9, 2.7, 2.1],
                        center=(0, 2))
        self.accepted_exceptions()
        self.not_confirmed()

    def where_they_meet(self, red: str) -> None:
        self.w.heading("Where the findings meet", 2)
        groups = hot_groups({i.id: i.severity for i in self.items.values()},
                            {i.id: i.check.rows for i in self.items.values() if i.check})
        if not groups:
            self.w.text("No resource group appears in three or more findings.")
            return
        self.w.text("Some resource groups appear in three or more findings. Start with the groups at the top of the "
                    "table. Findings that apply to a whole subscription are not counted.")
        self._by_subscription("Where the findings meet", ["Resource group", "Findings", red, "Which findings"],
                              [(g.subscription, [Unlinked(g.name), len(g.finding_ids), g.red, ", ".join(g.finding_ids)])
                               for g in groups], [5.6, 1.8, 1.4, 7.8], caption="Resource groups with the most findings")

    def _by_subscription(self, title: str, headers: list, rows: list[tuple[str, list]], weights: list,
                         **options) -> None:
        """A table whose rows belong to a subscription, which it names when there are several."""
        cells = [row for _, row in rows]
        if self.multi:
            headers, weights = ["Subscription", *headers], [3.5, *weights]
            cells = [[Unlinked(subscription_name(id, self.evidence)), *row] for id, row in rows]
        self._listing(title, headers, cells, weights, **options)

    def accepted_exceptions(self) -> None:
        rows = []
        for item in self.worst_first:
            for risk, row in item.accepted:
                name = [self._cell(item.id, columns(item.id, False)[0].field, row)]
                name += [self._cell(item.id, f, row) for f in ITEM_FIELDS if row.values.get(f)]
                name += [self._cell(item.id, "SubscriptionName", row)] if self.multi else []
                rows.append([item.id, list(dict.fromkeys(name)), risk.reason, risk.accepted_by,
                             format_date(risk.review_date)])
        if not rows:
            return
        self.w.heading("Accepted exceptions", 2)
        self.w.text("The people named here accepted these risks. An accepted item still counts in its finding, and the "
                    "severity stays the same. Look at each item again by the date shown.")
        self._listing("Accepted exceptions", ["Finding", "Accepted item", "Reason", "Accepted by", "Review by"], rows,
                      [1.9, 4.6, 5, 2.7, 2.4], caption="Accepted items")

    def not_confirmed(self) -> None:
        questions = self.findings.open_questions
        if not (questions or self.missing or self.partly or self.cut_shown):
            return
        self.w.heading("What this report could not confirm", 2)
        if questions:
            self.w.text("The evidence does not answer these questions. Answer them before you treat the related area "
                        "as safe.")
            self._table("Open questions", ["Question", "How to find out", "Related to"],
                        [[q.question, q.how, q.related] for q in questions], [5.8, 8.4, 2.4])
        if self.missing:
            self.w.text(f"Not assessed: {', '.join(self.missing)}. The report does not say whether anything is wrong "
                        "there.")
        if self.partly:
            self.w.text(f"Read only in part: {', '.join(self.partly)}. There may be more to find than the "
                        "report lists.")
        if self.cut_shown:
            self.w.text(f"{CPU_CHECK} {self.cut_note}")
        if self.missing or self.partly:
            self.w.text("Appendix B gives the reasons.")

    # ---------- one section for each area

    def area(self, section: str) -> None:
        self.w.heading(section, 1, new_page=section == self.catalog.sections[0])
        self._text(*self.findings.sections.get(section, []))
        missing = [id for id in self.missing if self.catalog.entries[id].section == section]
        if missing:
            self.w.text(f"Not assessed in this area: {', '.join(missing)}. Appendix B gives the reasons.", HC_NOTE)
        for id in self._checks(section, "inventory"):
            check = self.evidence.checks.get(id)
            if check and check.rows:
                self._evidence(id, check.rows, columns(id, self.multi),
                               LIST_TITLES[id][self.multi] if id in LIST_TITLES else self.catalog.entries[id].title,
                               note=self._note(id, check))
        if section == "Business Continuity":
            self.recovery()
        for item in self.items.values():
            if item.section == section:
                self.finding(item)

    def recovery(self) -> None:
        rows, storage = recovery_table(self.evidence), self.evidence.checks.get("STG-001")
        if not rows:
            if "STG-001" in self.missing:
                self.w.text("The collector could not read the storage accounts, so there is no table of recovery "
                            "settings.", HC_NOTE)
            return
        places = list(dict.fromkeys(subscription_name(gap["subscriptionId"], self.evidence)
                                    for gap in storage.not_assessed))

        def note(table: str) -> str:
            notes = [f"The collector could not read everything about storage in {_join(places)}. Accounts there may be "
                     f"missing from {table}."] if places else []
            if any(row.soft_delete == UNKNOWN for row in rows):
                notes.append(f'"{UNKNOWN}" means that the collector could not read the soft delete setting.')
            if any(row.lock == NOT_CHECKED for row in rows):
                notes.append(f'"{NOT_CHECKED}" means that the collector did not find out whether the group has a '
                             "management lock.")
            return Unlinked(" ".join(notes))

        self._by_subscription(
            "Recovery settings of each storage account",
            ["Storage account", "Resource group", "Copies kept in", "Soft delete", "Lock on group"],
            [(r.subscription_id, [Unlinked(r.account), Unlinked(r.resource_group), r.copies, r.soft_delete, r.lock])
             for r in rows], [4.6, 5, 2.8, 2.2, 2], note=note)

    def finding(self, item: _Item) -> None:
        self.w.heading(item.title, 2, bookmark=item.id)
        self._table(f"{item.id}: summary", ["ID", "Severity", "Affected", "Control reference"],
                    [[item.id, item.severity, item.affected, item.control or "None"]], [2.2, 2.2, 6.2, 6],
                    severity_col=1)
        for paragraph in self.w.added[-1].iter(P):  # the table stays with the text below it
            paragraph.get_or_add_pPr().keepNext_val = True
        default = self.catalog.entries[item.id].severity if item.id in self.catalog.entries else None
        if lowered(item.severity, default):
            label = {name: style[0] for name, style in self.look.severity.items()}
            self._text(f"The default severity of this check is {label[default]}. The consultant set it to "
                       f"{label[item.severity]} for this report. Reason: {_sentence(item.wording.severity_reason)}",
                       style=HC_NOTE)
            Paragraph(self.w.added[-1], None).paragraph_format.keep_with_next = True
        for label, texts in (("What we found", item.wording.observation), ("Why it matters", item.why),
                             ("Recommendation", item.wording.recommendation)):
            self.w.text(label, HC_LABEL)
            self._text(*texts)
        if item.check is None:
            self.w.text("This is an observation by the consultant. The evidence file does not hold it.", HC_NOTE)
        else:
            self._evidence(item.source, item.check.rows, item.columns, f"{item.id}: {item.title}",
                           caption="Evidence from the collector",
                           moved=f"The {len(item.check.rows)} affected items are listed in Appendix C.",
                           note=self._note(item.source, item.check))
        if item.accepted:
            self.w.text(f"Accepted: {len(item.accepted)} of the {len(item.check.rows)} items. The section \"Accepted "
                        "exceptions\" gives the reasons and the review dates.", HC_NOTE)
        self.w.source_links(item.links, item.links_label)

    # ---------- the appendices

    def principles(self) -> None:
        self.w.appendix("NCSC Cloud Security Principles")
        self.w.text("The table maps the findings to the 14 cloud security principles of the UK National Cyber Security "
                    "Centre. A principle with no finding is not proof of compliance, because the checks cover only "
                    "part of each principle.")

        def about(references: list[str], principle: int) -> bool:  # "CSP 5.3" is a part of principle 5
            return any((m := re.search(r"\d+", r)) and int(m[0]) == principle for r in references)

        rows = []
        for number, name in enumerate(PRINCIPLES, 1):
            found = [i.id for i in self.items.values() if about(i.ncsc, number)]
            checks = [id for id, e in self.catalog.entries.items() if about(e.ncsc, number)]
            state = ", ".join(found) or (self._quiet(checks) if checks else "No check covers this principle")
            if found and any(id in self.missing for id in checks):
                state = [state, "Not fully assessed"]
            rows.append([number, name, state])
        self._table("Cloud security principles", ["No.", "Principle", "Findings"], rows, [1.4, 6.6, 8.6])

    def coverage(self) -> None:
        self.w.appendix("Check coverage")
        self.w.text(f'Every check in the catalog, with its result. "{NOTHING_TO_ASSESS}" means that there was nothing '
                    f'for the check to look at. "{LIST_ONLY}" means that the check lists what exists, for example the '
                    f'storage accounts, and has no pass or fail. "{NOT_ASSESSED}" means that the collector could not '
                    "read what the check needs, so it has neither passed nor failed.")
        if any(result == LEFT_OUT for result, _ in self.results.values()):
            self.w.text(f'"{LEFT_OUT}" means that the check found something and the consultant left it out of '
                        "the report.")
        self.w.text("On storage accounts that support file shares, STG-004 reads the soft delete setting for file "
                    "shares. It does not show whether soft delete is on for blobs.")
        if any(id not in self.catalog.entries for id in self.items):
            self.w.text("Findings added by the consultant are not checks, so they are not in this table.")
        if self.cut:
            reached = "1 subscription" if self.cut == 1 else f"{self.cut} subscriptions"
            self.w.text(f"{CPU_CHECK} {self.cut_note} The list reached that limit in {reached}.")
        if production_only(self.evidence):
            self.w.text(f"{LOCK_CHECK} covers production resource groups only, as the criteria file asked. The "
                        "collector did not check other resource groups for locks.")
        rows, reasons = [], []
        for id, (result, count) in self.results.items():
            gaps = unread(id, self.evidence)
            if gaps and result != NOT_ASSESSED:
                result += ", read in part"
            rows.append([id, self.catalog.entries[id].title, result, count])
            reasons += [[id, Unlinked(what or "The whole check"), Unlinked(shortened(why, None))] for what, why in gaps]
        self._table("Check coverage", ["ID", "Check", "Result", "Affected"], rows, [1.9, 7.2, 2.9, 4.6], splits=True)
        if reasons:
            self._table("What could not be read", ["ID", "Not read", "Reason"], reasons, [1.9, 5.7, 9],
                        "What could not be read, and why")

    def full_tables(self) -> None:
        if not self.long:
            return
        self.w.appendix("Full evidence tables")
        self.w.text("Tables with more than ten rows are listed here instead of in the body of the report.")
        for listing in self.long:
            self.w.heading(listing.title, 3)
            self._table(listing.title, listing.headers, listing.rows, listing.weights)
            self._text(listing.note(HERE), style=HC_NOTE)
