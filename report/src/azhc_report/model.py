"""Loads and checks the inputs and turns them into typed objects."""
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import jsonschema
from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError, SafeConstructor
from ruamel.yaml.error import MarkedYAMLError, YAMLError

# The builder runs from a clone of the repository: the catalog and the schemas are read from there.
_REPO = Path(__file__).resolve().parents[3]
_PACKAGE = Path(__file__).resolve().parent
DEFAULT_CATALOG = _REPO / "src" / "AzHealthCheck" / "catalog" / "checks.json"
PRESENTATION = json.loads((_PACKAGE / "data" / "presentation.json").read_text(encoding="utf-8"))


class InputError(Exception):
    """An input the builder cannot use. The message names the file, the field and what to do."""


@dataclass(frozen=True)
class Row:
    subscription_id: str
    resource_id: str | None
    values: dict


@dataclass(frozen=True)
class Check:
    id: str
    status: str
    evaluated: int | None
    rows: list[Row]
    not_assessed: list[dict]


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    section: str
    title: str
    kind: str
    severity: str | None
    ncsc: list[str]
    mcsb: str | None
    criterion: str
    justification: str
    recommendation: str
    references: list[str]


@dataclass(frozen=True)
class Evidence:
    run: dict
    tool: dict
    catalog_version: str
    checks: dict[str, Check]


@dataclass(frozen=True)
class Catalog:
    version: str
    sections: list[str]
    entries: dict[str, CatalogEntry]


@dataclass(frozen=True)
class Client:
    name: str
    short_name: str
    reference: str


@dataclass(frozen=True)
class DocumentInfo:
    title: str
    version: str
    status: str  # "Draft" or "Final"
    date: date
    author: str


@dataclass(frozen=True)
class Revision:
    version: str
    date: date
    author: str
    change: str


@dataclass(frozen=True)
class Person:
    organisation: str
    name: str
    title: str
    type: str


@dataclass(frozen=True)
class Engagement:
    client: Client
    consultancy_name: str
    document: DocumentInfo
    revisions: list[Revision]
    approvers: list[Person]
    distribution: list[Person]
    included: list[str]
    excluded: list[str]
    requirements: list[str]
    assumptions: list[str]


@dataclass(frozen=True)
class Priority:
    text: str
    checks: list[str]


@dataclass(frozen=True)
class AcceptedRisk:
    resource: str
    reason: str
    accepted_by: str
    review_date: date


@dataclass(frozen=True)
class Finding:
    include: bool
    severity: str
    rows: int  # basis: the numbers the wording was written for
    evaluated: int | None
    recheck: bool
    observation: list[str]
    recommendation: list[str]
    exceptions: list[AcceptedRisk]


@dataclass(frozen=True)
class Reference:
    title: str
    url: str


@dataclass(frozen=True)
class EvidenceQuery:
    source: str  # "from" in the file: the check whose rows are searched
    where: dict
    columns: list[str]


@dataclass(frozen=True)
class ConsultantFinding:
    title: str
    section: str
    severity: str
    include: bool
    affected: str  # empty when there is a query
    ncsc: list[str]
    references: list[Reference]
    why: str
    observation: list[str]
    recommendation: list[str]
    query: EvidenceQuery | None  # "evidence" in the file


@dataclass(frozen=True)
class Action:
    action: str
    findings: list[str]
    after: list[int]  # step numbers, the first step is 1


@dataclass(frozen=True)
class OpenQuestion:
    question: str
    how: str
    related: str


@dataclass(frozen=True)
class Findings:
    format_version: str
    evidence_started_utc: str
    catalog_version: str
    reviewed_by: str | None
    opening: list[str]
    priorities: list[Priority]
    environment_summary: list[str]
    sections: dict[str, list[str]]
    findings: dict[str, Finding]
    consultant_findings: dict[str, ConsultantFinding]
    action_plan: list[Action]
    open_questions: list[OpenQuestion]


@dataclass(frozen=True)
class SeverityStyle:
    label: str
    colour: str  # six hex digits without "#", or empty


@dataclass(frozen=True)
class Brand:
    template: Path | None
    logo: Path | None
    accent: str
    accent_text: str
    severity: dict[str, SeverityStyle]  # always Red, Amber and Green


def _read_json(path: Path, fix: str):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as e:
        raise InputError(f"{path}: the file cannot be read ({e.strerror}). {fix}") from e
    except ValueError as e:  # bad JSON or bad encoding
        raise InputError(f"{path}: the file is not UTF-8 JSON ({e}). {fix}") from e


def _validate(data, schema_name: str, path: Path, fix: str) -> None:
    schema = json.loads((_REPO / "schemas" / schema_name).read_text(encoding="utf-8-sig"))
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker(["date"]))
    errors = list(validator.iter_errors(data))
    # A mistyped field name also leaves a required field missing. Naming the typing mistake helps more.
    unknown = [e for e in errors if e.validator == "additionalProperties"]
    error = jsonschema.exceptions.best_match(unknown or errors)
    if error:
        field = "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in error.absolute_path)
        field = field.removeprefix(".") or "(whole file)"
        message = error.message[:200]
        if error.validator == "format":
            message = f"{error.instance!r} is not a date like 2027-06-30"
        elif error.validator == "pattern" and error.validator_value == r"\S":
            message = "it is empty"
        raise InputError(f"{path}: field {field}: {message}. {fix}")


def load_evidence(path: Path) -> Evidence:
    path = Path(path)
    fix = "Give the .evidence.json file that Invoke-AzHealthCheck wrote, unchanged."
    data = _read_json(path, fix)
    if isinstance(data, dict) and data.get("schemaVersion") != "1.0":
        raise InputError(f"{path}: field schemaVersion is {data.get('schemaVersion')!r}, "
                         f"and this builder reads '1.0'. {fix}")
    _validate(data, "evidence.schema.json", path, fix)
    if data["run"]["pseudonymised"]:
        raise InputError(f"{path}: field run.pseudonymised is true. This builder cannot read pseudonymised "
                         "evidence yet. Give an evidence file that is not pseudonymised.")
    checks = {}
    for c in data["checks"]:
        if c["id"] in checks:
            raise InputError(f"{path}: field checks lists {c['id']} more than once. {fix}")
        rows = [Row(r["subscriptionId"], r["resourceId"], r["values"]) for r in c["rows"]]
        checks[c["id"]] = Check(c["id"], c["status"], c["counts"]["evaluated"], rows, c["notAssessed"])
    return Evidence(data["run"], data["tool"], data["catalog"]["version"], checks)


def load_catalog(path: Path | None = None) -> Catalog:
    path = Path(path) if path else DEFAULT_CATALOG
    fix = "Run the builder from a complete clone of the Azure-HealthCheck repository."
    data = _read_json(path, fix)
    _validate(data, "catalog.schema.json", path, fix)
    entries = {}
    for c in data["checks"]:
        severity = PRESENTATION["checks"].get(c["id"], {}).get("severity", c["defaultRag"])
        entries[c["id"]] = CatalogEntry(
            c["id"], c["section"], c["title"], c["kind"], severity, c["ncsc"], c["mcsb"],
            c["criterion"], c["justification"], c["recommendation"], c["references"])
    return Catalog(data["version"], data["sections"], entries)


def check_versions(evidence: Evidence, catalog: Catalog) -> list[str]:
    """Returns warnings. A different major catalog version and unknown check IDs are refused."""
    found, own = evidence.catalog_version.split("."), catalog.version.split(".")
    text = (f"The evidence file was collected with check catalog {evidence.catalog_version} "
            f"(field catalog.version), and this builder has {catalog.version}.")
    if found[0] != own[0]:
        raise InputError(f"{text} Collect the evidence again, or use the builder from the same release "
                         "as the module.")
    unknown = sorted(set(evidence.checks) - set(catalog.entries))
    if unknown:
        raise InputError(f"{text} Field checks holds IDs that the builder does not know: {', '.join(unknown)}. "
                         "Update the report builder.")
    if found[1] != own[1]:
        return [f"{text} Check that the report covers the checks you expect."]
    return []


class _Float(float):
    """A number that remembers how it was typed, so that version 0.10 keeps its zero."""


class _Constructor(SafeConstructor):
    def typed_float(self, node):
        value = _Float(self.construct_yaml_float(node))
        value.text = node.value
        return value


# Dates stay text: the schema checks them and names the field when one is wrong.
_Constructor.add_constructor("tag:yaml.org,2002:timestamp", SafeConstructor.construct_yaml_str)
_Constructor.add_constructor("tag:yaml.org,2002:float", _Constructor.typed_float)


def _read_yaml(path: Path, fix: str):
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise InputError(f"{path}: the file cannot be read ({e.strerror}). {fix}") from e
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        line = raw[:e.start].count(b"\n") + 1
        raise InputError(f"{path}: line {line}: the file is not UTF-8 text. Save it as UTF-8. {fix}") from e
    yaml = YAML(typ="safe", pure=True)
    yaml.Constructor = _Constructor
    try:
        data = yaml.load(text)
        _check_keys(data, path, fix)
    except (MarkedYAMLError, DuplicateKeyError) as e:
        mark = e.problem_mark or e.context_mark
        raise InputError(f"{path}: line {mark.line + 1}: {e.problem[:200]}. {fix}") from e
    except YAMLError as e:  # a character that YAML does not allow
        line = text[:getattr(e, "position", 0)].count("\n") + 1
        raise InputError(f"{path}: line {line}: the file is not valid YAML. {fix}") from e
    except ValueError as e:  # a value that does not fit its YAML tag
        raise InputError(f"{path}: the file is not valid YAML ({e}). {fix}") from e
    except RecursionError as e:
        raise InputError(f"{path}: an anchor refers to itself, or the file is nested too deeply. {fix}") from e
    return {} if data is None else data


def _check_keys(node, path: Path, fix: str) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise InputError(f"{path}: the field name {key!r} is not text. {fix}")
            _check_keys(value, path, fix)
    elif isinstance(node, list):
        for item in node:
            _check_keys(item, path, fix)


def _blank(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _drop_blanks(node):
    """A blank left in a form is the same as no entry."""
    if isinstance(node, dict):
        found = {key: _drop_blanks(value) for key, value in node.items()}
        return {key: value for key, value in found.items() if not _blank(value)}
    if isinstance(node, list):
        return [item for item in map(_drop_blanks, node) if not (_blank(item) or item == {})]
    return node


def _version(value) -> str:
    return value.text if isinstance(value, _Float) else str(value)


def load_engagement(path: Path) -> Engagement:
    path = Path(path)
    fix = "Correct the engagement file. examples/engagement.example.yaml lists the fields."
    data = _drop_blanks(_read_yaml(path, fix))
    _validate(data, "engagement.schema.json", path, fix)
    client, document, scope = data["client"], data["document"], data.get("scope", {})

    def people(key):
        return [Person(p.get("organisation", ""), p.get("name", ""), p.get("title", ""), p.get("type", ""))
                for p in data.get(key, [])]

    return Engagement(
        Client(client["name"], client.get("shortName", ""), client.get("reference", "")),
        data.get("consultancy", {}).get("name", ""),
        DocumentInfo(document["title"], _version(document["version"]), document["status"],
                     date.fromisoformat(document["date"]), document["author"]),
        [Revision(_version(r["version"]), date.fromisoformat(r["date"]), r["author"], r["change"])
         for r in data["revisions"]],
        people("approvers"), people("distribution"),
        scope.get("included", []), scope.get("excluded", []),
        data.get("requirements", []), data.get("assumptions", []))


def _finding(f: dict) -> Finding:
    evaluated = f["basis"]["evaluated"]
    return Finding(
        f["include"], f["severity"], int(f["basis"]["rows"]), None if evaluated is None else int(evaluated),
        f.get("recheck", False), f.get("observation", []), f.get("recommendation", []),
        [AcceptedRisk(x["resource"], x["reason"], x["acceptedBy"], date.fromisoformat(x["reviewDate"]))
         for x in f.get("exceptions", [])])


def _consultant_finding(key: str, f: dict, path: Path, fix: str) -> ConsultantFinding:
    affected, query = f.get("affected", ""), f.get("evidence")
    field = f"{path}: field consultantFindings.{key}.affected"
    if query and affected.strip():
        raise InputError(f"{field}: the count comes from the evidence query. Remove affected. {fix}")
    if not query and not affected.strip():
        raise InputError(f"{field}: without an evidence query, say here what is affected. {fix}")
    return ConsultantFinding(
        f["title"], f["section"], f["severity"], f.get("include", True), affected, f.get("ncsc", []),
        [Reference(r["title"], r["url"]) for r in f.get("references", [])],
        f.get("why", ""), f.get("observation", []), f.get("recommendation", []),
        EvidenceQuery(query["from"], query["where"], query.get("columns", [])) if query else None)


def load_findings(path: Path) -> Findings:
    path = Path(path)
    fix = "Correct the findings file."
    data = _read_yaml(path, fix)
    _validate(data, "findings.schema.json", path, fix)
    summary = data.get("executiveSummary", {})
    return Findings(
        data["formatVersion"], data["evidence"]["startedUtc"], data["evidence"]["catalogVersion"],
        data.get("reviewedBy") or None,
        summary.get("opening", []),
        [Priority(p.get("text", ""), p.get("checks", [])) for p in summary.get("priorities", [])],
        data.get("environmentSummary", []),
        data.get("sections", {}),
        {key: _finding(f) for key, f in data["findings"].items()},
        {key: _consultant_finding(key, f, path, fix) for key, f in data.get("consultantFindings", {}).items()},
        [Action(a.get("action", ""), a.get("findings", []), [int(n) for n in a.get("after", [])])
         for a in data.get("actionPlan", [])],
        [OpenQuestion(q.get("question", ""), q.get("how", ""), q.get("related", ""))
         for q in data.get("openQuestions", [])])


def load_brand(path: Path | None) -> Brand:
    """The company's look. No file, or a blank field, leaves the choice to the template."""
    data, fix = {}, "Correct the brand file. examples/brand.example.yaml lists the fields."
    if path is not None:
        path = Path(path)
        data = _drop_blanks(_read_yaml(path, fix))
        _validate(data, "brand.schema.json", path, fix)

    def file(key: str, suffixes: tuple, wanted: str) -> Path | None:
        if key not in data:
            return None
        found = path.parent / data[key]
        if found.suffix.lower() not in suffixes:
            raise InputError(f"{path}: field {key}: {data[key]} is not accepted, use {wanted}. {fix}")
        if not found.is_file():
            raise InputError(f"{path}: field {key}: there is no file {found}. A relative path starts "
                             f"from the folder of the brand file. {fix}")
        return found

    def colour(value: str) -> str:
        return value.lstrip("#").upper()

    severity = data.get("severity", {})
    return Brand(
        file("template", (".docx", ".dotx"), ".docx or .dotx"),
        file("logo", (".png", ".jpg", ".jpeg"), "PNG or JPEG"),
        colour(data.get("accent", "")), colour(data.get("accentText", "")),
        {name: SeverityStyle(severity.get(name, {}).get("label", ""),
                             colour(severity.get(name, {}).get("colour", "")))
         for name in ("Red", "Amber", "Green")})
