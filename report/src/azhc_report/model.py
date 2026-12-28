"""Loads and checks the inputs and turns them into typed objects."""
import difflib
import json
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

import jsonschema
from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError, SafeConstructor
from ruamel.yaml.error import MarkedYAMLError, YAMLError

# The builder runs from a clone of the repository: the catalog and the schemas are read from there.
REPO = Path(__file__).resolve().parents[3]
_PACKAGE = Path(__file__).resolve().parent
DEFAULT_CATALOG = REPO / "src" / "AzHealthCheck" / "catalog" / "checks.json"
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
    tenant_id: str = ""  # optional: the evidence must come from it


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
    fingerprint: str = ""  # basis: which resources the wording was written for
    severity_reason: str = ""  # why the severity is lower than the default of the check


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
    # With a query, draft writes these, as in Finding. Without one there is nothing to compare.
    rows: int | None = None
    evaluated: int | None = None
    fingerprint: str = ""
    recheck: bool = False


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
    tenant_id: str = ""  # evidence.tenantId: whose findings these are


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


def _schema(name: str) -> dict:
    return json.loads((REPO / "schemas" / name).read_text(encoding="utf-8-sig"))


def _validate(data, schema_name: str, path: Path, fix: str) -> None:
    error = jsonschema.exceptions.best_match(jsonschema.Draft7Validator(_schema(schema_name)).iter_errors(data))
    if error:
        field = error.json_path.removeprefix("$").removeprefix(".") or "(whole file)"
        raise InputError(f"{path}: field {field}: {error.message[:200]}. {fix}")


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
    moved = PRESENTATION["movedPages"]
    for c in data["checks"]:
        references = list(dict.fromkeys(moved.get(url, url) for url in c["references"]))
        severity = PRESENTATION["checks"].get(c["id"], {}).get("severity", c["defaultRag"])
        entries[c["id"]] = CatalogEntry(
            c["id"], c["section"], c["title"], c["kind"], severity, c["ncsc"], c["mcsb"],
            c["criterion"], c["justification"], c["recommendation"], references)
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


def moment(text: str) -> datetime | None:
    """A time as a moment, so that two ways of writing it compare as equal. UTC when no zone is given."""
    try:
        found = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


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


def yaml_parser() -> YAML:
    """The parser for every YAML file the builder reads."""
    yaml = YAML(typ="safe", pure=True)
    yaml.Constructor = _Constructor
    return yaml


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
    try:
        data = yaml_parser().load(text)
        _check_keys(data, path, fix)
    except (MarkedYAMLError, DuplicateKeyError) as e:
        mark = e.problem_mark or e.context_mark
        raise InputError(f"{path}: line {mark.line + 1}: {_yaml_problem(e.problem)} {fix}") from e
    except YAMLError as e:  # a character that YAML does not allow
        line = text[:getattr(e, "position", 0)].count("\n") + 1
        raise InputError(f"{path}: line {line}: there is a character that YAML does not allow. "
                         f"Delete it and type the text again. {fix}") from e
    except (ValueError, OverflowError) as e:  # these carry no position, so look for the likely line
        lines = text.splitlines()
        line = next((n for n, x in enumerate(lines, 1) if "!!" in x), None)
        if line:
            problem = f"line {line}: a value marked with !! does not fit the mark. Remove the mark."
        else:
            line = next((n for n, x in enumerate(lines, 1) if "\\" in x), 1)
            problem = f"line {line}: {_BACKSLASH}"
        raise InputError(f"{path}: {problem} {fix}") from e
    except RecursionError as e:
        raise InputError(f"{path}: the file is nested too deeply, from line 1 on. Remove the extra "
                         f"levels. {fix}") from e
    return {} if data is None else data


_BACKSLASH = ("in double quotes a backslash starts a code. Put the text in single quotes. A path can also "
              "be written with forward slashes.")


def _yaml_problem(problem: str) -> str:
    """The parser's words for the usual mistakes, said for someone who does not write YAML every day."""
    twice = re.match(r'found duplicate key "(.*?)" with value', problem)
    if twice:
        return f'"{twice[1]}" is written twice. Remove one of them.'
    if "mapping values are not allowed" in problem:
        return ("a colon is where none is expected. If the text holds a colon, put the whole text in "
                "quotes. If not, check how far this line is indented.")
    if r"'\t'" in problem:
        return "there is a tab. Use spaces."
    if "escape" in problem:
        return _BACKSLASH
    return f"{problem[:200]}."


def _field(parts) -> str:
    text = "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in parts)
    return text.removeprefix(".") or "(whole file)"


def _check_keys(node, path: Path, fix: str, parts: tuple = (), above: frozenset = frozenset()) -> None:
    if not isinstance(node, (dict, list)):
        return
    if id(node) in above:
        raise InputError(f"{path}: field {_field(parts)}: an anchor refers to itself. Write the value out. {fix}")
    for key, value in node.items() if isinstance(node, dict) else enumerate(node):
        if isinstance(node, dict) and not isinstance(key, str):
            raise InputError(f"{path}: field {_field(parts)}: the field name {key!r} is not text. "
                             f"Put it in quotes or remove it. {fix}")
        _check_keys(value, path, fix, (*parts, key), above | {id(node)})


def _blank(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _drop_blanks(node, positions: dict):
    """A blank left in a form is the same as no entry.

    `positions` keeps, for each list, where its entries are in the file.
    """
    if isinstance(node, dict):
        found = {key: _drop_blanks(value, positions) for key, value in node.items()}
        return {key: value for key, value in found.items() if not _blank(value)}
    if isinstance(node, list):
        found = [(n, _drop_blanks(item, positions)) for n, item in enumerate(node)]
        kept = [(n, item) for n, item in found if not (_blank(item) or item == {})]
        result = [item for _, item in kept]
        positions[id(result)] = [n for n, _ in kept]
        return result
    return node


_EMPTY = {"string": "", "array": [], "object": {}}


def _fill_blanks(node, schema: dict):
    """A key with nothing after it, in findings.yaml, is the empty value of its field.

    A field that cannot be empty (a date, an ID, a block with required fields) is removed, so
    that the message says it is missing.
    """
    if isinstance(node, list):
        item = schema.get("items", {})
        empty = _EMPTY.get(item.get("type") if isinstance(item.get("type"), str) else None)
        return [type(empty)() if x is None and empty is not None else _fill_blanks(x, item) for x in node]
    if not isinstance(node, dict):
        return node
    result = {}
    for key, value in node.items():
        named = schema.get("properties", {}).get(key)
        sub = named or next((v for p, v in schema.get("patternProperties", {}).items() if re.search(p, key)), {})
        if value is None and isinstance(sub.get("type"), str) and sub["type"] in _EMPTY:
            if named and ("pattern" in sub or "format" in sub or "required" in sub):
                continue
            value = type(_EMPTY[sub["type"]])()
        result[key] = _fill_blanks(value, sub)
    return result


_WANTED = {
    "boolean": "write true or false",
    "integer": "write a whole number",
    "array": "write a list, each line starting with -",
    "object": "write the fields on the lines below, as name: value",
    "string": "put the text in quotes",
}
_ID_EXAMPLES = {"findings": "STG-003", "consultantFindings": "CON-001"}


def _explain(error, parts: list) -> str:
    """One schema error as a sentence that says where it is and what to do."""
    kind, wanted, found = error.validator, error.validator_value, error.instance
    if kind == "required":
        missing = next(name for name in wanted if name not in found)
        return f"field {_field([*parts, missing])} is missing. Add it."
    field = f"field {_field(parts)}"
    if kind == "additionalProperties":
        known = error.schema.get("properties", {})
        patterns = error.schema.get("patternProperties", {})
        name = next(k for k in found if k not in known and not any(re.search(p, k) for p in patterns))
        if patterns:
            return f"{field}: {name} is not an ID. IDs look like {_ID_EXAMPLES[parts[-1]]}."
        if ":" in name:  # inside { }, "why:" without a space is read as a field called "why:"
            return f'{field}: "{name}" needs a space after its colon.'
        close = difflib.get_close_matches(name, known, 1)
        advice = f"Did you mean {close[0]}?" if close else "Remove it."
        return f"field {_field([*parts, name])} is not a known field. {advice}"
    if kind == "type":
        types = wanted if isinstance(wanted, list) else [wanted]
        if isinstance(found, list) and not {"array", "object"} & set(types):
            return f"{field}: write one value, not a list."
        key = next((t for t in _WANTED if t in types), None)
        return f"{field}: {_WANTED.get(key, 'write one value')}."
    if kind == "enum":
        return f"{field}: write one of {', '.join(map(str, wanted))}."
    if kind == "const":
        return f'{field}: write "{wanted}".'
    if kind in ("minItems", "minProperties"):
        return f"{field}: add at least one entry."
    if kind == "minimum":
        return f"{field}: write {wanted} or more."
    if kind == "format":
        return f"{field}: write a date like 2027-06-30, not {found!r}."
    if kind == "pattern" and wanted == r"\S":
        return f"{field}: it is empty, fill it in."
    if kind == "pattern" and "A-F" in wanted:
        return f'{field}: write six digits, 0 to 9 or A to F, in quotes, such as "1F3A5F".'
    if kind == "pattern":
        return f"{field}: write a check ID. IDs look like STG-003."
    return f"{field}: this value is not accepted. See the example file."


def _validate_yaml(data, schema_name: str, path: Path, fix: str, positions: dict | None = None) -> None:
    validator = jsonschema.Draft7Validator(_schema(schema_name), format_checker=jsonschema.FormatChecker(["date"]))
    errors = list(validator.iter_errors(data))
    # A mistyped field name also leaves a required field missing. Naming the typing mistake helps more.
    unknown = [e for e in errors if e.validator == "additionalProperties"]
    error = jsonschema.exceptions.best_match(unknown or errors)
    if not error:
        return
    node, parts = data, []
    for p in error.absolute_path:
        parts.append(positions[id(node)][p] if positions and isinstance(node, list) else p)
        node = node[p]
    raise InputError(f"{path}: {_explain(error, parts)} {fix}")


def _version(value) -> str:
    return value.text if isinstance(value, _Float) else str(value)


def load_engagement(path: Path) -> Engagement:
    path = Path(path)
    fix = "Correct the engagement file. examples/engagement.example.yaml lists the fields."
    positions = {}
    data = _drop_blanks(_read_yaml(path, fix), positions)
    _validate_yaml(data, "engagement.schema.json", path, fix, positions)
    client, document, scope = data["client"], data["document"], data.get("scope", {})

    def people(key):
        return [Person(p.get("organisation", ""), p.get("name", ""), p.get("title", ""), p.get("type", ""))
                for p in data.get(key, [])]

    return Engagement(
        Client(client["name"], client.get("shortName", ""), client.get("reference", ""),
               client.get("tenantId", "")),
        data.get("consultancy", {}).get("name", ""),
        DocumentInfo(document["title"], _version(document["version"]), document["status"],
                     date.fromisoformat(document["date"]), document["author"]),
        [Revision(_version(r["version"]), date.fromisoformat(r["date"]), r["author"], r["change"])
         for r in data["revisions"]],
        people("approvers"), people("distribution"),
        scope.get("included", []), scope.get("excluded", []),
        data.get("requirements", []), data.get("assumptions", []))


def _numbers(basis: dict) -> tuple[int, int | None]:
    return int(basis["rows"]), None if basis["evaluated"] is None else int(basis["evaluated"])


def _finding(f: dict) -> Finding:
    rows, evaluated = _numbers(f["basis"])
    return Finding(
        f["include"], f["severity"], rows, evaluated,
        f.get("recheck", False), f.get("observation", []), f.get("recommendation", []),
        [AcceptedRisk(x["resource"], x["reason"], x["acceptedBy"], date.fromisoformat(x["reviewDate"]))
         for x in f.get("exceptions", [])],
        f["basis"].get("fingerprint", ""), f.get("severityReason", ""))


def _consultant_finding(key: str, f: dict, path: Path, fix: str) -> ConsultantFinding:
    affected, query = f.get("affected", ""), f.get("evidence")
    field = f"{path}: field consultantFindings.{key}.affected"
    if query and affected.strip():
        raise InputError(f"{field}: the count comes from the evidence query. Remove affected. {fix}")
    if not query and not affected.strip():
        raise InputError(f"{field}: without an evidence query, say here what is affected. {fix}")
    basis = f.get("basis")
    rows, evaluated = _numbers(basis) if basis else (None, None)
    return ConsultantFinding(
        f["title"], f["section"], f["severity"], f.get("include", True), affected, f.get("ncsc", []),
        [Reference(r["title"], r["url"]) for r in f.get("references", [])],
        f.get("why", ""), f.get("observation", []), f.get("recommendation", []),
        EvidenceQuery(query["from"], query["where"], query.get("columns", [])) if query else None,
        rows, evaluated, basis.get("fingerprint", "") if basis else "", f.get("recheck", False))


def load_findings(path: Path) -> Findings:
    path = Path(path)
    fix = "Correct the findings file."
    data = _fill_blanks(_read_yaml(path, fix), _schema("findings.schema.json"))
    _validate_yaml(data, "findings.schema.json", path, fix)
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
         for q in data.get("openQuestions", [])],
        data["evidence"].get("tenantId", ""))


def load_brand(path: Path | None) -> Brand:
    """The company's look. No file, or a blank field, leaves the choice to the template."""
    data, fix = {}, "Correct the brand file. examples/brand.example.yaml lists the fields."
    if path is not None:
        path = Path(path)
        positions = {}
        data = _drop_blanks(_read_yaml(path, fix), positions)
        _validate_yaml(data, "brand.schema.json", path, fix, positions)

    def file(key: str, suffixes: tuple, wanted: str) -> Path | None:
        if key not in data:
            return None
        # In double quotes, \t or \n in a Windows path become characters that no file name has.
        if not data[key].isprintable():
            raise InputError(f"{path}: field {key}: {_BACKSLASH} {fix}")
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
