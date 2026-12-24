"""Loads and checks the inputs and turns them into typed objects."""
import json
from dataclasses import dataclass
from pathlib import Path

import jsonschema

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


def _read_json(path: Path, fix: str):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as e:
        raise InputError(f"{path}: the file cannot be read ({e.strerror}). {fix}") from e
    except ValueError as e:  # bad JSON or bad encoding
        raise InputError(f"{path}: the file is not UTF-8 JSON ({e}). {fix}") from e


def _validate(data, schema_name: str, path: Path, fix: str) -> None:
    schema = json.loads((_REPO / "schemas" / schema_name).read_text(encoding="utf-8-sig"))
    error = jsonschema.exceptions.best_match(jsonschema.Draft7Validator(schema).iter_errors(data))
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
