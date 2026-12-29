"""Everything that is computed from the evidence."""
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from .model import (PRESENTATION, AcceptedRisk, CatalogEntry, Check, ConsultantFinding, Evidence, Finding,
                    InputError, Row)

NOT_RECORDED = "Not recorded"
NOT_CHECKED = "Not checked"
NOT_ASSESSED = "Not assessed"
NOTHING_TO_ASSESS = "Nothing to assess"
SEVERITY_ORDER = ("Red", "Amber", "Green")
HOT_GROUP_MINIMUM = 3
CPU_CHECK, LOCK_CHECK = "CMP-005", "GOV-002"  # the checks whose counts depend on how the collection was set up

REGIONS = {
    "australiacentral": "Australia Central", "australiacentral2": "Australia Central 2",
    "australiaeast": "Australia East", "australiasoutheast": "Australia Southeast",
    "austriaeast": "Austria East", "belgiumcentral": "Belgium Central", "brazilsouth": "Brazil South",
    "brazilsoutheast": "Brazil Southeast", "canadacentral": "Canada Central", "canadaeast": "Canada East",
    "centralindia": "Central India", "centralus": "Central US", "chilecentral": "Chile Central",
    "denmarkeast": "Denmark East", "eastasia": "East Asia", "eastus": "East US", "eastus2": "East US 2",
    "francecentral": "France Central", "francesouth": "France South", "germanynorth": "Germany North",
    "germanywestcentral": "Germany West Central", "global": "Global", "indonesiacentral": "Indonesia Central",
    "israelcentral": "Israel Central", "italynorth": "Italy North", "japaneast": "Japan East",
    "japanwest": "Japan West", "koreacentral": "Korea Central", "koreasouth": "Korea South",
    "malaysiawest": "Malaysia West", "mexicocentral": "Mexico Central", "newzealandnorth": "New Zealand North",
    "northcentralus": "North Central US", "northeurope": "North Europe", "norwayeast": "Norway East",
    "norwaywest": "Norway West", "polandcentral": "Poland Central", "qatarcentral": "Qatar Central",
    "southafricanorth": "South Africa North", "southafricawest": "South Africa West",
    "southcentralus": "South Central US", "southeastasia": "Southeast Asia", "southindia": "South India",
    "spaincentral": "Spain Central", "swedencentral": "Sweden Central", "switzerlandnorth": "Switzerland North",
    "switzerlandwest": "Switzerland West", "uaecentral": "UAE Central", "uaenorth": "UAE North",
    "uksouth": "UK South", "ukwest": "UK West", "westcentralus": "West Central US", "westeurope": "West Europe",
    "westindia": "West India", "westus": "West US", "westus2": "West US 2", "westus3": "West US 3",
}
RESOURCE_TYPES = {
    "resourcegroup": "Resource group",
    "virtualmachine": "Virtual machine",
    "microsoft.sql/servers": "SQL server",
    "microsoft.sql/managedinstances": "SQL Managed Instance",
    "microsoft.sqlvirtualmachine/sqlvirtualmachines": "SQL virtual machine",
}
_COPIES = {
    "LRS": "One datacentre",
    "ZRS": "Three zones, one region",
    "GRS": "Two regions",
    "RAGRS": "Two regions",
    "GZRS": "Three zones and a second region",
    "RAGZRS": "Three zones and a second region",
}
REPLICATION = {f"Standard_{k}": v for k, v in _COPIES.items()}
REPLICATION |= {f"Premium_{k}": _COPIES[k] for k in ("LRS", "ZRS")}
# Microsoft's names of the disk types.
DISK_TYPES = {
    "Standard_LRS": "Standard HDD", "StandardSSD_LRS": "Standard SSD", "StandardSSD_ZRS": "Standard SSD",
    "Premium_LRS": "Premium SSD", "Premium_ZRS": "Premium SSD", "PremiumV2_LRS": "Premium SSD v2",
    "UltraSSD_LRS": "Ultra Disk",
}
# Which soft delete setting the module reads, by storage account kind (lower case).
SOFT_DELETE_SETTING = {
    "storage": "files", "storagev2": "files", "filestorage": "files",
    "blobstorage": "blobs", "blockblobstorage": "blobs",
}


@dataclass(frozen=True)
class Column:
    field: str
    heading: str
    weight: float


@dataclass(frozen=True)
class HotGroup:
    subscription: str  # subscription ID
    name: str
    finding_ids: list[str]
    red: int


@dataclass(frozen=True)
class RecoveryRow:
    subscription_id: str
    account: str
    resource_group: str
    copies: str
    soft_delete: str
    lock: str  # "Yes", "No" or "Not checked"


def lowered(severity: str, default: str | None) -> bool:
    """Whether the consultant gave a check a lower severity than its own."""
    return default is not None and SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(default)


def shortened(text: str, limit: int | None = 500) -> str:
    """Text from outside as one printable line, without the dashes that the report may not use. None: any length."""
    text = " ".join(text.replace("\u2013", "-").replace("\u2014", "-").split())
    text = "".join(c for c in text if c.isprintable())
    return text if limit is None or len(text) <= limit else text[:limit - 3] + "..."


def unassessed(check: Check | None) -> bool:
    """Whether what a check found is not known: it did not run, or it found nothing and did not read all."""
    return check is None or check.status == "NotAssessed" or (not check.rows and bool(check.not_assessed))


def subscription_name(id: str, evidence: Evidence) -> str:
    """The name of a subscription, or its ID when it has no name. No ID means the whole tenant."""
    names = {s["id"].lower(): s["name"] for s in evidence.run["subscriptions"]}
    return names.get(id.lower()) or id or "the tenant"


def unread(id: str, evidence: Evidence) -> list[tuple[str, str]]:
    """What a check could not read, and the reason. Each pair once. The first is empty for a check that
    was not assessed at all and has no gaps."""
    check = evidence.checks.get(id)
    if check and check.not_assessed:
        return list(dict.fromkeys((f"{gap['scope']} in {subscription_name(gap['subscriptionId'], evidence)}",
                                   gap["reason"]) for gap in check.not_assessed))
    if unassessed(check):
        return [("", "No reason is given." if check else "The check is not in the evidence file.")]
    return []


def production_only(evidence: Evidence) -> bool:
    """Whether a criteria file limited the check for locks to production resource groups."""
    return bool((evidence.run.get("criteria") or {}).get("production"))


def cut_subscriptions(evidence: Evidence) -> int:
    """In how many subscriptions the list of CPU_CHECK is as long as the collection allows. The collector
    then keeps the busiest machines and does not say that it left some out."""
    check, limit = evidence.checks.get(CPU_CHECK), evidence.run["parameters"]["cpuTopNPerSubscription"]
    if check is None or limit <= 0 or len(check.rows) == check.evaluated:  # no limit, or all machines are listed
        return 0
    return sum(count >= limit for count in Counter(r.subscription_id.lower() for r in check.rows).values())


def _count(number: int, unit) -> str:
    return f"{number} {unit[0] if number == 1 else unit[1]}"


def _has_total(number: int, total: int | None) -> bool:
    return total is not None and number <= total


def _out_of(number: int, total: int | None, unit) -> str:
    """'3 of 9 storage accounts', or '3 storage accounts' when the total is unknown or too small."""
    if not _has_total(number, total):
        return _count(number, unit)
    return f"{number} of {_count(total, unit)}"


def affected(check: Check, entry: CatalogEntry, evidence: Evidence) -> str:
    """'3 of 9 storage accounts', or 'None of 9 storage accounts' for a check that passed. `entry` is the
    check that the rows come from."""
    if check.status == "NotAssessed":
        return NOT_ASSESSED
    if check.status == "NotApplicable":
        return NOTHING_TO_ASSESS
    presentation, evaluated = PRESENTATION["checks"][entry.id], check.evaluated
    unit, row_unit = presentation["unit"], presentation.get("rowUnit")
    if entry.id == LOCK_CHECK and production_only(evidence):
        unit = [f"production {name}" for name in unit]
    if check.status == "Pass":
        return f"None of {_count(evaluated, unit)}" if evaluated else "None"
    number = len(check.rows)
    total_shown = False
    if row_unit:
        # The rows and the places checked are different things, such as objects in key vaults.
        text = _count(number, row_unit)
        if all(r.resource_id for r in check.rows):
            places = len({r.resource_id.lower() for r in check.rows})
            text += f" in {_out_of(places, evaluated, unit)}"
            total_shown = _has_total(places, evaluated)
    else:
        text = _out_of(number, evaluated, unit)
        total_shown = _has_total(number, evaluated)
    if check.status == "Fail" and check.not_assessed:
        text += " read" if total_shown else ", others not read"
    return f"At least {text}" if entry.id == CPU_CHECK and cut_subscriptions(evidence) else text


def _matches(values: dict, field: str, wanted) -> bool:
    # In Python True equals 1, and the evidence means different things by them.
    return (field in values and values[field] == wanted
            and isinstance(values[field], bool) == isinstance(wanted, bool))


def consultant_check(check_id: str, finding: ConsultantFinding, evidence: Evidence) -> Check:
    """The rows that a consultant finding's query picks, as a Check.

    Count it with the catalog entry of the source check: affected(result, entries[finding.query.source], evidence).
    """
    query, field = finding.query, f"Field consultantFindings.{check_id}.evidence"
    if query is None:
        raise InputError(f"{field} is missing, so there are no rows to count.")
    source = evidence.checks.get(query.source)
    if source is None:
        raise InputError(f"{field}.from is {query.source}, and the evidence file has no check with that ID.")
    known = {name for row in source.rows for name in row.values}
    unknown = sorted(set(query.where) - known) if source.rows else []
    if unknown:
        raise InputError(f"{field}.where names {', '.join(unknown)}, and the rows of {query.source} "
                         f"do not have it. They have: {', '.join(sorted(known))}.")
    rows = [r for r in source.rows if all(_matches(r.values, k, v) for k, v in query.where.items())]
    # "Fail" makes affected() say when not everything was read, also when no row matches.
    status = source.status if source.status in ("NotAssessed", "NotApplicable") else "Fail"
    return Check(check_id, status, source.evaluated, rows, source.not_assessed)


def _row_names(check_id: str, row: Row) -> set[str]:
    """What a person may call one row: its first column, its rule name and the end of its resource ID."""
    shown = PRESENTATION["checks"].get(check_id, {}).get("columns", [])
    found = [row.values.get(shown[0]["field"]) if shown else None, row.values.get("RuleName"),
             (row.resource_id or "").rstrip("/").rsplit("/", 1)[-1]]
    return {str(name).lower() for name in found if name}


def matching_rows(risk: AcceptedRisk, check: Check) -> list[Row]:
    """The rows that one exception accepts.

    A full resource ID accepts every row of that resource. A name must match one row only, so that an
    exception never covers a resource that nobody looked at.
    """
    wanted = risk.resource.strip().lower()
    if wanted.startswith("/"):
        rows = [r for r in check.rows if (r.resource_id or "").lower().rstrip("/") == wanted.rstrip("/")]
    else:
        rows = [r for r in check.rows if wanted in _row_names(check.id, r)]
        if len(rows) > 1:
            matches = f"the exception for {risk.resource!r} matches {len(rows)} rows"
            if not any(r.resource_id for r in rows):
                raise InputError(f"{matches} that have no resource ID. These rows cannot be told apart by name, "
                                 "so the exception cannot be recorded for only one of them. Remove the exception.")
            raise InputError(f"{matches}. Write the full resource ID instead, which accepts every row of that "
                             "resource.")
    if not rows:
        raise InputError(f"the exception for {risk.resource!r} matches nothing in the evidence of this "
                         "finding. Correct the name or remove the exception.")
    return rows


def acceptance(finding: Finding, check: Check) -> tuple[list[tuple[AcceptedRisk, Row]], list[str]]:
    """Each accepted row with its exception, and everything that is wrong with the exceptions."""
    found: dict[int, tuple[AcceptedRisk, Row]] = {}
    problems = []
    for risk in finding.exceptions:
        try:
            rows = matching_rows(risk, check)
        except InputError as e:
            problems.append(str(e))
            continue
        if any(id(row) in found for row in rows):
            problems.append(f"{risk.resource!r} is accepted twice. Remove one of the exceptions.")
        for row in rows:
            found.setdefault(id(row), (risk, row))
    return list(found.values()), problems


def accepted_rows(finding: Finding, check: Check) -> list[tuple[AcceptedRisk, Row]]:
    """Each accepted row with its exception. Raises InputError for an exception that cannot be used."""
    found, problems = acceptance(finding, check)
    if problems:
        raise InputError(problems[0])
    return found


def fingerprint(rows: list[Row]) -> str:
    """A short hash of which resources the rows are about, whatever their order.

    Numbers are left out: days to expiry or CPU averages change on every run.
    """
    found = sorted(
        json.dumps([r.subscription_id.lower(), (r.resource_id or "").lower(),
                    {k: v for k, v in r.values.items() if isinstance(v, bool) or not isinstance(v, (int, float))}],
                   sort_keys=True)
        for r in rows)
    return hashlib.sha256("\n".join(found).encode("ascii")).hexdigest()[:12]


def columns(check_id: str, multi_subscription: bool) -> list[Column]:
    found = [Column(**c) for c in PRESENTATION["checks"][check_id]["columns"]]
    if multi_subscription and all(c.field != "SubscriptionName" for c in found):
        found.insert(0, Column("SubscriptionName", "Subscription", 3.5))
    return found


def format_date(date: datetime) -> str:
    return f"{date.day} {date:%B %Y}"


def _scope(value: str, evidence: Evidence) -> str:
    subscription = re.fullmatch(r"/subscriptions/([^/]+)/?", value, re.I)
    if subscription:
        return f"Subscription {subscription_name(subscription[1], evidence)}"
    root = f"/providers/Microsoft.Management/managementGroups/{evidence.run['tenantId']}"
    return "Tenant root management group" if value.lower() == root.lower() else value


def _soft_delete(value: str, evidence: Evidence, row: Row | None) -> str:
    """'On (files)': the state, and which setting it is when the account kind is known."""
    state = {"Enabled": "On", "Disabled": "Off"}.get(value)
    if state is None:
        return value
    kind = row.values.get("Kind") if row else None
    accounts = evidence.checks.get("STG-001")
    if not kind and row and row.resource_id and accounts:
        kinds = {a.resource_id.lower(): a.values.get("Kind") for a in accounts.rows if a.resource_id}
        kind = kinds.get(row.resource_id.lower())
    setting = SOFT_DELETE_SETTING.get(str(kind).lower())
    return f"{state} ({setting})" if setting else state


def _named(field: str, code: str) -> str:
    """'Standard HDD (Standard_LRS)': a code with what it means, when the report has a name for it."""
    names = {"Source": {"*": "Any"}, "OsDiskType": DISK_TYPES, "DataDiskTypes": DISK_TYPES,
             "SkuName": DISK_TYPES}
    name = names.get(field, {}).get(code)
    return f"{name} ({code})" if name else code


def display(check_id: str, field: str, value, evidence: Evidence, row: Row | None = None) -> str:
    """One evidence value as the report shows it. `row` is the row the value comes from."""
    if value is None:
        return NOT_RECORDED
    if isinstance(value, bool):
        if field == "DiagnosticConfigured":
            return "Configured" if value else "Not configured"
        if field in ("SoftDelete", "PurgeProtection"):
            return "On" if value else "Off"
        return "Yes" if value else "No"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    text = str(value)
    if not text:
        # An empty list of disks or destinations means there are none.
        return "None" if field in ("DataDiskTypes", "Destinations") else NOT_RECORDED
    if field == "Location":
        return REGIONS.get(text.lower(), text)
    if field == "Scope":
        return _scope(text, evidence)
    if field == "ResourceType":
        return RESOURCE_TYPES.get(text.lower(), text)
    if field == "PublicNetworkAccess" and text.lower() == "true":
        return "Enabled"  # the public data endpoint of a SQL Managed Instance, which the collector writes as True
    if field in ("Source", "DestinationPorts", "OsDiskType", "DataDiskTypes", "SkuName"):
        # With a space, so that a line breaks between two values.
        return ", ".join(_named(field, part.strip()) for part in text.split(","))
    if field == "SoftDeleteEnabled":
        return _soft_delete(text, evidence, row)
    if field == "MissingTags" and text == "(no tags)":
        return "No tags at all"
    if field == "DisplayName" and text.startswith("ASC Default"):
        return "ASC Default"
    if field == "ExpiresOn":
        try:
            return format_date(datetime.fromisoformat(text.replace("Z", "+00:00")))
        except ValueError:
            return text
    return text


_GROUP_ID = re.compile(r"/subscriptions/([^/]+)/resourceGroups/([^/]+)", re.I)


def hot_groups(severities: dict[str, str], rows: dict[str, list[Row]]) -> list[HotGroup]:
    """Resource groups that appear in three or more findings, worst first.

    `severities` holds the active findings and `rows` the evidence rows of each.
    """
    found: dict[tuple[str, str], set[str]] = {}
    names: dict[tuple[str, str], str] = {}
    subscriptions: dict[tuple[str, str], str] = {}
    for finding in severities:
        for row in rows.get(finding, []):
            match = _GROUP_ID.match(row.resource_id or "")
            if not match:  # a finding about a whole subscription
                continue
            subscription, group = match[1], match[2]
            key = (subscription.lower(), group.lower())
            found.setdefault(key, set()).add(finding)
            written = row.subscription_id if row.subscription_id.lower() == key[0] else subscription
            subscriptions.setdefault(key, written)
            # Azure changes the case of names in IDs, so prefer the spelling of the group column.
            shown = str(row.values.get("ResourceGroup") or "")
            if shown.lower() == key[1]:
                names[key] = shown
            else:
                names.setdefault(key, group)
    order = sorted(severities, key=lambda i: SEVERITY_ORDER.index(severities[i]))  # stable
    groups = [
        HotGroup(subscriptions[key], names[key], [i for i in order if i in ids], sum(severities[i] == "Red" for i in ids))
        for key, ids in found.items() if len(ids) >= HOT_GROUP_MINIMUM
    ]
    return sorted(groups, key=lambda g: (-len(g.finding_ids), -g.red, g.name.lower(), g.subscription))


def recovery_table(evidence: Evidence) -> list[RecoveryRow]:
    """Recovery settings of each storage account (STG-001), with the lock on its group (GOV-002)."""
    storage, locks = evidence.checks.get("STG-001"), evidence.checks.get("GOV-002")
    unlocked, unread = set(), set()
    if locks:
        unlocked = {(r.subscription_id.lower(), str(r.values.get("ResourceGroup")).lower()) for r in locks.rows}
        unread = {n["subscriptionId"].lower() for n in locks.not_assessed}
    # GOV-002 lists only groups without a lock. A group that is not listed has one only if it was checked:
    # the reads worked and no criteria file limited the check to production groups.
    limited = production_only(evidence)

    def lock(subscription: str, group: str) -> str:
        if not group:
            return NOT_CHECKED
        if (subscription, group) in unlocked:
            return "No"
        if not locks or limited or subscription in unread or "" in unread:
            return NOT_CHECKED
        return "Yes"

    result = []
    for row in storage.rows if storage else []:
        v = row.values
        group, sku = v.get("ResourceGroup"), v.get("Replication")
        result.append(RecoveryRow(
            row.subscription_id,
            display("STG-001", "StorageAccountName", v.get("StorageAccountName"), evidence),
            display("STG-001", "ResourceGroup", group, evidence),
            REPLICATION.get(sku) or display("STG-001", "Replication", sku, evidence),
            display("STG-001", "SoftDeleteEnabled", v.get("SoftDeleteEnabled"), evidence, row),
            lock(row.subscription_id.lower(), str(group or "").lower()),
        ))
    return result
