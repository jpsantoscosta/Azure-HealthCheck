"""Everything that is computed from the evidence."""
import re
from dataclasses import dataclass
from datetime import datetime

from .model import PRESENTATION, CatalogEntry, Check, Evidence, Row

NOT_RECORDED = "Not recorded"
NOT_CHECKED = "Not checked"
SEVERITY_ORDER = ("Red", "Amber", "Green")
HOT_GROUP_MINIMUM = 3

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


def _count(number: int, unit) -> str:
    return f"{number} {unit[0] if number == 1 else unit[1]}"


def affected(check: Check, entry) -> str:
    """'3 of 9 storage accounts'. `entry` is a CatalogEntry, or a (singular, plural) unit."""
    presentation = PRESENTATION["checks"][entry.id] if isinstance(entry, CatalogEntry) else {"unit": entry}
    unit, row_unit, number = presentation["unit"], presentation.get("rowUnit"), len(check.rows)
    if row_unit:
        # The rows and the evaluated count are different things, such as objects in key vaults.
        # After a partial read the vault count may not include every vault that has a row.
        text = _count(number, row_unit)
        if check.evaluated and not check.not_assessed:
            text += f" in {_count(check.evaluated, unit)}"
        return text
    if check.evaluated is None or number > check.evaluated:
        return _count(number, unit)
    return f"{number} of {_count(check.evaluated, unit)}"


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
        names = {s["id"].lower(): s["name"] for s in evidence.run["subscriptions"]}
        return f"Subscription {names.get(subscription[1].lower()) or subscription[1]}"
    root = f"/providers/Microsoft.Management/managementGroups/{evidence.run['tenantId']}"
    return "Tenant root management group" if value.lower() == root.lower() else value


def display(check_id: str, field: str, value, evidence: Evidence) -> str:
    """One evidence value as the report shows it."""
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
    if field == "SoftDeleteEnabled":
        return {"Enabled": "On", "Disabled": "Off"}.get(text, text)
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
    for finding in severities:
        for row in rows.get(finding, []):
            match = _GROUP_ID.match(row.resource_id or "")
            if not match:  # a finding about a whole subscription
                continue
            subscription, group = match[1], match[2]
            key = (subscription.lower(), group.lower())
            found.setdefault(key, set()).add(finding)
            # Azure changes the case of names in IDs, so prefer the spelling of the group column.
            shown = str(row.values.get("ResourceGroup") or "")
            if shown.lower() == key[1]:
                names[key] = shown
            else:
                names.setdefault(key, group)
    order = sorted(severities, key=lambda i: SEVERITY_ORDER.index(severities[i]))  # stable
    groups = [
        HotGroup(key[0], names[key], [i for i in order if i in ids], sum(severities[i] == "Red" for i in ids))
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
    limited = bool((evidence.run.get("criteria") or {}).get("production"))

    def lock(subscription: str, group: str) -> str:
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
            display("STG-001", "SoftDeleteEnabled", v.get("SoftDeleteEnabled"), evidence),
            lock(row.subscription_id.lower(), str(group).lower()),
        ))
    return result
