# Azure Health Check

[![PowerShell Gallery](https://img.shields.io/powershellgallery/v/AzHealthCheck?label=PowerShell%20Gallery)](https://www.powershellgallery.com/packages/AzHealthCheck)
[![CI](https://github.com/jpsantoscosta/Azure-HealthCheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jpsantoscosta/Azure-HealthCheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/jpsantoscosta/Azure-HealthCheck)](LICENSE)

Azure Health Check reads every Azure subscription in your current login context and writes two files: an HTML dashboard and an evidence JSON file. It covers governance, backup, compute, storage, network, Key Vault, Activity Log, SQL, Azure Policy, Defender for Cloud, tagging, public-facing resources and privileged identity.

It only reads. It calls no Azure cmdlet that creates, changes or removes anything.

The tool is now the `AzHealthCheck` PowerShell module. The script `Invoke-AzHealthCheck` on the PowerShell Gallery is superseded and gets no new features. See [Moving from the script](#moving-from-the-script).

---

## Install

The module runs on Windows PowerShell 5.1 and on PowerShell 7.2 or later. It uses the Az PowerShell modules, which the manifest does not install for you.

```powershell
Install-Module Az -Scope CurrentUser
Install-Module AzHealthCheck -Scope CurrentUser
Connect-AzAccount
Invoke-AzHealthCheck
```

The checks run against every subscription in the Enabled or Warned state that the signed-in account can see. Other subscriptions are not queried.

---

## Run

```powershell
Invoke-AzHealthCheck
Invoke-AzHealthCheck -OpenAfterExport
Invoke-AzHealthCheck -RequiredTags 'Environment','Owner' -CpuHighThresholdPercent 90
Invoke-AzHealthCheck -CriteriaPath .\criteria.json -OutputPath D:\Reports
```

The command returns an object with `HtmlPath` and `EvidencePath`. A path is empty when that file was not requested.

### Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-OpenAfterExport` | Switch | `$false` | Opens the HTML report in the default browser after it is written |
| `-CpuHighThresholdPercent` | Int | `80` | P95 CPU utilisation (%) above which a VM is flagged as high-CPU |
| `-CpuTopNPerSubscription` | Int | `20` | Maximum number of high-CPU VMs reported per subscription |
| `-RequiredTags` | String[] | `@()` | Tag names every resource group and VM must carry, for example `'Environment','Owner'`. If empty, the check lists resources with no tags at all |
| `-CriteriaPath` | String | none | Path to a client criteria file. See [Criteria file](#criteria-file). A parameter you pass on the command line wins over the file |
| `-OutputFormat` | `Html`, `Json` | both | Which files to write. `Html` is the dashboard, `Json` is the evidence file |
| `-OutputPath` | String | `C:\TEMP\Health Check script` on Windows, `AzHealthCheck` in your home folder elsewhere | Folder the files are written to. It is created if it does not exist |

---

## What it checks

- Governance: subscriptions in scope, resource groups without a management lock, resource groups and VMs with missing tags, Azure Policy assignments at subscription scope.
- Compute: unattached managed disks, unattached public IP addresses, VMs stopped but not deallocated (still billed for compute), VMs on Standard HDD or unmanaged disks, VMs whose P95 CPU over seven days is above the threshold, SQL instances (Azure SQL, Managed Instance and SQL Server on VMs).
- Storage: storage accounts that accept TLS below 1.2, allow public blob access, have no soft delete, or have a firewall that allows all networks.
- Network: subnets and network interfaces without a network security group, and NSG rules that allow RDP or SSH from the internet.
- Business continuity: VMs not protected by Azure Backup, checked against every Recovery Services vault.
- Security and monitoring: Key Vaults without purge protection, Key Vault secrets, keys and certificates expiring within 90 days, Defender for Cloud plans on the Free tier, App Services and SQL servers reachable from public networks, active Owner or Contributor assignments for users and groups, and subscriptions with no Activity Log export.

The module has 26 checks, each with an ID such as `STG-002` and its criterion, justification and recommendation, held in `src/AzHealthCheck/catalog/checks.json`. Privileged identity lists only role assignments that are active. Azure RBAC does not return PIM-eligible assignments that nobody has activated yet.

---

## Output

### HTML report

The HTML dashboard is the same one the script wrote: summary cards, a donut chart of risk by category, a heat map of subscriptions against issue type, the five subscriptions with the most findings, detailed tables for each subscription and an export-to-CSV button for each section. Run against a tenant with no read errors and no criteria file, the module writes the same HTML as version 1.3.0 of the script. When a read fails, the module also marks the affected sections and subscriptions as not fully assessed, which the script does not do.

### Evidence JSON

The evidence file sits next to the HTML and has the same name with `.evidence.json` on the end. It records, for each of the 26 checks, a status, the counts behind it, the rows found and the reads that failed. It also holds the tool and catalog versions, the tenant and subscriptions scanned, who ran the check, the parameters used and a copy of the criteria file. The format is described by `evidence.schema.json` in the [schemas folder of the repository](https://github.com/jpsantoscosta/Azure-HealthCheck/tree/main/schemas).

The file contains tenant, subscription and resource IDs and the sign-in name of the person who ran the check. Treat it as client data.

Each check has one of these statuses.

| Status | Meaning |
|--------|---------|
| `Pass` | The check read everything it needed, found nothing wrong |
| `Fail` | The check found at least one row. The rows hold the affected resources |
| `NotAssessed` | A read failed, so the result is unknown. This is not a pass. The `notAssessed` list gives the subscription, the scope and the first line of the error |
| `NotApplicable` | The check read everything but had nothing to evaluate, for example VM checks in a tenant with no VMs |
| `Info` | The check is an inventory with no pass or fail. It lists what exists |

`NotAssessed` matters most when you read a report. A missing permission, a throttled call or a provider that is not registered makes a read fail. The module records the failure and carries on with the other reads. The check is not marked `Pass`, because the data to say so was never read. An inventory check is `NotAssessed` only when it has no rows and a read failed. If it has rows, the status is `Info` and the failed read is still listed in `notAssessed`.

A check can show `Fail` and also list failed reads. The rows are real findings, and the failed reads mean there may be more.

### Output location

```
C:\TEMP\Health Check script\
Azure-HealthCheck_<TenantId>_MULTI_<timestamp>.html
Azure-HealthCheck_<TenantId>_MULTI_<timestamp>.evidence.json
```

Use `-OutputPath` to write somewhere else.

---

## Word report

The report builder turns the evidence JSON into a Word report for a client, in our look or in your company's. You write the wording and the builder adds the tables, the counts and the action plan. It runs from a clone of this repository, needs Python and uv, and is not published yet. See [Report builder](docs/report-builder.md).

---

## Criteria file

A criteria file records the standards you agreed with a client, so a run applies them without a long command line. It is JSON and follows `criteria.schema.json` in the [schemas folder of the repository](https://github.com/jpsantoscosta/Azure-HealthCheck/tree/main/schemas). Every property is optional.

```json
{
  "requiredTags": ["Environment", "Owner", "CostCentre"],
  "cpuHighThresholdPercent": 90,
  "cpuTopNPerSubscription": 10,
  "production": {
    "subscriptions": ["Contoso Production"],
    "resourceGroupPatterns": ["rg-prod-*"],
    "tag": { "name": "Environment", "value": "Production" }
  }
}
```

| Property | Effect |
|----------|--------|
| `requiredTags` | Tag names that resource groups and VMs must carry. Same as `-RequiredTags` |
| `cpuHighThresholdPercent` | Same as `-CpuHighThresholdPercent` |
| `cpuTopNPerSubscription` | Same as `-CpuTopNPerSubscription` |
| `production` | Limits the management lock check to production resource groups. A group is in scope if its subscription is listed by name or ID, its name matches a pattern, or it carries the tag. With no `production` property, every resource group is in scope |

A parameter you pass on the command line wins over the file, and the file wins over the defaults. The file is copied into the evidence JSON, so a reader can see which standards a result was judged against. A copy is in `examples/criteria.example.json`.

---

## Required permissions

The module is read-only and does not modify any resources.

| Component | Required Role |
|-----------|--------------|
| Resources (VMs, RGs, storage, network, App Services, etc.) | Reader |
| Key Vault expiry metadata | Key Vault Reader on vaults that use Azure RBAC. It reads the expiry dates but not the secret values or key material. On vaults that use access policies, a policy with List on keys, secrets and certificates |
| Recovery Services Vault (backup items) | Reader (or Backup Reader in restricted tenants) |
| CPU metrics | Monitoring Reader (or `Microsoft.Insights/metrics/read`) |
| Role assignments (Privileged Identity check) | Reader (includes `Microsoft.Authorization/roleAssignments/read`) |

When a role is missing, the affected checks come back as `NotAssessed` instead of silently passing.

---

## Moving from the script

The script `Invoke-AzHealthCheck` on the PowerShell Gallery is superseded by this module. Version 1.3.0 of the script prints a warning that points here. It also fixes the Key Vault, App Service, storage, network, public IP, tagging and management lock checks. In version 1.2.1 these checks misread what Azure returns, or listed resources that are protected, in use or not supported. VM and disk rows also show the resource group name as the group was created, where 1.2.1 showed it in upper case. Apart from those fixes it behaves as version 1.2.1. To move to the module, install it:

```powershell
Install-Module AzHealthCheck -Scope CurrentUser
```

The command name, the original four parameters and the HTML report are unchanged, so existing runs keep working. New in the module are the evidence JSON, `NotAssessed` reporting, the criteria file, `-OutputPath` and `-OutputFormat`.

---

## Roadmap

Phase 1 is what is published today: the collector, the evidence JSON and the criteria file. The report builder from phase 2 runs from a clone of this repository. The other items below are planned and do not exist yet.

### Phase 2

Phase 2 publishes the [report builder](docs/report-builder.md) and adds checks that fill the gaps against the report sections.

- Subscription and governance: management group hierarchy, subscription quota usage, compliance state of assigned initiatives.
- Compute: Azure Advisor cost and rightsizing recommendations, auto-shutdown on non-production VMs, VM SKU modernisation from Advisor, VMs deallocated for more than 30 days, idle VMs under 5% CPU, disk snapshots older than 90 days.
- Storage: v1 (classic) storage accounts, container soft delete.
- Networking: VNet and peering inventory, route tables and user-defined routes, Bastion and public IPs on VMs.
- Business continuity: Recovery Services vault settings (soft delete, immutability, cross-region restore), VM zone and availability set placement.
- IAM, security and monitoring: Defender secure score and high-severity recommendations, Service Health advisories, Log Analytics workspace retention, diagnostic settings on Key Vaults, Storage accounts and NSGs, App Services without a managed identity.
- Entra ID, as an optional pack behind `-IncludeEntra`: directory sync status and last sync age, the number of Global Administrators, guest users holding privileged roles.
- PDF export without Word, as a report builder option where LibreOffice is installed.

### Phase 3

- Architecture diagrams.

### Parked

These are not in the current design. Comparison mode is the strongest candidate for a later design, because consultants rerun health checks.

- Comparison mode: what changed since the last health check.
- E-mail delivery of the report.
- Dark mode for the HTML report.
- A scheduled run as an Azure Automation runbook.

---

## Contributing

Pull requests are welcome. Use GitHub Issues for bugs and feature requests.

Tests run with Pester 6 or later on Windows PowerShell 5.1 and PowerShell 7. The runner installs it if it is missing:

```powershell
./tests/Invoke-Tests.ps1
```

Text that a client reads, such as catalog entries and report wording, follows [Writing style for client-facing text](docs/writing-style.md).

---

## Author

Joao Paulo Costa
Blog: https://getpractical.co.uk
LinkedIn: https://www.linkedin.com/in/jpsantoscosta

---

## License

This project is licensed under the MIT License.
