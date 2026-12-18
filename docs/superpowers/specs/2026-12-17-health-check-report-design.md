# Azure Health Check: from collector to finished client report

Design, 17 December 2026. Status: draft for the owner's approval.

## 1. Intent

The owner is an Azure consultant. At CDW they ran a health check on every client Azure estate before taking it over. The deliverable was a Word document, a "Cloud Platform Assessment", with document control, approvals on both sides, an introduction, an environment summary, RAG-rated findings and one section per technical area. The data came from Cloudockit, Azure Advisor, CloudHealth and the consultant's own experience. The document was then assembled by hand.

`Invoke-AzHealthCheck` (this repo, PowerShell Gallery script, v1.2.0, last change April 2026) was written to speed up the data gathering. Its storage output still mirrors the Redundancy table of those reports. It has 182 downloads and has not moved in eight months.

The owner wants this: **at the end of the analysis, the finished client Word document is produced, with no manual document assembly, and every finding in it is backed by evidence from that client's environment.**

Two observations shaped the design:

- Two of the owner's past reports, five months apart and for different clients, share 17 of 19 rows in the findings summary table, with the same RAG split. That is what hand assembly from the previous report produces. Here, a finding exists only if evidence from this client supports it, or the consultant adds it explicitly.
- Enterprise clients, especially in regulated sectors, often do not allow MCP servers. Some may not allow AI tools on their data at all. The design must not depend on either.

## 2. Goals

1. **One collector.** `Invoke-AzHealthCheck` is the only thing that reads the client's Azure estate. It is read-only and runs as the consultant or a client operator with Reader (plus the existing extra roles listed in the README). It writes an evidence file (JSON) with a stable ID per check, and still writes the HTML dashboard as today.
2. **One check catalog.** A single file defines every check: ID, report section, title, criterion, justification, NCSC Cloud Security Principle reference, default RAG when it fails, recommendation guidance and references. The collector and the report both key on the catalog IDs.
3. **One review point.** A findings file is drafted from the evidence. The consultant reviews it (RAG, wording, findings to add or drop) before any Word document is built.
4. **A deterministic report builder.** It turns engagement details, the reviewed findings file, the evidence and a Word template into the `.docx`. It does not need AI.
5. **An AI skill as the writing layer.** The skill (Agent Skills format, so it runs in Claude Code and in GitHub Copilot) drafts the narrative in the findings file, stops for the consultant's review, then runs the builder and checks the result. The AI never holds Azure credentials and never talks to Azure. It only reads files.
6. **Coverage of the report's sections.** The catalog grows to cover the sections of the owner's past reports (section 7).
7. **Pseudonymisation.** The collector can replace client identifiers with stable tokens before the evidence reaches the AI. The real names come back only when the Word document is built.

## 3. Non-goals

- Microsoft 365, Exchange, Teams or Intune. Azure only.
- Azure MCP Server or any MCP dependency in v1. If it is added later, it is an alternative collector that writes the same evidence JSON, so nothing downstream changes.
- Architecture diagrams in v1. They are phase 2 (owner's choice; Visio MCP worked for the owner in GitHub Copilot, not in Claude). The report reserves a section for them.
- Any write or remediation action against Azure.
- Cost analysis beyond Advisor cost recommendations and the existing CPU check. CloudHealth is not replaced in full.
- Scheduled or continuous runs, e-mail delivery, dashboards.

## 4. Anti-goals

The work has failed, even if it runs, if any of these happens:

- A finding appears in the report with no evidence from this client and no explicit consultant entry.
- A check that could not run (missing permission, API error, throttling) is reported as passed. Not assessed must look different from passed.
- The AI is given Azure credentials, a live Azure session or network access to the client.
- The document shows an approval as given. Approval rows are left blank for people to sign.
- Running `Invoke-AzHealthCheck` with no parameters stops producing the HTML report that current users get.
- CDW text, branding or templates are copied. The catalog wording and the template are written from scratch. The past reports are used for structure only.

## 5. Constraints

- **Runtime for the collector:** Windows PowerShell 5.1 or PowerShell 7, with the Az modules, as today (owner's decision, 17 December 2026: the owner and many client jump boxes run 5.1). New checks use Azure Resource Graph (`Search-AzGraph`, Az.ResourceGraph) where the data is there, because one query covers every subscription in seconds.
- **Runtime for the builder:** Python 3, run with `uv`, as in the owner's other labs.
- **Permissions:** read-only. Reader on the subscriptions, plus the existing extras (Key Vault data read for expiry, Backup Reader, Monitoring Reader). The optional Entra pack (section 7) needs Microsoft Graph read scopes and is off by default.
- **Where it runs:** the collector runs wherever the consultant has access to the client tenant: their laptop or a client jump box. The evidence file is what leaves the client environment, and the client can inspect it first.
- **Language and style of generated text:** British English, plain, no em dashes, no claim beyond what the evidence shows.
- **Publishing:** the existing GitHub Actions workflow publishes on a `v*` tag to the PowerShell Gallery.

## 6. Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | The script is the collector, a skill is the report layer | Reproducible evidence, keeps the script alive for non-AI users, works with Reader only. Two parts to maintain, and the script needs refactoring | **Chosen** |
| B | Agent only, with Azure MCP and az CLI, the catalog as skill instructions | Little code and quick to start. Nothing proves every check ran, it is slow and costly on large estates, it is blocked wherever MCP is not allowed, and the script dies | Rejected |
| C | New collector made only of Resource Graph KQL files | Simplest and fastest collector. Resource Graph cannot see Key Vault expiry, metrics or diagnostic settings, so a second collector would still be needed, and the script becomes legacy | Folded into A: new checks use Resource Graph inside the script |

A first version of A also used Azure MCP next to the script, for Advisor, Service Health and quotas. The owner rejected two data sources for one report: it doubles what a client's security team must approve, and MCP is banned at many enterprises. Everything MCP would have added is available through Az PowerShell and Resource Graph, so the collector is the only data source.

## 7. What gets built

### 7.1 Pipeline

```
client tenant
   |  Invoke-AzHealthCheck  (consultant runs it; read-only)
   v
evidence.json  (+ HTML dashboard as today, + mapping file if pseudonymised)
   |  draft step (deterministic, no AI)
   v
findings.yaml  <-- skill drafts the narrative (optional)
   |  consultant reviews and edits  (the one review point)
   v
build step (deterministic, no AI)  + engagement.yaml + Word template
   v
<Client> - Azure Health Check - <Mon YYYY> - v<x.y>.docx  + coverage check output
```

### 7.2 Repository layout (owner's call can override)

```
src/AzHealthCheck/          PowerShell module (collectors, evaluation, HTML)
catalog/checks.json         the check catalog
schemas/                    JSON schemas: evidence, findings, engagement
report/                     Python: draft, build, validate (uv project)
report/templates/           default Word template
skills/azure-health-check-report/SKILL.md
examples/                   engagement.example.yaml, sample evidence for tests
```

The script becomes a module, `AzHealthCheck`, exporting `Invoke-AzHealthCheck`. A single 2,400-line script cannot carry the catalog file and will not stay maintainable as checks double. The last script release on the Gallery (1.3.0) prints a one-line notice pointing to the module. Install becomes `Install-Module AzHealthCheck`.

### 7.3 Check catalog

One entry per check:

- `id`: stable, prefixed by area (`GOV-001`, `CMP-003`, `STG-002`, `NET-004`, `BCR-001`, `SEC-005`, `ENT-001`)
- `section` and `subsection`: where it appears in the report
- `title`, `criterion` (what is verified), `justification` (why it matters)
- `kind`: `check` (pass or fail) or `inventory` (information only)
- `defaultRag`: Red, Amber or Green when the check fails
- `ncsc`: one or more NCSC Cloud Security Principle references, at the granularity Microsoft uses in its UK OFFICIAL and UK NHS regulatory compliance initiative (for example `CSP 11`, `CSP 5.3`). That initiative is the reference for the mapping.
- `mcsb`: optional Microsoft Cloud Security Benchmark control, since client security teams know it from Defender for Cloud
- `recommendation`: generic remediation guidance
- `references`: Microsoft Learn URLs
- `evidenceColumns`: the columns of its evidence table

Tests fail if the collector emits an ID that is not in the catalog, or the catalog has a `check` that no collector implements.

### 7.4 Evidence file

- Run metadata: tool version, catalog version, tenant ID, run time (UTC), executing identity, subscriptions in scope, parameters used, pseudonymised yes or no.
- Per check: `status` one of `Pass`, `Fail`, `Info`, `NotApplicable`, `NotAssessed`; a reason for `NotAssessed` (for example "403 on Key Vault data plane for 3 vaults"); counts; evidence rows.
- Partial results are explicit. If two of five vaults could not be read, the check reports the three it read and lists the two as not assessed.

The existing HTML is rendered from the same in-memory results, so HTML and JSON never disagree.

**Client-specific criteria** (Claude's call, see section 11). Some pass or fail rules depend on the client: required tag names, the CPU threshold, and which subscriptions or resource groups are production (this drives RG locks now and auto-shutdown in phase 2). They come from an optional `criteria.json` passed to the collector with `-CriteriaPath`. Production is identified by an explicit list of subscriptions and resource group name patterns, or by a tag key and value, whichever the file gives. The existing parameters (`-RequiredTags`, `-CpuHighThresholdPercent`) keep working and override the file. The criteria used are copied into the evidence run metadata. Evaluation stays in PowerShell, so a client operator who runs the collector needs one file, not the engagement file.

### 7.5 Coverage in v1 and phase 2

Phase 1 ships the pipeline end to end with the checks the script already has. Phase 2 fills the gaps against the report sections:

| Report section | Already in the script | Added in phase 2 |
|---|---|---|
| Subscription and Governance | subscriptions, RGs without locks, tagging gaps, policy assignments | management group hierarchy, subscription quota usage, compliance state of assigned initiatives |
| Compute | unattached disks and public IPs, stopped not deallocated VMs, legacy disks, high CPU | Advisor cost and rightsizing recommendations, auto-shutdown on non-production VMs, VM SKU modernisation (Advisor), VMs deallocated for more than 30 days, idle VMs under 5% CPU, disk snapshots older than 90 days |
| Storage | redundancy, soft delete, TLS, public blob access, network firewall | v1 (classic) storage accounts, container soft delete |
| Networking | subnets and NICs without NSG, RDP or SSH open to the internet | VNet and peering inventory, route tables and UDRs, Bastion and public IPs on VMs |
| Business Continuity | VMs without backup | Recovery Services vault settings (soft delete, immutability, cross-region restore), VM zone and availability set placement |
| IAM, Security and Monitoring | permanent Owner and Contributor, Key Vault purge protection and expiry, Defender plans, public-facing PaaS, Activity Log diagnostics | Defender secure score and high-severity recommendations, Service Health advisories, Log Analytics workspace retention, diagnostic settings on Key Vaults, Storage accounts and NSGs, App Services without a managed identity |
| Entra (optional pack, `-IncludeEntra`) | none | directory sync enabled and last sync age, number of Global Administrators, guest users holding privileged roles |

Phase 3 is architecture diagrams.

**The README roadmap** (Claude's call, see section 11). Roadmap items that produce report evidence are folded into phase 2 above: deallocated VMs, idle VMs, old snapshots, resource diagnostic settings, Advisor integration, managed identity gaps, privileged guests. PDF export becomes a `build --pdf` option where LibreOffice is installed. The rest is parked and not in this design: e-mail delivery, dark mode, the Azure Automation runbook, and comparison mode. Comparison mode (what changed since the last health check) is the strongest candidate for a later design, because consultants rerun health checks.

### 7.6 Engagement file

`engagement.yaml`, filled in by the consultant once per engagement: client legal and short name, engagement reference, consultancy name and logo, author, document version and date, revision history, approvers and distribution list (name, organisation, title, approval type), scope (tenant, subscriptions in and out), and requirements and assumptions if any. Nothing here comes from Azure. The skill can interview the consultant to create it.

### 7.7 Findings file (the review point)

`findings.yaml`, created by the draft step:

- One finding for every check with status `Fail`, with RAG set to the catalog's `defaultRag`, the evidence count and a pointer to its evidence table. RAG follows the legend of the owner's past reports: Red is a high-priority issue, Amber medium, Green a low-priority or cautionary issue. Green does not mean passed.
- Passed checks and inventory checks are not findings, but they are not hidden either (Claude's call, see section 11). Each area section states what was checked and passed in its narrative, and shows its inventory tables (subscriptions, storage accounts with redundancy, soft delete and TLS, VNets and peerings, and so on), as the past reports did. Every check, passed or not, is listed in Appendix B.
- Empty narrative fields: `observation`, `recommendation`, and per section a short `narrative`, plus document-level `environmentSummary` and `executiveSummary`.
- Consultant findings (from interviews or experience) can be added with `source: consultant`. They need no evidence table and are labelled as consultant observations in the document.
- `include: false` drops a finding from the document. Coverage still records it.

The skill fills the narrative fields. Without AI, the consultant fills them. Re-running the draft step after a new collector run keeps the consultant's edits for findings that still exist and flags findings that disappeared.

### 7.8 Report builder

- `draft`: evidence plus catalog to `findings.yaml`.
- `validate`: refuses to build when a finding has empty narrative, a finding claims evidence that is not in the evidence file, an ID is unknown, or the engagement file is incomplete. It prints coverage: checks run, passed, failed, not assessed.
- `build`: engagement plus findings plus evidence plus template to `.docx`. If the evidence was pseudonymised, `build` swaps the tokens back using the local mapping file.

The template is a normal Word document with placeholders, rendered with `docxtpl` (Jinja in Word). `build --template <path>` takes any template; without it, the default is used.

**Templates are customisable, because every consultancy has its own** (owner's requirement; levels are Claude's call, see section 11):

1. **Default template.** Generic and neutral, written from scratch. Its structure follows the common health-check skeleton in 7.9 (the owner's CDW reports used the same one), with no CDW text or branding.
2. **Restyle the default.** Open it in Word and change cover, logo, colours, fonts, header and footer, and fixed text such as a company introduction or legal disclaimer. No code; the placeholders stay where they are.
3. **Restructure.** Reorder, rename or remove sections, or add fixed sections, by moving the placeholder blocks in Word. A template guide in the repo lists every field and block with a copy-paste snippet.
4. **Bring your own company template.** The skill takes an existing company report (`.docx`), proposes where each block goes, inserts the placeholders into a copy, and renders the sample tenant through it so the result can be checked. This ships with the community release (section 9), not in the owner's first test.

Labels are configurable in the engagement file: the three severity names (Red, Amber, Green by default; for example High, Medium, Low) and their colours, so a company scale fits without touching the catalog.

`validate` also checks the template: a placeholder the data does not provide, or a required block missing, is reported before build.

### 7.9 Document structure

1. Cover and table of contents
2. Document Control: revision history; approval and distribution (blank sign-off fields)
3. Executive Summary: overall position and the top risks
4. Introduction: purpose, scope, method (collector and catalog versions, run date, identity, permissions), areas covered, environment summary
5. Findings and Recommendations: RAG legend, summary table (ID, section, finding, recommendation, colour-coded RAG)
6. One section per area: Subscription and Governance, Compute, Storage, Networking, Business Continuity, IAM Security and Monitoring. Each has its narrative (including what passed), its inventory tables, and then its findings, with evidence and inventory tables cut to the first 15 rows.
7. Current-state Architecture (placeholder until phase 3)
8. Appendix A: NCSC Cloud Security Principles matrix (principle to findings)
9. Appendix B: Coverage, every catalog check with its status, including not assessed and why
10. Appendix C: full evidence tables

### 7.10 Skill

`skills/azure-health-check-report/SKILL.md` drives this sequence:

1. Find or create `engagement.yaml` (interview the consultant if missing).
2. Ask for the evidence file. The skill does not run the collector, so the AI process never touches Azure.
3. Run `draft`.
4. Write the narrative fields from the evidence and catalog only, in the style rules of section 5.
5. Stop. Tell the consultant what to review, and list Red findings and anything not assessed.
6. After the consultant confirms, run `validate` and `build`.
7. Render the `.docx` to images where LibreOffice is available, check layout, and report coverage.

When the evidence is pseudonymised, steps 6 and 7 change (Claude's call, see section 11): the skill builds and checks a tokenised preview, then runs `build --final`, which writes the real-name document. The skill never opens the final document, and `build` and `validate` never print identifiers. The layout check on the preview is enough, because the final document differs only in the text of names.

### 7.11 Pseudonymisation

*In v1, off by default, switched on per engagement (owner's decision).*

`-Pseudonymise` promises that nothing identifying about the client reaches the AI (Claude's call, see section 11). It replaces every identifier with a stable token (`SUB-01`, `RG-014`, `VM-033`):

- tenant ID, subscription IDs and names
- resource group and resource names, and full resource IDs (which embed all of these)
- IP addresses and address ranges
- the executing identity's UPN, and principal names and IDs in role assignments
- Key Vault secret, certificate and key names
- tag values, custom policy and initiative names (built-in policy names are public and stay)

It writes a mapping file next to the evidence. The mapping file stays on the consultant's machine, is never read by the skill, and is used only by `build --final`. A CI test runs the collector's output for the sample tenant through pseudonymisation and fails if any original identifier survives.

**The swap must never corrupt the report** (owner's main concern). A wrong swap, such as a finding pointing at the wrong VM, would ruin the whole document. So:

- **The AI never swaps anything.** Tokens go out and real names come back through code: an exact lookup in the mapping file, never a model.
- **Tokens are keyed by full resource ID**, not by name, so two resources with the same name in different subscriptions get different tokens.
- **Tokens have a fixed, delimited format** (for example `[[VM-033]]`), so replacement is exact and `VM-033` can never match inside `VM-0331` or inside ordinary text.
- **`validate` checks every token in the findings file before build.** A token that is not in the evidence (mistyped or invented by the AI) stops the build. A token mentioned in a finding but absent from that finding's evidence is listed for the consultant to confirm.
- **Round-trip test in CI.** The sample tenant is built twice, once from raw evidence and once pseudonymised and swapped back, and the two documents must have identical tables and identical names in the text.

## 8. Testing

- Pester tests for each check's evaluation logic against recorded Azure responses, with Az cmdlets mocked.
- pytest for draft, validate and build against sample evidence, including partial and not assessed cases.
- A sample evidence file for a fictitious tenant renders a complete sample report in CI. The rendered report is the regression check for the template.
- A live acceptance run against a subscription the owner controls before each release.

## 9. Delivery order

The owner tests it on their own engagements first, then it is released to the community (owner's decision). Releasing it is part of the plan, not an option.

0. Baseline: the owner runs the current v1.2.0 script against their own lab tenant and keeps the HTML. This shows what the tenant holds and gives a reference to compare the refactored collector against.
1. Refactor into the module, add the evidence JSON and the catalog for existing checks, with the HTML output unchanged. The owner reruns it on the lab tenant: same findings as the baseline, plus the JSON.
2. Report builder (draft, validate, build) and the default template.
3. Skill.
4. Pseudonymisation, with the swap safeguards in 7.11.
5. End-to-end test on the owner's lab tenant: the owner runs the collector, then the skill drafts, the owner reviews, and the Word is built, once plain and once pseudonymised. Then the owner's first real engagement, run from the repo clone. Fix what both show.
6. Community release: the builder packaged as a `uv` tool and published to PyPI; the skill installable in Claude Code and in GitHub Copilot; one release workflow that publishes the Gallery module, the builder and the skill from the same tag; README and a Get Practical post.
7. Phase 2 checks.
8. Phase 3 diagrams (separate design).

**Version compatibility** (Claude's call, see section 11). The evidence records the catalog version it was collected with. `build` refuses evidence from a different catalog major version and warns on a different minor version, so a module from the Gallery and a builder from another release cannot silently mix check IDs or wording.

## 10. Left to the builder

- Internal module structure, function names, JSON schema details.
- The exact wording of each catalog entry and its NCSC mapping, following section 7.3.
- Table styling and the visual design of the default template.
- How evidence tables are cut down in the body, if 15 rows reads badly.

## 11. Calls made by Claude during the design review

A reviewer read this design as a builder would. These answers were settled by Claude, not by the owner, and are open to correction:

1. **Passed checks and inventory appear in the body** (7.7, 7.9). Findings are failures only, but each area section describes what passed and shows inventory tables, as the past reports did. Green means a low-priority issue, as in the past reports' legend.
2. **Client-specific criteria come from a `criteria.json` given to the collector** (7.4), so evaluation stays in PowerShell and a client operator needs one file.
3. **Pseudonymisation covers every identifier, with a CI leak test** (7.11), because the point of the option is to tell a client's security team that nothing identifying reaches the AI.
4. **With pseudonymised evidence, the AI checks a tokenised preview and never opens the final document** (7.10).
5. **The builder refuses evidence from a different catalog major version** (section 9), because collector and builder will ship through different channels once released.
6. **Template customisation comes in four levels** (7.8): default, restyle in Word, restructure with the template guide, and convert a company's own report with the skill. The fourth ships with the community release. Severity labels and colours are configurable.
7. **The README roadmap is folded into phase 2 where it produces report evidence**, and the rest is parked (7.5).
