# Collector and Evidence Implementation Plan (plan 1 of 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `Invoke-AzHealthCheck.ps1` into the `AzHealthCheck` module, which still writes today's HTML and also writes an evidence JSON keyed by a check catalog, records every check it could not assess, and accepts a client criteria file.

**Architecture:** First pin today's behaviour: a fictitious tenant is served through Pester mocks, and the legacy script's HTML for it is committed as a golden file. The script is then lifted into a module and split into collectors that fill one results container, plus a pure HTML renderer. The golden file must still match after every refactor step. Evidence, catalog and criteria are built on top of that container.

**Tech Stack:** Windows PowerShell 5.1 and PowerShell 7.2+, Az PowerShell modules (mocked in tests), Pester 5.6+, JSON Schema draft-07 (validated with `Test-Json` in tests on PowerShell 7), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-health-check-report-design.md` (sections 2, 4, 5, 7.2, 7.3, 7.4, 7.5 "Already in the script" column, 8, 9 steps 0 and 1).

**Plan sequence:** 1 collector and evidence (this plan); 2 report builder and default template; 3 skill; 4 pseudonymisation; 5 community release; 6 phase 2 checks. Diagrams get their own design later. Each plan ships working software on its own.

## Global Constraints

- Windows PowerShell 5.1 and PowerShell 7.2 or later (`PowerShellVersion = '5.1'`, `CompatiblePSEditions = @('Desktop','Core')`); owner's decision, 17 December 2026, because the owner and client jump boxes run 5.1. Code under `src/` uses nothing 5.1 lacks: no `Test-Json`, no `ConvertFrom-Json -AsHashtable` or `-Depth`, no `$IsWindows` (use `$env:OS -eq 'Windows_NT'`), no ternary, `??`, `?.`, `&&` or `||`, no `ForEach-Object -Parallel`. `ConvertTo-Json` is called with `-InputObject`, never through the pipeline, so single-item arrays stay arrays. Files that must be UTF-8 without BOM are written with `[System.IO.File]::WriteAllText` and `New-Object System.Text.UTF8Encoding $false`.
- The whole suite passes under both `pwsh` and `powershell.exe`. Tests that need `Test-Json` run on Core only (`-Skip:($PSVersionTable.PSEdition -eq 'Desktop')`). CI runs the suite on `ubuntu-latest` (`pwsh`) and on `windows-latest` (`powershell`). Pester 5.6 or later. JSON schemas are draft-07, because `Test-Json` on PowerShell 7.2 and 7.3 does not support 2020-12.
- The collector is read-only. Source under `src/` calls no Az cmdlet with a verb other than `Get`, except `Set-AzContext` and `Connect-AzAccount`.
- `Invoke-AzHealthCheck` run against a tenant with no read errors and no criteria file produces HTML identical to the legacy script (after CRLF to LF normalisation and trimming the trailing newline). The golden test guards this.
- The golden HTML is generated only from the legacy script `Invoke-AzHealthCheck.ps1` at the repo root, never from module output. A failing golden test is fixed in the module, never by regenerating the golden file.
- `src/**` and `Invoke-AzHealthCheck.ps1` are ASCII only (the PowerShell Gallery rejected non-ASCII before; see legacy v1.0.7). Catalog text is British English, plain, with no em dashes.
- Output from a real tenant (HTML or evidence) is never committed.
- Module name `AzHealthCheck`. Its only public function is `Invoke-AzHealthCheck`. Private functions use the `Ahc` noun prefix (for example `Invoke-AhcCollection`).
- The catalog lives at `src/AzHealthCheck/catalog/checks.json`, so it ships inside the module. This deviates from the spec's `catalog/checks.json` (spec 7.2 allows layout changes). Plan 2's builder reads it from this path.
- Commit messages use a conventional prefix (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `ci:`, `chore:`) and carry no `Co-Authored-By` line or any other AI attribution.
- Work happens on a feature branch cut from `design/report-pipeline`, never on `main`. The repo-local `user.email` is already `jcosta@getpractical.co.uk`; do not change it.

## Review Focus

1. **One subscription, or one matching resource.** PowerShell unwraps single-item arrays, so `rows` or `run.subscriptions` can serialise as an object. Expected: always JSON arrays. Test: `SingleSub` variant in Task 8.
2. **Nested criteria in the evidence.** `ConvertTo-Json` truncates at depth 2 by default. Expected: `run.criteria.production.tag.value` survives. Test: Task 9.
3. **Names with markup or non-ASCII characters** (`</script>`, accented letters, quotes in tag values). Expected: the HTML encodes them and the JSON round-trips them unchanged. Test: `SpecialChars` variant in Task 8.
4. **A whole resource read denied in one subscription** (for example `Get-AzVM` returns 403). Expected: the checks fed by that read are not assessed for that subscription only, and every other check and subscription still runs. Test: `VmReadDenied` variant in Task 6.
5. **An output folder that does not exist or has spaces in its path.** Expected: it is created and both files are written there. Test: Task 2 and Task 8.

---

### Task 0: Owner baseline on the lab tenant (manual, owner only)

Do this before Task 2 lands. The AI agent does not run it: the AI never touches Azure (spec 4).

- [ ] **Step 1:** In a PowerShell 7 session signed in to the lab tenant (`Connect-AzAccount`), run the legacy script from the clone:

```powershell
& C:\Dev\Azure-HealthCheck\Invoke-AzHealthCheck.ps1
```

Expected: `[INFO] Report written to: C:\TEMP\Health Check script\Azure-HealthCheck_<tenant>_MULTI_<timestamp>.html`

- [ ] **Step 2:** Copy that HTML to `C:\Dev\Azure-HealthCheck-baseline\` (outside the repo). It is used in Task 11. Never commit it.

---

### Task 1: Test harness, fictitious tenant and golden HTML from the legacy script

**Files:**
- Create: `tests/helpers/AzStubs.ps1`, `tests/helpers/Golden.ps1`, `tests/fixtures/FictitiousTenant.ps1`, `tests/Legacy.Golden.Tests.ps1`, `tests/golden/fictitious-tenant.html` (generated), `tests/Invoke-Tests.ps1`, `.github/workflows/ci.yml`, `.gitignore`

**Interfaces:**
- Produces:
  - `AzStubs.ps1`: one `[CmdletBinding()]` global stub function per Az cmdlet the legacy script calls (`Get-AzContext`, `Connect-AzAccount`, `Get-AzSubscription`, `Set-AzContext`, `Get-AzResourceGroup`, `Get-AzResourceLock`, `Get-AzVM`, `Get-AzRecoveryServicesVault`, `Get-AzRecoveryServicesBackupItem`, `Get-AzMetric`, `Get-AzDisk`, `Get-AzPublicIpAddress`, `Get-AzStorageAccount`, `Get-AzStorageBlobServiceProperty`, `Get-AzStorageFileServiceProperty`, `Get-AzKeyVault`, `Get-AzKeyVaultSecret`, `Get-AzKeyVaultCertificate`, `Get-AzKeyVaultKey`, `Get-AzVirtualNetwork`, `Get-AzNetworkInterface`, `Get-AzNetworkSecurityGroup`, `Get-AzDiagnosticSetting`, `Get-AzResource`, `Get-AzPolicyAssignment`, `Get-AzSecurityPricing`, `Get-AzWebApp`, `Get-AzRoleAssignment`), each declaring every parameter the script passes to it, so tests run where Az is not installed.
  - `Register-AhcFictitiousTenant [-ModuleName <string>] [-Variant <string[]>]`: registers Pester mocks that serve the tenant below. Without `-ModuleName` the mocks apply to the caller (the legacy script); with it, to that module. `Set-AzContext` sets `$global:AhcFixtureSubscriptionId`, and every other mock answers for that subscription. `Get-Date` is mocked to return `[datetime]::new(2026,12,17,9,0,0,[DateTimeKind]::Utc)`, or that value formatted when `-Format` is given.
  - `Assert-AhcGoldenHtml -Actual <string> -GoldenPath <string>`: normalises CRLF to LF and trims the trailing newline on both sides, then `Should -BeExactly`. When `$env:AHC_UPDATE_GOLDEN -eq '1'` it writes `-Actual` to the golden path instead.

**Fictitious tenant, variant `Base`** (context: tenant `11111111-1111-1111-1111-111111111111`, account `consultant@contoso.example`). Every object carries the properties the legacy script reads, including `Id` or `ResourceId` in the form `/subscriptions/<sub>/resourceGroups/<rg>/providers/<type>/<name>`.

| Subscription | Content |
|---|---|
| A `aaaaaaaa-0000-0000-0000-000000000001` "Contoso Production", Enabled | RGs: `rg-prod-app` (tags Environment=Production, Owner=ops; lock CanNotDelete), `rg-prod-data` (Environment=Production; no lock), `rg-shared` (no tags; no lock). VMs: `vm-app01` in rg-prod-app (PowerState `VM running`, tags Environment=Production and Owner=ops, OS disk managed Premium_LRS, no data disks, backed up, CPU 168 hourly averages of 90.0); `vm-legacy01` in rg-prod-data (`VM stopped`, no tags, OS disk managed Standard_LRS, one unmanaged data disk, not backed up, CPU 168 averages of 10.0). Vault `rsv-prod` with one AzureVM item whose FriendlyName is `vm-app01`. Disks: `vm-app01-os` and `vm-legacy01-os` (ManagedBy set), `disk-orphan01` (no ManagedBy, Standard_LRS, 128 GB). Public IPs: `pip-app01` (attached), `pip-orphan01` (unattached, Static, Standard, 20.0.0.10). Storage: `stprodapp01` (StorageV2, Standard_GRS, TLS1_2, blob public access false, DefaultAction Deny, blob and file soft delete enabled); `stlegacy01` (Storage, Standard_LRS, TLS1_0, blob public access true, DefaultAction Allow, blob and file soft delete disabled). Key Vaults: `kv-prod-app` (purge protection on; secret `sql-conn` expiring 2027-01-16; certificate `web-tls` expiring 2027-07-05; key `cmk` with no expiry); `kv-legacy` (purge protection off; no objects). VNet `vnet-prod`: `snet-app` (NSG), `snet-legacy` (no NSG). NICs: `nic-app01` (NSG), `nic-legacy01` (no NSG). NSG `nsg-app`: `AllowRdpInternet` (Inbound, Allow, source `*`, port `3389`, priority 100) and `AllowHttpsVnet` (Inbound, Allow, source `10.0.0.0/8`, port `443`, priority 200). Activity Log diagnostic setting with a WorkspaceId. SQL: `Microsoft.Sql/servers` `sql-prod-01` in rg-prod-data with `publicNetworkAccess` Enabled. Policy assignment `allowed-locations` "Allowed locations". Defender: VirtualMachines Standard, StorageAccounts Free. Web app `app-prod-web` (Kind app, PublicNetworkAccess null). Role assignments: Owner, User, "Alice Admin"; Contributor, ServicePrincipal, "deploy-sp"; Reader, Group, "Auditors". |
| B `bbbbbbbb-0000-0000-0000-000000000002` "Contoso Development", Enabled | RG `rg-dev-sandbox` (Environment=Dev; no lock). No VMs, Recovery Services vaults, disks, public IPs, storage accounts, Key Vaults, VNets, NICs, NSGs, SQL, policy assignments, web apps or role assignments. No Activity Log diagnostic setting. Defender: VirtualMachines Free. |
| C `cccccccc-0000-0000-0000-000000000003` "Contoso Legacy", Disabled | Excluded by the state filter; any call for it fails the test. |

**Variants** (combinable with `Base`; Tasks 6 and 8 use them): `LockReadDenied` (`Get-AzResourceLock` throws `AuthorizationFailed` in A); `SecretsDenied` (`Get-AzKeyVaultSecret` throws `Forbidden` for `kv-prod-app`); `VmReadDenied` (`Get-AzVM` throws `AuthorizationFailed` in A); `NoWebApps` (`Get-AzWebApp` returns nothing); `SingleSub` (`Get-AzSubscription` returns only B); `SpecialChars` (B's RG is named `rg-caf` + U+00E9 + `-</script>` and its Environment tag value is `Dev "quoted"`).

- [ ] **Step 1: Write the golden test** in `tests/Legacy.Golden.Tests.ps1`

```powershell
Describe 'Legacy script against the fictitious tenant' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant
        Mock Out-File { $global:AhcLegacyHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    It 'matches the committed golden HTML' {
        Assert-AhcGoldenHtml -Actual $global:AhcLegacyHtml -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'never queries the disabled subscription' {
        Should -Invoke Set-AzContext -Scope Describe -Times 2 -Exactly
        Should -Invoke Set-AzContext -Scope Describe -Times 0 -ParameterFilter { $SubscriptionId -like 'cccccccc*' }
    }
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: FAIL, golden file not found.

- [ ] **Step 3: Implement the stubs, the fixture and `Golden.ps1`**, then generate the golden once:

```powershell
$env:AHC_UPDATE_GOLDEN = '1'; pwsh -NoProfile -File tests/Invoke-Tests.ps1; Remove-Item Env:AHC_UPDATE_GOLDEN
```

Open `tests/golden/fictitious-tenant.html` in a browser and check that each table shows the fixture rows (for example "NSG rules exposing RDP/SSH" lists `AllowRdpInternet` only).

- [ ] **Step 4: Run the tests without the variable**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: 2 passed.

- [ ] **Step 5: Add CI and ignore rules.** `tests/Invoke-Tests.ps1` installs Pester 5.6+ if missing and runs `Invoke-Pester -Path $PSScriptRoot -Output Detailed -CI`. `.github/workflows/ci.yml` runs it on `ubuntu-latest` for pushes and pull requests. `.gitignore` adds `*.evidence.json`, `out/` and `Azure-HealthCheck_*.html`.

- [ ] **Step 6: Commit**

```bash
git add tests .github/workflows/ci.yml .gitignore
git commit -m "test: pin legacy HTML output against a fictitious tenant"
```

---

### Task 2: Lift the script into the AzHealthCheck module

**Files:**
- Create: `src/AzHealthCheck/AzHealthCheck.psd1`, `src/AzHealthCheck/AzHealthCheck.psm1`, `src/AzHealthCheck/Public/Invoke-AzHealthCheck.ps1`, `src/AzHealthCheck/Private/Helpers.ps1`, `tests/Module.Golden.Tests.ps1`

**Interfaces:**
- Consumes: Task 1 helpers and fixture.
- Produces: `Invoke-AzHealthCheck [-OpenAfterExport] [-CpuHighThresholdPercent <int> = 80] [-CpuTopNPerSubscription <int> = 20] [-RequiredTags <string[]> = @()] [-OutputPath <string>]` returning `[pscustomobject]@{ HtmlPath = <string>; EvidencePath = $null }`. The default `-OutputPath` is `C:\TEMP\Health Check script` on Windows and `Join-Path $HOME 'AzHealthCheck'` elsewhere; a missing folder is created. `Private/Helpers.ps1` holds the legacy helpers unchanged: `Write-Info`, `ConvertTo-PlainString`, `HtmlEncode`, `SafeHtmlId`, `New-NoteHtml`, `Get-Percentile`, `New-TableHtml`, `Get-SubScore`, `Get-PercentPair`. The `.psm1` dot-sources `Private/*.ps1`, `Private/*/*.ps1` and `Public/*.ps1` and exports `Invoke-AzHealthCheck` only.

- [ ] **Step 1: Write the failing test** in `tests/Module.Golden.Tests.ps1`

```powershell
Describe 'AzHealthCheck module' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $script:Out = Join-Path $TestDrive 'out dir/new'
        $script:Result = Invoke-AzHealthCheck -OutputPath $script:Out
    }
    It 'writes HTML identical to the legacy golden' {
        Assert-AhcGoldenHtml -Actual (Get-Content $script:Result.HtmlPath -Raw) -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'creates a missing output folder with spaces in its path' {
        Split-Path $script:Result.HtmlPath | Should -Be (Resolve-Path $script:Out).Path
    }
    It 'names the file as the legacy script did' {
        Split-Path $script:Result.HtmlPath -Leaf | Should -Be 'Azure-HealthCheck_11111111-1111-1111-1111-111111111111_MULTI_20261217-090000.html'
    }
    It 'exports only Invoke-AzHealthCheck' {
        (Get-Command -Module AzHealthCheck).Name | Should -Be @('Invoke-AzHealthCheck')
    }
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: FAIL, module manifest not found.

- [ ] **Step 3: Move the script body** (from `#Connect to Azure` to the end) into `Invoke-AzHealthCheck`, unchanged except for the output folder and the return object. Write the manifest with `ModuleVersion = '2.0.0'`, a new GUID, `PowerShellVersion = '5.1'`, `CompatiblePSEditions = @('Desktop','Core')` and `FunctionsToExport = 'Invoke-AzHealthCheck'`. Make the suite run under Windows PowerShell 5.1 too: `tests/Invoke-Tests.ps1` uses an already-imported Pester 5.6+ if there is one, else imports or installs one; `.github/workflows/ci.yml` gains a `windows-latest` job that runs the suite with `shell: powershell`. Run the full suite under both `pwsh` and `powershell.exe` before committing; both golden tests must pass on both.

- [ ] **Step 4: Run the tests**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: all passed, including the Task 1 legacy test.

- [ ] **Step 5: Commit**

```bash
git add src tests/Module.Golden.Tests.ps1
git commit -m "refactor: lift the health check script into the AzHealthCheck module"
```

---

### Task 3: Results container and pure HTML renderer

**Files:**
- Create: `src/AzHealthCheck/Private/Results/New-AhcResults.ps1`, `src/AzHealthCheck/Private/Html/ConvertTo-AhcHtml.ps1`
- Modify: `src/AzHealthCheck/Public/Invoke-AzHealthCheck.ps1`

**Interfaces:**
- Produces:
  - `New-AhcResults -TenantId <string> -UserName <string> -RunTime <datetime> -Subscriptions <object[]> -Settings <hashtable>` returning a hashtable with exactly these keys:
    - `Context = @{ TenantId; UserName; RunTime; Subscriptions; Settings }`
    - `Rows = @{ Gov; Vm; Disk; Pip; Storage; VmDiskModern; Kv; KvExpiry; NsgSubnetsMissing; NsgNicsMissing; NsgOpenMgmtRules; ActivityLogDiag; SqlInstance; PolicyAssignment; VmCpuHigh; Defender; VmStopped; TaggingGap; PublicAppService; PublicSql; PrivIdentity }`, each a `[System.Collections.Generic.List[object]]` that holds the legacy row objects unchanged
    - `Totals = @{}`, keyed by subscription ID, each `@{ Rg = <int>; Vm = <int>; Storage = <int> }`
    - `SubStats = [List[object]]`, holding the legacy per-subscription stats objects
  - `Settings` is `@{ RequiredTags = <string[]>; CpuHighThresholdPercent = <int>; CpuTopNPerSubscription = <int>; Production = $null }`.
  - `ConvertTo-AhcHtml -Results <hashtable>` returns the full HTML string. It is pure: no Az calls, no file writes, no `Get-Date` (it uses `Context.RunTime`).

- [ ] **Step 1: Run the golden tests** to confirm they pass before the refactor.

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1` Expected: all passed.

- [ ] **Step 2: Refactor.** `Invoke-AzHealthCheck` fills a container from `New-AhcResults` instead of the loose `$govResults`-style arrays, and the code from "Global summary numbers" to the end of the HTML moves into `ConvertTo-AhcHtml`. `Invoke-AzHealthCheck` writes the returned string with `Out-File -Encoding UTF8`, as before.

- [ ] **Step 3: Run the tests**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: all passed, with no golden change.

- [ ] **Step 4: Commit**

```bash
git add src
git commit -m "refactor: separate the results container from HTML rendering"
```

---

### Task 4: Collection orchestration and the governance, compute and storage collectors

**Files:**
- Create: `src/AzHealthCheck/Private/Collect/Invoke-AhcCollection.ps1`, `Invoke-AhcGovernanceCollector.ps1`, `Invoke-AhcComputeCollector.ps1`, `Invoke-AhcStorageCollector.ps1`, `src/AzHealthCheck/Private/Results/Add-AhcSubscriptionStats.ps1` (the collectors in `Private/Collect/`), `tests/Collection.Tests.ps1`
- Modify: `src/AzHealthCheck/Public/Invoke-AzHealthCheck.ps1`

**Interfaces:**
- Consumes: `New-AhcResults`, `ConvertTo-AhcHtml` (Task 3).
- Produces:
  - `Invoke-AhcCollection -Settings <hashtable>` returning the results hashtable. It gets the context (connecting if needed), lists the subscriptions in state Enabled or Warned sorted by name, always as an array (`@(...)`: the legacy `$subscriptions.IndexOf($sub)` fails when there is only one), and for each one sets the context, runs the collectors in the legacy order, then calls `Add-AhcSubscriptionStats`.
  - Every collector has the signature `-Results <hashtable> -Subscription <object> -Settings <hashtable>`, appends rows in the legacy order and returns nothing. Governance covers RG locks and RG tags. Compute covers VMs (backup, stopped, VM tags, legacy disks, CPU with the top-N trim), unattached disks and unattached public IPs. Storage covers storage accounts.
  - Collectors set `Results.Totals[<subId>]` (`Rg` = RG count, `Vm` = VM count, `Storage` = storage account count).
  - `Add-AhcSubscriptionStats -Results <hashtable> -Subscription <object>` computes every per-subscription counter from `Rows` filtered by `SubscriptionId` (`PublicFacing` = PublicAppService plus PublicSql rows, as legacy), scores it with `Get-SubScore`, and appends the stats object.
- Code not yet moved (Key Vault, network, monitoring, inventory, security) stays inline in `Invoke-AhcCollection` until Task 5.

- [ ] **Step 1: Write the failing test** in `tests/Collection.Tests.ps1`

```powershell
Describe 'Invoke-AhcCollection' {
    BeforeAll {
        # same dot-sourcing as Module.Golden.Tests.ps1, then:
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $script:R = InModuleScope AzHealthCheck {
            Invoke-AhcCollection -Settings @{ RequiredTags = @(); CpuHighThresholdPercent = 80; CpuTopNPerSubscription = 20; Production = $null }
        }
    }
    It 'records totals per subscription' {
        $script:R.Totals['aaaaaaaa-0000-0000-0000-000000000001'].Rg | Should -Be 3
        $script:R.Totals['aaaaaaaa-0000-0000-0000-000000000001'].Vm | Should -Be 2
        $script:R.Totals['bbbbbbbb-0000-0000-0000-000000000002'].Storage | Should -Be 0
    }
    It 'keeps stats in subscription order' {
        $script:R.SubStats.Name | Should -Be @('Contoso Development', 'Contoso Production')
    }
    It 'renders without touching Azure' {
        InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) $null = ConvertTo-AhcHtml -Results $R }
        Should -Invoke Get-AzVM -ModuleName AzHealthCheck -Scope Describe -Times 2 -Exactly
    }
}
```

(`Get-AzVM` runs once per subscription during collection and never during rendering.)

- [ ] **Step 2: Run it and see it fail**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: FAIL, `Invoke-AhcCollection` not recognised.

- [ ] **Step 3: Extract the orchestration and the three collectors.** `Invoke-AzHealthCheck` becomes: build Settings from its parameters, call `Invoke-AhcCollection`, call `ConvertTo-AhcHtml`, write the file, return the paths.

- [ ] **Step 4: Run the tests**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: all passed, with no golden change.

- [ ] **Step 5: Commit**

```bash
git add src tests/Collection.Tests.ps1
git commit -m "refactor: extract collection orchestration and first collectors"
```

---

### Task 5: Key Vault, network, monitoring, inventory and security collectors

**Files:**
- Create: `src/AzHealthCheck/Private/Collect/Invoke-AhcKeyVaultCollector.ps1`, `Invoke-AhcNetworkCollector.ps1`, `Invoke-AhcMonitoringCollector.ps1`, `Invoke-AhcInventoryCollector.ps1`, `Invoke-AhcSecurityCollector.ps1`
- Modify: `src/AzHealthCheck/Private/Collect/Invoke-AhcCollection.ps1`

**Interfaces:**
- Produces five collectors with the Task 4 signature. Key Vault covers config and expiry. Network covers subnets, NICs and NSG rules. Monitoring covers Activity Log diagnostics. Inventory covers SQL instances and policy assignments. Security covers Defender, public App Services, public SQL and privileged identity. They are called in the legacy order: KeyVault, Network, Monitoring, Inventory, Security.

- [ ] **Step 1: Run the tests** to confirm they pass before the refactor. Expected: all passed.
- [ ] **Step 2: Move the remaining inline code** into the five collectors. `Invoke-AhcCollection` then contains no Az call except context and subscription listing.
- [ ] **Step 3: Run the tests**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: all passed, with no golden change.

- [ ] **Step 4: Commit**

```bash
git add src
git commit -m "refactor: extract the remaining collectors"
```

---

### Task 6: Record checks that could not be assessed

Today read failures are swallowed (`-ErrorAction SilentlyContinue`, empty `catch`). Some even produce false findings: a failed lock read lists every RG as unlocked. Spec 4: not assessed must look different from passed.

**Files:**
- Create: `src/AzHealthCheck/Private/Results/Invoke-AhcRead.ps1`, `tests/NotAssessed.Tests.ps1`
- Modify: every collector, `New-AhcResults.ps1` (adds `NotAssessed = [List[object]]`), `ConvertTo-AhcHtml.ps1`

**Interfaces:**
- Produces:
  - `Invoke-AhcRead -Results <hashtable> -CheckIds <string[]> -SubscriptionId <string> -Scope <string> -ScriptBlock <scriptblock>` runs the script block (whose Az calls use `-ErrorAction Stop`) and returns its output. On an exception it appends `[pscustomobject]@{ CheckIds; SubscriptionId; Scope; Reason }` to `Results.NotAssessed` and returns `$null`. `Reason` is the first line of the exception message, cut to 300 characters.
  - When `NotAssessed` is not empty, `ConvertTo-AhcHtml` adds a section titled `Checks not fully assessed`, before the subscription filters. It is a `New-TableHtml` table with Id `not-assessed` and columns Subscription, Checks, Scope, Reason. With no entries the HTML is unchanged.
- Reads to wrap, and the check IDs they feed (the IDs are defined in Task 7; use these strings now):

| Read | CheckIds | Scope | On failure |
|---|---|---|---|
| `Get-AzResourceGroup` | GOV-002, GOV-003 | `resourceGroups` | no RG rows for the subscription |
| `Get-AzResourceLock` | GOV-002 | `locks` | no GOV-002 rows for the subscription |
| `Get-AzVM -Status` | GOV-003, CMP-003, CMP-004, CMP-005, BCR-001 | `virtualMachines` | no VM rows for the subscription |
| `Get-AzRecoveryServicesVault` | BCR-001 | `vaults` | no backup rows for the subscription |
| `Get-AzRecoveryServicesBackupItem` | BCR-001 | vault name | continue with the other vaults |
| `Get-AzMetric` | CMP-005 | VM name | no CPU row for that VM |
| `Get-AzDisk` | CMP-001 | `disks` | |
| `Get-AzPublicIpAddress` | CMP-002 | `publicIPAddresses` | |
| `Get-AzStorageAccount` | STG-001 to STG-005 | `storageAccounts` | |
| `Get-AzStorageBlobServiceProperty` and `Get-AzStorageFileServiceProperty` | STG-004 | account name | row kept with `SoftDeleteEnabled = 'Unknown'` |
| `Get-AzKeyVault` | SEC-001, SEC-002 | `vaults` | |
| `Get-AzKeyVaultSecret`, `Get-AzKeyVaultCertificate`, `Get-AzKeyVaultKey` | SEC-002 | `<vault>/secrets`, `<vault>/certificates`, `<vault>/keys` | |
| `Get-AzVirtualNetwork` / `Get-AzNetworkInterface` / `Get-AzNetworkSecurityGroup` | NET-001 / NET-002 / NET-003 | `virtualNetworks` / `networkInterfaces` / `networkSecurityGroups` | |
| `Get-AzDiagnosticSetting` | SEC-007 | `activityLog` | no ActivityLogDiag row (legacy wrongly reported "not configured") |
| `Get-AzResource` (SQL inventory, per type) | CMP-006 | resource type | |
| `Get-AzPolicyAssignment` | GOV-004 | `policyAssignments` | |
| `Get-AzSecurityPricing` | SEC-003 | `pricings` | |
| `Get-AzWebApp` | SEC-004 | `sites` | |
| `Get-AzResource -ExpandProperties` (public SQL, per type) | SEC-005 | resource type | |
| `Get-AzRoleAssignment` | SEC-006 | `roleAssignments` | |

A missing CPU metric (no data) is still not a failure, as the legacy note says. Only an exception is.

- [ ] **Step 1: Write the failing tests** in `tests/NotAssessed.Tests.ps1`. Each `Context` registers `Base` plus one variant and runs `Invoke-AhcCollection` with default Settings:

```powershell
Context 'LockReadDenied' {
    It 'records GOV-002 as not assessed for A only' {
        $na = @($R.NotAssessed | Where-Object { 'GOV-002' -in $_.CheckIds })
        $na.Count | Should -Be 1
        $na[0].SubscriptionId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
        $na[0].Scope | Should -Be 'locks'
        $na[0].Reason | Should -Match 'AuthorizationFailed'
    }
    It 'reports no unlocked RGs for A, and still reports B' {
        @($R.Rows.Gov | Where-Object SubscriptionId -like 'aaaaaaaa*').Count | Should -Be 0
        @($R.Rows.Gov | Where-Object SubscriptionId -like 'bbbbbbbb*').Count | Should -Be 1
    }
}
Context 'SecretsDenied' {
    It 'records kv-prod-app/secrets and lists no secret rows' {
        ($R.NotAssessed | Where-Object Scope -eq 'kv-prod-app/secrets').CheckIds | Should -Be @('SEC-002')
        @($R.Rows.KvExpiry | Where-Object ObjectType -eq 'Secret').Count | Should -Be 0
    }
}
Context 'VmReadDenied' {
    It 'marks the VM-fed checks not assessed for A and keeps the rest of A' {
        ($R.NotAssessed | Where-Object Scope -eq 'virtualMachines').CheckIds |
            Should -Be @('GOV-003','CMP-003','CMP-004','CMP-005','BCR-001')
        @($R.Rows.Storage | Where-Object SubscriptionId -like 'aaaaaaaa*').Count | Should -Be 2
        @($R.Rows.Vm).Count | Should -Be 0
    }
    It 'shows the not-assessed section in the HTML' {
        $html = InModuleScope AzHealthCheck -Parameters @{ R = $R } { param($R) ConvertTo-AhcHtml -Results $R }
        $html | Should -Match 'Checks not fully assessed'
    }
}
```

- [ ] **Step 2: Run them and see them fail**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: FAIL. `NotAssessed` is missing from the results.

- [ ] **Step 3: Implement `Invoke-AhcRead`** and wrap each read in the table above. Then add the HTML section.

- [ ] **Step 4: Run the tests**

Run: `pwsh -NoProfile -File tests/Invoke-Tests.ps1`
Expected: all passed, with no golden change.

- [ ] **Step 5: Commit**

```bash
git add src tests/NotAssessed.Tests.ps1
git commit -m "feat: record checks that could not be assessed instead of hiding read errors"
```

---

### Task 7: Check catalog, its schema and the check map

**Files:**
- Create: `src/AzHealthCheck/catalog/checks.json`, `schemas/catalog.schema.json`, `src/AzHealthCheck/Private/Evidence/Get-AhcCatalog.ps1`, `src/AzHealthCheck/Private/Evidence/Get-AhcCheckMap.ps1`, `tests/Catalog.Tests.ps1`

**Interfaces:**
- Produces:
  - `checks.json`: `{ "version": "1.0.0", "sections": [...], "checks": [...] }`. Each check has `id`, `section`, `subsection`, `title`, `kind` (`check` or `inventory`), `defaultRag` (`Red`, `Amber` or `Green`; `null` for inventory), `ncsc` (array of `CSP <n>` or `CSP <n>.<m>`), `ncscNotApplicable` (bool; true only for cost or performance checks), `mcsb` (string or null), `criterion`, `justification`, `recommendation`, `references` (array of URLs) and `evidenceColumns` (array).
  - `sections`, in this order: `Subscription and Governance`, `Compute`, `Storage`, `Networking`, `Business Continuity`, `IAM, Security and Monitoring`.
  - `Get-AhcCatalog [-Path <string>]` returns the parsed catalog; the default path is `$PSScriptRoot/../../catalog/checks.json`.
  - `Get-AhcCheckMap` returns an `[ordered]` hashtable: id to `@{ Rows = <Rows key>; Filter = <scriptblock or $null>; Source = <'Rows' or 'Subscriptions'> }`.

**The v1 catalog** (`defaultRag`, NCSC and columns are fixed here; write `criterion`, `justification`, `recommendation` and `references` following spec 7.3, using Microsoft's UK OFFICIAL and UK NHS regulatory compliance initiative as the NCSC mapping reference):

| id | section / subsection | title | kind | RAG | ncsc | rows from (filter) | evidenceColumns |
|---|---|---|---|---|---|---|---|
| GOV-001 | Subscription and Governance / Subscriptions | Subscriptions in scope | inventory | | | Context.Subscriptions | SubscriptionId, SubscriptionName, State |
| GOV-002 | Subscription and Governance / Resource Locks | Resource groups without a management lock | check | Amber | CSP 2 | Gov | SubscriptionName, ResourceGroup, Location, LockLevels |
| GOV-003 | Subscription and Governance / Tagging | Resource groups and VMs missing required tags | check | Green | CSP 4 | TaggingGap | SubscriptionName, ResourceType, ResourceGroup, ResourceName, MissingTags |
| GOV-004 | Subscription and Governance / Azure Policy | Policy assignments at subscription scope | inventory | | | PolicyAssignment | SubscriptionName, DisplayName, Scope, PolicyDefinitionId |
| CMP-001 | Compute / Orphaned Resources | Unattached managed disks | check | Green | not applicable | Disk | SubscriptionName, ResourceGroup, DiskName, Location, SkuName, DiskSizeGB |
| CMP-002 | Compute / Orphaned Resources | Unattached public IP addresses | check | Green | not applicable | Pip | SubscriptionName, ResourceGroup, PublicIpName, Location, SkuName, IpAddress |
| CMP-003 | Compute / VM Power State | VMs stopped but not deallocated | check | Amber | not applicable | VmStopped | SubscriptionName, ResourceGroup, VMName, Location, PowerState |
| CMP-004 | Compute / VM Modernisation | VMs using Standard HDD or unmanaged disks | check | Amber | CSP 2 | VmDiskModern | SubscriptionName, ResourceGroup, VMName, OsDiskType, DataDiskTypes |
| CMP-005 | Compute / VM Rightsizing | VMs with sustained high CPU | check | Amber | not applicable | VmCpuHigh | SubscriptionName, ResourceGroup, VMName, CpuAvg7d, CpuP95_7d, Threshold |
| CMP-006 | Compute / SQL Estate | SQL instances | inventory | | | SqlInstance | SubscriptionName, ResourceGroup, ResourceType, Name, Location |
| STG-001 | Storage / Redundancy | Storage accounts | inventory | | | Storage | SubscriptionName, ResourceGroup, StorageAccountName, Kind, Replication, SoftDeleteEnabled, MinimumTlsVersion |
| STG-002 | Storage / Access Control and Security | Storage accounts accepting TLS below 1.2 | check | Amber | CSP 1 | Storage (`RawTls -in 'TLS1_0','TLS1_1'`) | SubscriptionName, ResourceGroup, StorageAccountName, MinimumTlsVersion |
| STG-003 | Storage / Access Control and Security | Storage accounts allowing blob public access | check | Amber | CSP 2 | Storage (`AllowBlobPublicAccess -eq $true`) | SubscriptionName, ResourceGroup, StorageAccountName, AllowBlobPublicAccess |
| STG-004 | Storage / Soft Delete | Storage accounts without soft delete | check | Amber | CSP 2 | Storage (`SoftDeleteEnabled -eq 'Disabled'`) | SubscriptionName, ResourceGroup, StorageAccountName, SoftDeleteEnabled |
| STG-005 | Storage / Access Control and Security | Storage accounts open to all networks | check | Amber | CSP 11 | Storage (`PublicNetworkAccess -eq 'Allow'`) | SubscriptionName, ResourceGroup, StorageAccountName, PublicNetworkAccess |
| NET-001 | Networking / NSGs | Subnets without a network security group | check | Amber | CSP 11 | NsgSubnetsMissing | SubscriptionName, ResourceGroup, VNetName, SubnetName |
| NET-002 | Networking / NSGs | Network interfaces without a network security group | check | Green | CSP 11 | NsgNicsMissing | SubscriptionName, ResourceGroup, NicName, Location |
| NET-003 | Networking / Network Access | NSG rules allowing RDP or SSH from the internet | check | Red | CSP 11, CSP 12 | NsgOpenMgmtRules | SubscriptionName, ResourceGroup, NsgName, RuleName, Source, DestinationPorts, Priority |
| BCR-001 | Business Continuity / Recovery Services Vaults | Virtual machines not protected by Azure Backup | check | Amber | CSP 2 | Vm | SubscriptionName, ResourceGroup, VMName, Location |
| SEC-001 | IAM, Security and Monitoring / Key Vault | Key Vaults without purge protection | check | Amber | CSP 2 | Kv (`-not $_.PurgeProtection`) | SubscriptionName, ResourceGroup, VaultName, SoftDelete, PurgeProtection |
| SEC-002 | IAM, Security and Monitoring / Key Vault | Key Vault objects expiring within 90 days | check | Amber | CSP 5 | KvExpiry | SubscriptionName, VaultName, ObjectType, Name, ExpiresOn, DaysToExpiry |
| SEC-003 | IAM, Security and Monitoring / Azure Security / Defender for Cloud | Defender for Cloud plans on the Free tier | check | Amber | CSP 5 | Defender (`$_.IsRisk`) | SubscriptionName, PlanName, Tier |
| SEC-004 | IAM, Security and Monitoring / Public Exposure | App Services reachable from public networks | check | Green | CSP 11 | PublicAppService | SubscriptionName, ResourceGroup, AppServiceName, Kind, PublicNetworkAccess |
| SEC-005 | IAM, Security and Monitoring / Public Exposure | SQL servers and Managed Instances with public network access | check | Amber | CSP 11 | PublicSql | SubscriptionName, ResourceGroup, ResourceType, Name, PublicNetworkAccess |
| SEC-006 | IAM, Security and Monitoring / Privileged Access | Permanent Owner or Contributor assignments for users and groups | check | Amber | CSP 9, CSP 12 | PrivIdentity | SubscriptionName, PrincipalName, PrincipalType, Role, Scope |
| SEC-007 | IAM, Security and Monitoring / Azure Monitor | Subscriptions without Activity Log export | check | Amber | CSP 13 | ActivityLogDiag (`-not $_.DiagnosticConfigured`) | SubscriptionName, DiagnosticConfigured, Destinations |

"not applicable" means `ncsc: []` and `ncscNotApplicable: true`.

- [ ] **Step 1: Write the failing tests** in `tests/Catalog.Tests.ps1`

```powershell
It 'validates against its schema' {
    Get-Content $catalogPath -Raw | Test-Json -SchemaFile "$repo/schemas/catalog.schema.json" | Should -BeTrue
}
It 'has the 26 v1 checks with unique ids in table order' {
    $c.checks.id | Should -Be @('GOV-001','GOV-002','GOV-003','GOV-004','CMP-001','CMP-002','CMP-003','CMP-004','CMP-005','CMP-006','STG-001','STG-002','STG-003','STG-004','STG-005','NET-001','NET-002','NET-003','BCR-001','SEC-001','SEC-002','SEC-003','SEC-004','SEC-005','SEC-006','SEC-007')
}
It 'gives every check an NCSC reference unless it is marked not applicable' {
    $c.checks | Where-Object { $_.kind -eq 'check' -and -not $_.ncscNotApplicable -and $_.ncsc.Count -eq 0 } | Should -BeNullOrEmpty
}
It 'is ASCII only' {
    [System.IO.File]::ReadAllBytes($catalogPath) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
}
It 'maps exactly the catalog ids, and only to Rows keys that exist' {
    $map = InModuleScope AzHealthCheck { Get-AhcCheckMap }
    @($map.Keys) | Should -Be $c.checks.id
    $rowKeys = (InModuleScope AzHealthCheck { New-AhcResults -TenantId t -UserName u -RunTime ([datetime]::UtcNow) -Subscriptions @() -Settings @{} }).Rows.Keys
    $map.Values | Where-Object Source -eq 'Rows' | ForEach-Object { $_.Rows | Should -BeIn $rowKeys }
}
```

The schema enforces: the id pattern `^(GOV|CMP|STG|NET|BCR|SEC|ENT)-\d{3}$`; `section` within `sections`; `defaultRag` null exactly when `kind` is `inventory`; the ncsc item pattern `^CSP (1[0-4]|[1-9])(\.\d+)?$`; references matching `^https://(learn\.microsoft\.com|www\.ncsc\.gov\.uk)/`; non-empty text fields; and `additionalProperties: false`.

- [ ] **Step 2: Run them and see them fail.** Expected: FAIL, catalog file not found.
- [ ] **Step 3: Write the schema, the catalog, `Get-AhcCatalog` and `Get-AhcCheckMap`.**
- [ ] **Step 4: Run the tests.** Expected: all passed.
- [ ] **Step 5: Commit**

```bash
git add src/AzHealthCheck/catalog schemas/catalog.schema.json src/AzHealthCheck/Private/Evidence tests/Catalog.Tests.ps1
git commit -m "feat: add the v1 check catalog with NCSC references"
```

---

### Task 8: Evidence JSON

**Files:**
- Create: `schemas/evidence.schema.json`, `src/AzHealthCheck/Private/Evidence/Get-AhcCheckStatus.ps1`, `ConvertTo-AhcEvidence.ps1`, `Export-AhcEvidence.ps1`, `src/AzHealthCheck/Private/Results/Add-AhcEvaluated.ps1`, `examples/sample-evidence.json`, `tests/tools/Update-SampleEvidence.ps1`, `tests/Evidence.Tests.ps1`
- Modify: all collectors (evaluated counts, `ResourceId` on rows), `New-AhcResults.ps1` (adds `Evaluated = @{}`), `Private/Helpers.ps1` (`New-TableHtml` skips a property named `ResourceId`), `Public/Invoke-AzHealthCheck.ps1`

**Interfaces:**
- Consumes: `Get-AhcCatalog`, `Get-AhcCheckMap` (Task 7), `Results.NotAssessed` (Task 6).
- Produces:
  - `Invoke-AzHealthCheck` gains `[ValidateSet('Html','Json')][string[]]$OutputFormat = @('Html','Json')`. The return object's `EvidencePath` is the JSON path, or `$null` when Json is not requested. The JSON file name is the HTML base name with `.evidence.json`.
  - `Add-AhcEvaluated -Results <hashtable> -CheckId <string> -Count <int>` adds to `Results.Evaluated[<id>]`. Collectors call it only after the read for that scope succeeded, so a scope recorded in `NotAssessed` never counts as evaluated.
  - `Get-AhcCheckStatus -Kind <string> -RowCount <int> -NotAssessedCount <int> -Evaluated <Nullable[int]>` returns a string. For `check`: `Fail` if RowCount > 0; else `NotAssessed` if NotAssessedCount > 0; else `NotApplicable` if Evaluated is 0; else `Pass`. For `inventory`: `NotAssessed` if RowCount is 0 and NotAssessedCount > 0; else `Info`.
  - `ConvertTo-AhcEvidence -Results <hashtable> -Catalog <object>` returns an ordered hashtable. `Export-AhcEvidence -Evidence <object> -Path <string>` writes it with `ConvertTo-Json -Depth 20`, UTF-8 without BOM.
- Evidence shape (the schema mirrors it with `additionalProperties: false`):

```json
{
  "schemaVersion": "1.0",
  "tool": { "name": "AzHealthCheck", "version": "2.0.0" },
  "catalog": { "version": "1.0.0" },
  "run": {
    "startedUtc": "2026-12-17T09:00:00Z",
    "tenantId": "...", "executedBy": "...",
    "subscriptions": [ { "id": "...", "name": "...", "state": "Enabled" } ],
    "parameters": { "requiredTags": [], "cpuHighThresholdPercent": 80, "cpuTopNPerSubscription": 20 },
    "criteria": null,
    "pseudonymised": false
  },
  "checks": [
    {
      "id": "GOV-002", "status": "Fail",
      "counts": { "evaluated": 4, "rows": 3, "notAssessed": 0 },
      "rows": [ { "subscriptionId": "...", "resourceId": "...", "values": { "SubscriptionName": "...", "ResourceGroup": "..." } } ],
      "notAssessed": [ { "subscriptionId": "...", "scope": "...", "reason": "..." } ]
    }
  ]
}
```

  `checks` follows catalog order. `values` holds exactly the catalog's `evidenceColumns`. `resourceId` is the Azure resource ID of the row's subject (for Key Vault objects, the vault's ID; for GOV-001 and SEC-007, `/subscriptions/<id>`). `counts.evaluated` is null only where no count is defined below.
- Evaluated counts per check: GOV-001 subscriptions; GOV-002 RGs in scope; GOV-003 RGs plus VMs; GOV-004 and CMP-006 null; CMP-001 disks; CMP-002 public IPs; CMP-003, CMP-004, CMP-005 and BCR-001 VMs; STG-001 to STG-005 storage accounts; NET-001 subnets; NET-002 NICs; NET-003 NSGs; SEC-001 vaults; SEC-002 vaults whose objects were all read; SEC-003 Defender plans; SEC-004 web apps; SEC-005 SQL servers plus Managed Instances; SEC-006 role assignments read; SEC-007 subscriptions.

- [ ] **Step 1: Write the failing tests** in `tests/Evidence.Tests.ps1`

```powershell
Describe 'Get-AhcCheckStatus' {
    It 'derives <Expected>' -ForEach @(
        @{ Kind='check'; Rows=2; Na=1; Ev=5; Expected='Fail' }
        @{ Kind='check'; Rows=0; Na=1; Ev=5; Expected='NotAssessed' }
        @{ Kind='check'; Rows=0; Na=0; Ev=0; Expected='NotApplicable' }
        @{ Kind='check'; Rows=0; Na=0; Ev=5; Expected='Pass' }
        @{ Kind='inventory'; Rows=0; Na=1; Ev=$null; Expected='NotAssessed' }
        @{ Kind='inventory'; Rows=0; Na=0; Ev=$null; Expected='Info' }
    ) {
        InModuleScope AzHealthCheck -Parameters $_ { param($Kind,$Rows,$Na,$Ev,$Expected)
            Get-AhcCheckStatus -Kind $Kind -RowCount $Rows -NotAssessedCount $Na -Evaluated $Ev | Should -Be $Expected }
    }
}
Describe 'Evidence for the Base tenant' {
    # BeforeAll: Base fixture, Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'ev out'); $E = Get-Content $Result.EvidencePath -Raw | ConvertFrom-Json
    It 'validates against the schema' { Get-Content $Result.EvidencePath -Raw | Test-Json -SchemaFile "$repo/schemas/evidence.schema.json" | Should -BeTrue }
    It 'reports <Id> as <Status> with <Evaluated> evaluated and <Rows> rows' -ForEach @(
        @{Id='GOV-001';Status='Info';Evaluated=2;Rows=2}, @{Id='GOV-002';Status='Fail';Evaluated=4;Rows=3},
        @{Id='GOV-003';Status='Fail';Evaluated=6;Rows=2}, @{Id='CMP-001';Status='Fail';Evaluated=3;Rows=1},
        @{Id='CMP-005';Status='Fail';Evaluated=2;Rows=1}, @{Id='STG-001';Status='Info';Evaluated=2;Rows=2},
        @{Id='STG-004';Status='Fail';Evaluated=2;Rows=1}, @{Id='NET-003';Status='Fail';Evaluated=1;Rows=1},
        @{Id='BCR-001';Status='Fail';Evaluated=2;Rows=1}, @{Id='SEC-002';Status='Fail';Evaluated=2;Rows=1},
        @{Id='SEC-003';Status='Fail';Evaluated=3;Rows=2}, @{Id='SEC-006';Status='Fail';Evaluated=3;Rows=1},
        @{Id='SEC-007';Status='Fail';Evaluated=2;Rows=1}
    ) {
        $c = $E.checks | Where-Object id -eq $Id
        $c.status | Should -Be $Status; $c.counts.evaluated | Should -Be $Evaluated; @($c.rows).Count | Should -Be $Rows
    }
    It 'puts exactly the catalog columns in every row' {
        foreach ($c in $E.checks) { foreach ($r in $c.rows) {
            @($r.values.PSObject.Properties.Name) | Should -Be ($catalog.checks | Where-Object id -eq $c.id).evidenceColumns } }
    }
    It 'stamps tool, catalog and run' {
        $E.tool.version | Should -Be '2.0.0'; $E.catalog.version | Should -Be '1.0.0'
        $E.run.startedUtc | Should -Be '2026-12-17T09:00:00Z'; $E.run.pseudonymised | Should -BeFalse
    }
    It 'still matches the golden HTML' { Assert-AhcGoldenHtml -Actual (Get-Content $Result.HtmlPath -Raw) -GoldenPath $golden }
    It 'matches the committed sample evidence' {   # compares parsed content, because 5.1 and 7 escape JSON text differently
        ConvertTo-Json -Depth 20 -Compress -InputObject (Get-Content $Result.EvidencePath -Raw | ConvertFrom-Json) |
            Should -Be (ConvertTo-Json -Depth 20 -Compress -InputObject (Get-Content "$repo/examples/sample-evidence.json" -Raw | ConvertFrom-Json))
    }
}
Describe 'Evidence edge cases' {
    It 'keeps arrays for a single subscription and a single row' {   # Base + SingleSub
        $E.run.subscriptions.GetType().IsArray | Should -BeTrue
        (Get-Content $Result.EvidencePath -Raw) | Should -Match '"rows":\s*\['
    }
    It 'reports SEC-004 NotApplicable when there are no web apps' { ($E.checks | ? id -eq 'SEC-004').status | Should -Be 'NotApplicable' }  # Base + NoWebApps
    It 'reports SEC-002 NotAssessed with the vault scope when secrets are denied' {                                                       # Base + SecretsDenied
        $c = $E.checks | ? id -eq 'SEC-002'; $c.status | Should -Be 'NotAssessed'; $c.notAssessed[0].scope | Should -Be 'kv-prod-app/secrets'
    }
    It 'round-trips special characters and encodes them in HTML' {                                                                         # Base + SpecialChars
        ($E.checks | ? id -eq 'GOV-002').rows.values.ResourceGroup | Should -Contain ('rg-caf' + [char]0xE9 + '-</script>')
        Get-Content $Result.HtmlPath -Raw | Should -Not -Match 'rg-caf.-</script>'
    }
    It 'writes only JSON when asked' {
        $r = Invoke-AzHealthCheck -OutputPath $TestDrive -OutputFormat Json
        $r.HtmlPath | Should -BeNullOrEmpty; Test-Path $r.EvidencePath | Should -BeTrue
    }
}
```

- [ ] **Step 2: Run them and see them fail.** Expected: FAIL, `Get-AhcCheckStatus` not recognised.
- [ ] **Step 3: Implement.** Collectors call `Add-AhcEvaluated` and add a `ResourceId` property at the end of each row. Then `New-TableHtml` skips `ResourceId`, and the status, conversion, export and `-OutputFormat` code follows. Generate the sample with `pwsh -NoProfile -File tests/tools/Update-SampleEvidence.ps1`, which runs the Base fixture and writes `examples/sample-evidence.json`.
- [ ] **Step 4: Run the tests.** Expected: all passed, with no golden change.
- [ ] **Step 5: Commit**

```bash
git add src schemas/evidence.schema.json examples tests
git commit -m "feat: write evidence JSON keyed by the check catalog"
```

---

### Task 9: Client criteria file

**Files:**
- Create: `schemas/criteria.schema.json`, `src/AzHealthCheck/Private/Criteria/Read-AhcCriteria.ps1`, `Resolve-AhcSettings.ps1`, `Test-AhcProductionResourceGroup.ps1`, `examples/criteria.example.json`, `tests/Criteria.Tests.ps1`
- Modify: `Public/Invoke-AzHealthCheck.ps1` (adds `[string]$CriteriaPath`), `Invoke-AhcGovernanceCollector.ps1`, `ConvertTo-AhcEvidence.ps1` (`run.criteria`)

**Interfaces:**
- Produces:
  - Criteria file (schema, draft-07, `additionalProperties: false` at every level): `requiredTags` (string array), `cpuHighThresholdPercent` (integer 1 to 100), `cpuTopNPerSubscription` (integer 0 or more), `production` (object with at least one of `subscriptions` (string array; IDs or names), `resourceGroupPatterns` (string array; `-like` wildcards) or `tag` (`{ name, value }`)).
  - `Read-AhcCriteria -Path <string>` returns the parsed object, or throws (it validates with its own checks of the same rules as the schema, because `Test-Json` does not exist on Windows PowerShell 5.1; a Core-only test checks `examples/criteria.example.json` against the schema) `Criteria file '<path>' is not valid: <details>` (missing file: `Criteria file '<path>' was not found.`).
  - `Resolve-AhcSettings -BoundParameters <hashtable> -Criteria <object>` returns Settings. An explicitly passed parameter wins over the file, the file wins over the defaults, and `Production` comes from the file only.
  - `Test-AhcProductionResourceGroup -ResourceGroup <object> -Subscription <object> -Production <object>` returns true when `Production` is null, or when the subscription ID or name is listed, the RG name matches a pattern, or the RG has the tag (name and value compared case-insensitively).
  - The governance collector evaluates GOV-002 only for production RGs, and `Totals.Rg` counts those RGs. Tagging still covers every RG.
  - `run.criteria` in the evidence is the parsed file, or null.

- [ ] **Step 1: Write the failing tests** in `tests/Criteria.Tests.ps1` (Base fixture; each case writes a criteria file to `$TestDrive` and runs `Invoke-AzHealthCheck -CriteriaPath`):

| Criteria file / parameters | Assertion |
|---|---|
| `{"production":{"resourceGroupPatterns":["rg-prod-*"]}}` | GOV-002 evaluated 2, rows 1 (`rg-prod-data`) |
| `{"production":{"subscriptions":["Contoso Production"]}}` | GOV-002 evaluated 3, rows 2 |
| `{"production":{"tag":{"name":"environment","value":"PRODUCTION"}}}` | GOV-002 evaluated 2, rows 1 |
| `{"requiredTags":["Owner"]}` | GOV-003 rows 4 |
| `{"requiredTags":["Owner"]}` with `-RequiredTags Environment` | GOV-003 rows 2 (the parameter wins) |
| `{"cpuHighThresholdPercent":95}` | CMP-005 status Pass |
| `{"production":{"tag":{"name":"Environment","value":"Production"}}}` | `$E.run.criteria.production.tag.value` is `Production` (depth survives) |
| `{"requiredTags":"Owner"}` | throws matching `is not valid` |
| `{"unknown":1}` | throws matching `is not valid` |
| path that does not exist | throws matching `was not found` |
| no `-CriteriaPath` | `$E.run.criteria` is null and the golden test still passes |

- [ ] **Step 2: Run them and see them fail.** Expected: FAIL, parameter `CriteriaPath` not found.
- [ ] **Step 3: Implement** the schema, the three functions, the parameter, the governance scope and `run.criteria`. Write `examples/criteria.example.json` with all fields filled.
- [ ] **Step 4: Run the tests.** Expected: all passed.
- [ ] **Step 5: Commit**

```bash
git add schemas/criteria.schema.json src examples/criteria.example.json tests/Criteria.Tests.ps1
git commit -m "feat: accept a client criteria file for tags, CPU threshold and production scope"
```

---

### Task 10: Packaging, legacy notice, release workflow and README

**Files:**
- Modify: `src/AzHealthCheck/AzHealthCheck.psd1`, `Invoke-AzHealthCheck.ps1` (root), `.github/workflows/publish.yml`, `README.md`
- Create: `tests/Package.Tests.ps1`

**Interfaces:**
- Produces:
  - The manifest's `PrivateData.PSData` gets `Tags` (getpractical, Azure, HealthCheck, Governance, Security, NCSC), `LicenseUri`, `ProjectUri`, an empty `Prerelease`, and `ReleaseNotes` "2.0.0 - Module release: evidence JSON keyed by a check catalog, not-assessed reporting, criteria file. HTML report unchanged."
  - The legacy script is version 1.3.0, with release note "v1.3.0 - Superseded by the AzHealthCheck module" and, as its first executable line, `Write-Warning 'This script is superseded by the AzHealthCheck module. Install it with: Install-Module AzHealthCheck'`. Nothing else changes, so the golden still holds.
  - `publish.yml`: a `test` job runs `tests/Invoke-Tests.ps1`. Tags `v1.*` publish the legacy script with the existing steps. Tags `v2.*` and later publish `./src/AzHealthCheck` with `Publish-PSResource`, injecting the pre-release label into the manifest's `Prerelease` as the script job does today. Both create a GitHub Release.
  - README: install with `Install-Module AzHealthCheck`; parameters (old and new); outputs (the HTML as before, plus the evidence JSON and what each status means, especially `NotAssessed`); criteria file with the example; permissions table (unchanged); a note that the script on the Gallery is superseded. Update the roadmap per spec 7.5: items moving to phase 2, and parked items.

- [ ] **Step 1: Write the failing tests** in `tests/Package.Tests.ps1`

```powershell
It 'has a valid manifest at 2.0.0 for Windows PowerShell 5.1 and PowerShell 7' {
    $m = Test-ModuleManifest "$repo/src/AzHealthCheck/AzHealthCheck.psd1"
    $m.Version.ToString() | Should -Be '2.0.0'; $m.PowerShellVersion.ToString() | Should -Be '5.1'
    $m.CompatiblePSEditions | Should -Be @('Desktop','Core')
}
It 'calls no write Az cmdlet' {
    $hits = Get-ChildItem "$repo/src" -Recurse -Filter *.ps1 | Select-String -Pattern '\b(New|Set|Remove|Update|Start|Stop|Restart|Enable|Disable|Register|Unregister|Move|Add)-Az\w+' |
        Where-Object { $_.Matches.Value -notin @('Set-AzContext') }
    $hits | Should -BeNullOrEmpty
}
It 'keeps source ASCII only' {
    Get-ChildItem "$repo/src" -Recurse -File | ForEach-Object { [IO.File]::ReadAllBytes($_.FullName) | Where-Object { $_ -gt 127 } } | Should -BeNullOrEmpty
}
It 'marks the legacy script as 1.3.0 and points to the module' {
    $s = Get-Content "$repo/Invoke-AzHealthCheck.ps1" -Raw
    $s | Should -Match '\.VERSION 1\.3\.0'; $s | Should -Match 'Install-Module AzHealthCheck'
}
```

- [ ] **Step 2: Run them and see them fail.** Expected: FAIL on the version and the legacy notice.
- [ ] **Step 3: Implement** the manifest metadata, the legacy notice, the workflow and the README.
- [ ] **Step 4: Run the tests.** Expected: all passed, legacy golden included.
- [ ] **Step 5: Commit**

```bash
git add src/AzHealthCheck/AzHealthCheck.psd1 Invoke-AzHealthCheck.ps1 .github/workflows/publish.yml README.md tests/Package.Tests.ps1
git commit -m "chore: package the module, supersede the script, document evidence and criteria"
```

Publishing (pushing a `v2.0.0` or `v1.3.0` tag) is the owner's call after Task 11. Do not push tags.

---

### Task 11: Baseline comparison tool and owner acceptance

**Files:**
- Create: `tools/Compare-AhcHtml.ps1`, `tests/CompareHtml.Tests.ps1`

**Interfaces:**
- Produces: `tools/Compare-AhcHtml.ps1 -Baseline <path> -Candidate <path>`. It drops lines containing `Run (UTC):` or `Report generated at`, normalises line endings, and outputs the differing lines as `Compare-Object` results (`<=` baseline only, `=>` candidate only). It exits 0 when there are none and 1 otherwise.

- [ ] **Step 1: Write the failing tests**

```powershell
It 'ignores run timestamps' {
    $a = "<div>Run (UTC): 2026-01-01 10:00:00 |</div>`n<td>rg-a</td>"; $b = "<div>Run (UTC): 2026-12-17 09:00:00 |</div>`n<td>rg-a</td>"
    Set-Content "$TestDrive/a.html" $a; Set-Content "$TestDrive/b.html" $b
    & "$repo/tools/Compare-AhcHtml.ps1" -Baseline "$TestDrive/a.html" -Candidate "$TestDrive/b.html" | Should -BeNullOrEmpty
}
It 'reports a changed row' {
    Set-Content "$TestDrive/c.html" "<td>rg-b</td>"; Set-Content "$TestDrive/d.html" "<td>rg-c</td>"
    (& "$repo/tools/Compare-AhcHtml.ps1" -Baseline "$TestDrive/c.html" -Candidate "$TestDrive/d.html").Count | Should -Be 2
}
```

- [ ] **Step 2: Run them and see them fail.** Expected: FAIL, script not found.
- [ ] **Step 3: Implement the tool.**
- [ ] **Step 4: Run the tests.** Expected: all passed.
- [ ] **Step 5: Commit**

```bash
git add tools/Compare-AhcHtml.ps1 tests/CompareHtml.Tests.ps1
git commit -m "test: add a tool to compare health check HTML against a baseline"
```

- [ ] **Step 6: Owner acceptance (manual, owner only).** On the lab tenant:

```powershell
Import-Module C:\Dev\Azure-HealthCheck\src\AzHealthCheck\AzHealthCheck.psd1 -Force
$r = Invoke-AzHealthCheck -OutputPath C:\Dev\Azure-HealthCheck-baseline\module
& C:\Dev\Azure-HealthCheck\tools\Compare-AhcHtml.ps1 -Baseline <Task 0 HTML> -Candidate $r.HtmlPath
```

Expected: only differences explained by changes in the tenant since Task 0, CPU figures that moved with the 7-day window, or rows that the legacy script reported from a failed read (now listed under "Checks not fully assessed"). Open `$r.EvidencePath` and check that the statuses look right for the lab. Neither file is committed.
