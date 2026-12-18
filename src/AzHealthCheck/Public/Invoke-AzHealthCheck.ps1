function Invoke-AzHealthCheck {
<#
.SYNOPSIS
    Generates an Azure Health Check HTML report across all subscriptions in the current context.

.DESCRIPTION
    Scans every Azure subscription available in the current login context and produces a single
    self-contained HTML dashboard. Returns an object with the HtmlPath of the written report.

.PARAMETER OpenAfterExport
    Automatically opens the generated HTML report in the default browser after export.

.PARAMETER CpuHighThresholdPercent
    P95 CPU utilisation threshold (%) above which a VM is flagged as high-CPU. Default: 80.

.PARAMETER CpuTopNPerSubscription
    Maximum number of high-CPU VMs reported per subscription. Default: 20.

.PARAMETER RequiredTags
    List of required tag names to check on resource groups and VMs. If empty, resources with no
    tags at all are reported.

.PARAMETER OutputPath
    Folder the report files are written to; created if missing. Default: C:\TEMP\Health Check script
    on Windows, otherwise AzHealthCheck under the home folder.

.PARAMETER OutputFormat
    Which files to write: Html (the dashboard), Json (the evidence file, named like the report with
    .evidence.json), or both. Default: both.

.PARAMETER CriteriaPath
    Path to a client criteria file (JSON, see criteria.schema.json in
    https://github.com/jpsantoscosta/Azure-HealthCheck/tree/main/schemas) with requiredTags,
    cpuHighThresholdPercent, cpuTopNPerSubscription and a production scope. A parameter passed
    explicitly wins over the file. Without a file, every resource group is in scope.

.EXAMPLE
    Invoke-AzHealthCheck -RequiredTags 'Environment','Owner' -CpuHighThresholdPercent 90
#>
[CmdletBinding()]
param(
    [switch]$OpenAfterExport,
    [int]$CpuHighThresholdPercent = 80,
    [int]$CpuTopNPerSubscription  = 20,
    [string[]]$RequiredTags = @(),
    [string]$CriteriaPath,
    [ValidateSet('Html', 'Json')][string[]]$OutputFormat = @('Html', 'Json'),
    [string]$OutputPath = $(if ($env:OS -eq 'Windows_NT') { 'C:\TEMP\Health Check script' } else { Join-Path $HOME 'AzHealthCheck' })
)

$criteria = $null
if ($CriteriaPath) { $criteria = Read-AhcCriteria -Path $CriteriaPath }
$settings = Resolve-AhcSettings -BoundParameters $PSBoundParameters -Criteria $criteria

# Check what can fail before the Azure reads start, so a long run does not end in an error.
Assert-AhcAzModule

$basePath = $OutputPath
if (Test-Path -LiteralPath $basePath -PathType Leaf) {
    throw "OutputPath '$basePath' is a file, not a folder."
}
if (-not (Test-Path -LiteralPath $basePath)) {
    New-Item -Path $basePath -ItemType Directory -Force -ErrorAction Stop | Out-Null
}
# .NET file calls resolve a relative path against the process folder, not the current
# PowerShell location, so work with the full path from here on.
$basePath = (Resolve-Path -LiteralPath $basePath -ErrorAction Stop).ProviderPath

$results = Invoke-AhcCollection -Settings $settings
$tenantId = $results.Context.TenantId

#=============================
# Write files
#=============================

$multiSuffix = "MULTI"
$baseName = "Azure-HealthCheck_{0}_{1}_{2}" -f $tenantId, $multiSuffix, (Get-Date -Format "yyyyMMdd-HHmmss")

$htmlPath     = $null
$evidencePath = $null

if ($OutputFormat -contains 'Html') {
    $html = ConvertTo-AhcHtml -Results $results

    $htmlPath = Join-Path $basePath ($baseName + '.html')
    $html | Out-File -FilePath $htmlPath -Encoding UTF8

    Write-Info "Report written to: $htmlPath"
}

if ($OutputFormat -contains 'Json') {
    $evidence = ConvertTo-AhcEvidence -Results $results -Catalog (Get-AhcCatalog)

    $evidencePath = Join-Path $basePath ($baseName + '.evidence.json')
    Export-AhcEvidence -Evidence $evidence -Path $evidencePath

    Write-Info "Evidence written to: $evidencePath"
}

if ($OpenAfterExport -and $htmlPath) {
    Start-Process $htmlPath
}

[pscustomobject]@{ HtmlPath = $htmlPath; EvidencePath = $evidencePath }
}
