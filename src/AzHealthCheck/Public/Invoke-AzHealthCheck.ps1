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
    Folder the HTML report is written to; created if missing. Default: C:\TEMP\Health Check script
    on Windows, otherwise AzHealthCheck under the home folder.

.EXAMPLE
    Invoke-AzHealthCheck -RequiredTags 'Environment','Owner' -CpuHighThresholdPercent 90
#>
[CmdletBinding()]
param(
    [switch]$OpenAfterExport,
    [int]$CpuHighThresholdPercent = 80,
    [int]$CpuTopNPerSubscription  = 20,
    [string[]]$RequiredTags = @(),
    [string]$OutputPath = $(if ($env:OS -eq 'Windows_NT') { 'C:\TEMP\Health Check script' } else { Join-Path $HOME 'AzHealthCheck' })
)

$results = Invoke-AhcCollection -Settings @{
    RequiredTags            = $RequiredTags
    CpuHighThresholdPercent = $CpuHighThresholdPercent
    CpuTopNPerSubscription  = $CpuTopNPerSubscription
    Production              = $null
}
$tenantId = $results.Context.TenantId

$html = ConvertTo-AhcHtml -Results $results

#=============================
# Write file
#=============================
$basePath = $OutputPath
if (-not (Test-Path $basePath)) {
    New-Item -Path $basePath -ItemType Directory -Force | Out-Null
}

$multiSuffix = "MULTI"
$fileName = "Azure-HealthCheck_{0}_{1}_{2}.html" -f $tenantId, $multiSuffix, (Get-Date -Format "yyyyMMdd-HHmmss")
$fullPath = Join-Path $basePath $fileName

$html | Out-File -FilePath $fullPath -Encoding UTF8

Write-Info "Report written to: $fullPath"

if ($OpenAfterExport) {
    Start-Process $fullPath
}

[pscustomobject]@{ HtmlPath = $fullPath; EvidencePath = $null }
}
