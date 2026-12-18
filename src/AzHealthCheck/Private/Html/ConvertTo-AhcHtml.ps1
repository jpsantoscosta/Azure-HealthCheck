function ConvertTo-AhcHtml {
<#
.SYNOPSIS
    Renders the Azure Health Check HTML report from a results container.
.DESCRIPTION
    Pure function: reads only the hashtable returned by New-AhcResults. It makes no Az calls,
    writes no files and does not read the clock (the run time comes from Context.RunTime).
.PARAMETER Results
    Results container created by New-AhcResults and filled by the collector.
#>
[CmdletBinding()]
[OutputType([string])]
param(
    [Parameter(Mandatory)][hashtable]$Results
)

$tenantId      = $Results.Context.TenantId
$userName      = $Results.Context.UserName
$runTimeUtc    = ([datetime]$Results.Context.RunTime).ToString("yyyy-MM-dd HH:mm:ss")
$subscriptions = @($Results.Context.Subscriptions)
$CpuHighThresholdPercent = $Results.Context.Settings.CpuHighThresholdPercent

$govResults              = $Results.Rows.Gov
$vmResults               = $Results.Rows.Vm
$diskResults             = $Results.Rows.Disk
$pipResults              = $Results.Rows.Pip
$storageResults          = $Results.Rows.Storage
$vmDiskModernResults     = $Results.Rows.VmDiskModern
$kvResults               = $Results.Rows.Kv
$kvExpiryResults         = $Results.Rows.KvExpiry
$nsgSubnetsMissing       = $Results.Rows.NsgSubnetsMissing
$nsgNicsMissing          = $Results.Rows.NsgNicsMissing
$nsgOpenMgmtRules        = $Results.Rows.NsgOpenMgmtRules
$activityLogDiagResults  = $Results.Rows.ActivityLogDiag
$sqlInstanceResults      = $Results.Rows.SqlInstance
$policyAssignmentResults = $Results.Rows.PolicyAssignment
$vmCpuHighResults        = $Results.Rows.VmCpuHigh
$defenderResults         = $Results.Rows.Defender
$vmStoppedResults        = $Results.Rows.VmStopped
$taggingGapResults       = $Results.Rows.TaggingGap
$publicAppServiceResults = $Results.Rows.PublicAppService
$publicSqlResults        = $Results.Rows.PublicSql
$privIdentityResults     = $Results.Rows.PrivIdentity
$subStats                = $Results.SubStats

[int]$totalRgAll      = 0
[int]$totalVmAll      = 0
[int]$totalStorageAll = 0
foreach ($t in $Results.Totals.Values) {
    $totalRgAll      += $t.Rg
    $totalVmAll      += $t.Vm
    $totalStorageAll += $t.Storage
}

#=============================
# Global summary numbers
#=============================
$totalSubs            = $subscriptions.Count
$totalRgNoLocks       = ($govResults | Measure-Object).Count
$totalVmNoBackup      = ($vmResults | Measure-Object).Count
$totalStorageRisks    = ($storageResults | Where-Object { $_.RiskCategory -ne 'None' } | Measure-Object).Count

$subsWithIssues = @($subStats | Where-Object HasIssue).Count
$subBadGlobal   = $subsWithIssues
$subGoodGlobal  = $totalSubs - $subsWithIssues

$rgBadGlobal      = ($subStats | Measure-Object -Property RgBad      -Sum).Sum
$vmBadGlobal      = ($subStats | Measure-Object -Property VmBad      -Sum).Sum
$storageBadGlobal = ($subStats | Measure-Object -Property StorageBad -Sum).Sum

if (-not $rgBadGlobal)      { $rgBadGlobal = 0 }
if (-not $vmBadGlobal)      { $vmBadGlobal = 0 }
if (-not $storageBadGlobal) { $storageBadGlobal = 0 }

$subsPerc    = Get-PercentPair -Bad $subBadGlobal     -Total $totalSubs
$rgPerc      = Get-PercentPair -Bad $rgBadGlobal      -Total $totalRgAll
$vmPerc      = Get-PercentPair -Bad $vmBadGlobal      -Total $totalVmAll
$storagePerc = Get-PercentPair -Bad $storageBadGlobal -Total $totalStorageAll

$subsBadPercent,    $subsGoodPercent    = $subsPerc

# Failed reads by subscription. A subscription with no findings but a failed read is not healthy:
# it counts as not fully assessed. Nothing below changes when every read worked.
$naBySub = @{}
if ($Results.ContainsKey('NotAssessed')) {
    foreach ($na in $Results.NotAssessed) {
        $naKey = [string]$na.SubscriptionId
        if (-not $naBySub.ContainsKey($naKey)) { $naBySub[$naKey] = New-Object 'System.Collections.Generic.List[object]' }
        $naBySub[$naKey].Add($na)
    }
}
$anyNotAssessed = $naBySub.Count -gt 0
$subsNaPercent  = 0
if ($anyNotAssessed -and $totalSubs -gt 0) {
    $subsNaNoIssue   = @($subStats | Where-Object { -not $_.HasIssue -and $naBySub.ContainsKey([string]$_.Id) }).Count
    $subsNaPercent   = [int][math]::Round(($subsNaNoIssue * 100.0) / $totalSubs)
    $subsGoodPercent = [math]::Max(0, 100 - $subsBadPercent - $subsNaPercent)
}
$rgBadPercent,      $rgGoodPercent      = $rgPerc
$vmBadPercent,      $vmGoodPercent      = $vmPerc

# Resource groups whose locks, and VMs whose backup, could not be read have no finding rows,
# but they are not ok either: count them as not assessed, by subscription and in total.
$rgNaBySub  = @{}
$vmNaBySub  = @{}
$rgNaGlobal = 0
$vmNaGlobal = 0
foreach ($naStat in $subStats) {
    $naStatKey = [string]$naStat.Id
    if (-not $naBySub.ContainsKey($naStatKey)) { continue }
    $naStatIds = @($naBySub[$naStatKey].ToArray() | ForEach-Object { @($_.CheckIds) })
    if ($naStatIds -contains 'GOV-002') {
        $rgNaBySub[$naStatKey] = [math]::Max(0, [int]$naStat.RgTotal - [int]$naStat.RgBad)
        $rgNaGlobal += $rgNaBySub[$naStatKey]
    }
    if ($naStatIds -contains 'BCR-001') {
        $vmNaBySub[$naStatKey] = [math]::Max(0, [int]$naStat.VmTotal - [int]$naStat.VmBad)
        $vmNaGlobal += $vmNaBySub[$naStatKey]
    }
}
$rgNaPercent = 0
if ($rgNaGlobal -gt 0 -and $totalRgAll -gt 0) {
    $rgNaPercent   = [int][math]::Round(($rgNaGlobal * 100.0) / $totalRgAll)
    $rgGoodPercent = [math]::Max(0, 100 - $rgBadPercent - $rgNaPercent)
}
$vmNaPercent = 0
if ($vmNaGlobal -gt 0 -and $totalVmAll -gt 0) {
    $vmNaPercent   = [int][math]::Round(($vmNaGlobal * 100.0) / $totalVmAll)
    $vmGoodPercent = [math]::Max(0, 100 - $vmBadPercent - $vmNaPercent)
}
$storageBadPercent, $storageGoodPercent = $storagePerc

$totalVmLegacyDisks = ($vmDiskModernResults | Measure-Object).Count
$totalVmHighCpu     = ($vmCpuHighResults   | Measure-Object).Count
$totalSubnetsNoNsg  = ($nsgSubnetsMissing  | Measure-Object).Count
$totalNicsNoNsg     = ($nsgNicsMissing     | Measure-Object).Count
$totalNsgOpenRules  = ($nsgOpenMgmtRules   | Measure-Object).Count
$totalKvNoPurge     = ($kvResults          | Where-Object { -not $_.PurgeProtection } | Measure-Object).Count
$totalKvExpiring60  = ($kvExpiryResults    | Where-Object { $_.DaysToExpiry -le 60 -and $_.DaysToExpiry -ge 0 } | Measure-Object).Count

$totalActivityLogNoDiag = ($activityLogDiagResults | Where-Object { -not $_.DiagnosticConfigured } | Measure-Object).Count
$totalSqlInstances      = ($sqlInstanceResults     | Measure-Object).Count
$totalPolicyAssignments = ($policyAssignmentResults| Measure-Object).Count

$totalDefenderFree  = ($defenderResults   | Where-Object { $_.IsRisk } | Measure-Object).Count
$totalVmStopped     = ($vmStoppedResults  | Measure-Object).Count
$totalTaggingGaps   = ($taggingGapResults | Measure-Object).Count

# v1.2.0
$totalPublicAppServices = ($publicAppServiceResults | Measure-Object).Count
$totalPublicSql         = ($publicSqlResults        | Measure-Object).Count
$totalPublicFacing      = $totalPublicAppServices + $totalPublicSql +
                          ($storageResults | Where-Object { $_.PublicNetworkAccess -ne 'Disabled' -and $_.DefaultAction -eq 'Allow' } | Measure-Object).Count
$totalPrivIdentity      = ($privIdentityResults | Measure-Object).Count

$securityMetrics = @(
    [pscustomobject]@{ Name = 'Unattached Public IPs';                        Value = ($pipResults | Measure-Object).Count }
    [pscustomobject]@{ Name = 'Unattached disks';                             Value = ($diskResults | Measure-Object).Count }
    [pscustomobject]@{ Name = 'VMs without backup';                           Value = $totalVmNoBackup }
    [pscustomobject]@{ Name = 'VMs with legacy disks (HDD/unmanaged)';        Value = $totalVmLegacyDisks }
    [pscustomobject]@{ Name = "VMs with high CPU (P95 >= $CpuHighThresholdPercent% over 7d)"; Value = $totalVmHighCpu }
    [pscustomobject]@{ Name = 'RGs without locks';                            Value = $totalRgNoLocks }
    [pscustomobject]@{ Name = 'TLS < 1.2';                                    Value = ($storageResults | Where-Object { $_.RiskCategory -like '*TLS < 1.2*' } | Measure-Object).Count }
    [pscustomobject]@{ Name = 'Storage Account Public Access Enabled';        Value = ($storageResults | Where-Object { $_.RiskCategory -like '*Blob public access*' } | Measure-Object).Count }
    [pscustomobject]@{ Name = 'Subnets without NSG';                          Value = $totalSubnetsNoNsg }
    [pscustomobject]@{ Name = 'NICs without NSG';                             Value = $totalNicsNoNsg }
    [pscustomobject]@{ Name = 'NSG rules exposing RDP/SSH';                   Value = $totalNsgOpenRules }
    [pscustomobject]@{ Name = 'Key Vaults without purge protection';          Value = $totalKvNoPurge }
    [pscustomobject]@{ Name = 'KV objects expiring <=60 days';                 Value = $totalKvExpiring60 }
    [pscustomobject]@{ Name = 'Activity Log diagnostics not configured';      Value = $totalActivityLogNoDiag }
    [pscustomobject]@{ Name = 'SQL instances (inventory)';                    Value = $totalSqlInstances }
    [pscustomobject]@{ Name = 'Azure Policy assignments (inventory)';         Value = $totalPolicyAssignments }
    [pscustomobject]@{ Name = 'Defender for Cloud plans on Free tier';        Value = $totalDefenderFree }
    [pscustomobject]@{ Name = 'VMs in stopped state (still incurring charges)'; Value = $totalVmStopped }
    [pscustomobject]@{ Name = 'Resources with tagging gaps (RGs + VMs)';      Value = $totalTaggingGaps }
    [pscustomobject]@{ Name = 'Public-facing resources (App Services + SQL with public network access)'; Value = $totalPublicFacing }
    [pscustomobject]@{ Name = 'Permanent Owner/Contributor assignments (users/groups without PIM)'; Value = $totalPrivIdentity }
)

$maxMetric = ($securityMetrics.Value | Measure-Object -Maximum).Maximum
if (-not $maxMetric -or $maxMetric -eq 0) { $maxMetric = 1 }

$topSubs = $subStats | ForEach-Object {
    $issues = $_.RgBad + $_.VmBad + $_.StorageBad + $_.UnattachedDisks + $_.FreePips +
              $_.VmHdd + $_.VmUnmanaged + $_.VmHighCpu +
              $_.SubnetsNoNsg + $_.NicsNoNsg + $_.NsgOpenMgmtRules +
              $_.KeyVaultsNoPurge + $_.KvSecretsExpiring60 +
              $_.ActivityLogNoDiag +
              $_.DefenderFree + $_.VmStopped + $_.TaggingGaps +
              $_.PublicFacing + $_.PrivIdentity

    [pscustomobject]@{
        Name   = $_.Name
        Id     = $_.Id
        Score  = $_.Score
        Issues = $issues
    }
} | Sort-Object Issues -Descending | Select-Object -First 5

#=============================
# Data for charts (donut, heat map, top-5 bars)
#=============================
$categoryBreakdown = @(
    [pscustomobject]@{ Category = 'Governance';  Count = $totalRgNoLocks }
    [pscustomobject]@{ Category = 'Backup';      Count = $totalVmNoBackup }
    [pscustomobject]@{ Category = 'Compute';     Count = $totalVmLegacyDisks + $totalVmHighCpu }
    [pscustomobject]@{ Category = 'Storage';     Count = $totalStorageRisks }
    [pscustomobject]@{ Category = 'Network';     Count = $totalSubnetsNoNsg + $totalNicsNoNsg + $totalNsgOpenRules }
    [pscustomobject]@{ Category = 'KeyVault';    Count = $totalKvNoPurge + $totalKvExpiring60 }
    [pscustomobject]@{ Category = 'ActivityLog'; Count = $totalActivityLogNoDiag }
    [pscustomobject]@{ Category = 'Defender';    Count = ($defenderResults | Where-Object { $_.IsRisk } | Measure-Object).Count }
    [pscustomobject]@{ Category = 'StoppedVMs';  Count = $totalVmStopped }
    [pscustomobject]@{ Category = 'Tagging';     Count = $totalTaggingGaps }
    [pscustomobject]@{ Category = 'PublicAccess'; Count = $totalPublicFacing }
    [pscustomobject]@{ Category = 'PrivIdentity'; Count = $totalPrivIdentity }
) | Where-Object { $_.Count -gt 0 }

$categoryJson = ($categoryBreakdown | ConvertTo-Json -Compress) -replace '</script>', '<\/script>'

$heatMapRows = foreach ($s in $subStats) {
    [pscustomobject]@{
        Subscription = $s.Name
        Governance   = [int]$s.RgBad
        Backup       = [int]$s.VmBad
        Compute      = [int]($s.VmHdd + $s.VmUnmanaged + $s.VmHighCpu)
        Storage      = [int]$s.StorageBad
        Network      = [int]($s.SubnetsNoNsg + $s.NicsNoNsg + $s.NsgOpenMgmtRules)
        KeyVault     = [int]($s.KeyVaultsNoPurge + $s.KvSecretsExpiring60)
        ActivityLog  = [int]$s.ActivityLogNoDiag
        SQL          = [int]$s.SqlInstances
        Policy       = [int]$s.PolicyAssignments
        Defender     = [int]$s.DefenderFree
        StoppedVMs   = [int]$s.VmStopped
        Tagging      = [int]$s.TaggingGaps
        PublicAccess = [int]$s.PublicFacing
        PrivIdentity = [int]$s.PrivIdentity
    }
}

$heatMapJson = ($heatMapRows | ConvertTo-Json -Compress) -replace '</script>', '<\/script>'
$topSubsJson = ($topSubs | Select-Object Name, Issues | ConvertTo-Json -Compress) -replace '</script>', '<\/script>'

#=============================
# Build HTML
#=============================
$css = @"
<style>
body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: #f3f4f6;
    margin: 0;
    padding: 0;
    color: #1f2933;
}
.header {
    background: #2563EB;
    color: white;
    padding: 24px 32px 20px 32px;
    box-shadow: 0 2px 10px rgba(0,0,0,0.15);
}
.header-title {
    font-size: 28px;
    font-weight: 600;
    margin-bottom: 4px;
}
.header-sub {
    font-size: 14px;
    opacity: 0.9;
}
.header-sub a {
    color: #bfdbfe;
    text-decoration: underline;
}
.header-meta {
    margin-top: 8px;
    font-size: 12px;
    opacity: 0.9;
}
.header-links {
    margin-top: 6px;
    font-size: 12px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
}
.header-links a {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: #dbeafe;
    text-decoration: none;
}
.header-links a:hover {
    text-decoration: underline;
}
.header-links .icon {
    width: 14px;
    height: 14px;
    fill: #dbeafe;
}
.main {
    padding: 24px 32px 40px 32px;
    max-width: 1400px;
    margin: 0 auto;
}
.summary-cards {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 16px;
    margin-top: 16px;
}
.card {
    background: white;
    border-radius: 16px;
    padding: 16px 20px;
    box-shadow: 0 1px 4px rgba(15,23,42,0.12);
}
.card-title {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: .08em;
    color: #6b7280;
}
.card-value {
    font-size: 26px;
    font-weight: 600;
    margin-top: 4px;
}
.card-sub {
    font-size: 11px;
    margin-top: 4px;
    color: #6b7280;
}
.bad {
    color: #b91c1c;
    font-weight: 500;
}
.good {
    color: #15803d;
    font-weight: 500;
}
.subscription-filters {
    margin-top: 20px;
    margin-bottom: 8px;
    font-size: 12px;
}
.subscription-filters-controls {
    margin-bottom: 6px;
}
.subscription-filters-controls button {
    margin-right: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid #d1d5db;
    background: #ffffff;
    cursor: pointer;
    font-size: 11px;
}
.subscription-filters-controls button:hover {
    background: #eff6ff;
}
.subscription-list {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 10px;
    margin-top: 4px;
}
.subscription-list label {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    border-radius: 999px;
    background: #e5edff;
    color: #1d4ed8;
}
.subscription-list input[type=checkbox] {
    accent-color: #2563eb;
}
.sub-header {
    margin-top: 30px;
    margin-bottom: 6px;
    font-size: 14px;
}
.sub-header strong {
    font-weight: 600;
}
.sub-meta {
    font-size: 11px;
    color: #6b7280;
}
.sub-metrics {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 12px;
    margin-top: 10px;
    margin-bottom: 10px;
}
.sub-card {
    background: white;
    border-radius: 16px;
    padding: 10px 14px;
    box-shadow: 0 1px 4px rgba(15,23,42,0.08);
}
.sub-card-title {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: .08em;
    color: #6b7280;
}
.sub-card-value {
    font-size: 20px;
    font-weight: 600;
    margin-top: 2px;
}
.section {
    margin-top: 10px;
    margin-bottom: 26px;
    padding: 16px 18px;
    background: #f9fafb;
    border-radius: 18px;
    box-shadow: 0 1px 3px rgba(15,23,42,0.06);
}
.table-wrap {
    margin-top: 12px;
}
.table-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 4px;
}
.table-title {
    font-size: 13px;
    font-weight: 600;
}
.export-btn {
    font-size: 11px;
    padding: 3px 8px;
    border-radius: 999px;
    border: 1px solid #d1d5db;
    background: #ffffff;
    cursor: pointer;
}
.export-btn:hover {
    background: #eff6ff;
}
.table-scroll {
    max-height: 260px;
    overflow: auto;
    border-radius: 12px;
    border: 1px solid #e5e7eb;
    background: white;
}
.table-scroll table {
    border-collapse: collapse;
    width: 100%;
    font-size: 12px;
}
.table-scroll th {
    position: sticky;
    top: 0;
    background: #eff6ff;
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid #d1d5db;
}
.table-scroll td {
    padding: 5px 8px;
    border-bottom: 1px solid #f3f4f6;
}
.table-scroll tr:nth-child(even) td {
    background: #f9fafb;
}
.row-risk td {
    background: #fef2f2 !important;
}
.empty {
    font-size: 12px;
    color: #6b7280;
    margin-top: 6px;
}
.footer {
    margin-top: 32px;
    font-size: 11px;
    color: #9ca3af;
    text-align: right;
}
.hidden-sub { display: none; }

.charts-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin-top: 20px;
}
.chart-card {
    background: white;
    border-radius: 16px;
    padding: 14px 16px;
    box-shadow: 0 1px 4px rgba(15,23,42,0.08);
}
.chart-title {
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 2px;
}
.chart-sub {
    font-size: 11px;
    color: #6b7280;
    margin-bottom: 8px;
}
.chart-card canvas {
    width: 100%;
    max-height: 260px;
}
.chart-card-full { margin-top: 10px; }

.heatmap-legend {
    margin-top: 8px;
    font-size: 11px;
    color: #6b7280;
}
.heat-legend-dot {
    display: inline-block;
    width: 16px;
    height: 8px;
    border-radius: 999px;
    margin-right: 4px;
}
.heat-none { background: #e5e7eb; }
.heat-low  { background: #facc15; }
.heat-med  { background: #fb923c; }
.heat-high { background: #dc2626; }

.about-list {
    margin-top: 8px;
    padding-left: 18px;
    font-size: 12px;
    color: #4b5563;
}
.about-list li { margin-bottom: 3px; }

@media (max-width: 1100px) {
    .summary-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .sub-metrics   { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .charts-grid   { grid-template-columns: 1fr; }
}
@media (max-width: 768px) {
    .summary-cards { grid-template-columns: 1fr; }
    .sub-metrics   { grid-template-columns: 1fr 1fr; }
}
</style>
"@

$htmlSb = New-Object -TypeName System.Text.StringBuilder
[void]$htmlSb.AppendLine("<!DOCTYPE html><html><head><meta charset='utf-8' />")
[void]$htmlSb.AppendLine("<title>Azure Health Check</title>")
[void]$htmlSb.AppendLine("<script src='https://cdn.jsdelivr.net/npm/chart.js'></script>")
[void]$htmlSb.AppendLine("<script src='https://cdn.jsdelivr.net/npm/chartjs-chart-matrix@2.0.0'></script>")
[void]$htmlSb.AppendLine($css)
[void]$htmlSb.AppendLine("</head><body>")

$header = @"
<div class="header">
  <div class="header-title">Azure Health Check</div>
  <div class="header-sub">Environment overview for governance, compute, storage, network and Key Vault</div>
  <div class="header-sub">Author: Joao Paulo Costa</div>

  <div class="header-links">
    <a href="https://getpractical.co.uk" target="_blank" rel="noopener noreferrer">
      <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 2a10 10 0 1 0 .001 20.001A10 10 0 0 0 12 2zm-1 17.93A8.001 8.001 0 0 1 4.07 13H7c.46 2.28 1.57 4.31 3 5.93v1zM4.07 11A8.001 8.001 0 0 1 11 4.07V5c-1.43 1.62-2.54 3.65-3 5.93H4.07zM13 4.07A8.001 8.001 0 0 1 19.93 11H17c-.46-2.28-1.57-4.31-3-5.93V4.07zM17 13h2.93A8.001 8.001 0 0 1 13 19.93V19c1.43-1.62 2.54-3.65 3-5.93z" />
      </svg>
      getpractical.co.uk
    </a>

    <a href="https://www.linkedin.com/in/jpsantoscosta" target="_blank" rel="noopener noreferrer">
      <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M4.98 3.5C4.98 4.88 3.9 6 2.5 6S0 4.88 0 3.5 1.08 1 2.5 1s2.48 1.12 2.48 2.5zM.2 8.26h4.6V23H.2zM8.34 8.26h4.41v2.01h.06c.61-1.16 2.1-2.39 4.33-2.39 4.63 0 5.48 3.05 5.48 7.01V23h-4.6v-7.1c0-1.69-.03-3.86-2.35-3.86-2.36 0-2.72 1.84-2.72 3.74V23h-4.6z" />
      </svg>
      LinkedIn
    </a>

    <a href="https://github.com/jpsantoscosta" target="_blank" rel="noopener noreferrer">
      <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.09 3.29 9.4 7.86 10.93.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.53-1.34-1.3-1.7-1.3-1.7-1.06-.73.08-.72.08-.72 1.17.08 1.78 1.2 1.78 1.2 1.04 1.77 2.73 1.26 3.4.96.11-.76.41-1.26.75-1.55-2.56-.29-5.26-1.28-5.26-5.7 0-1.26.45-2.29 1.19-3.09-.12-.29-.52-1.47.11-3.06 0 0 .97-.31 3.18 1.18a10.9 10.9 0 0 1 5.8 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.77.11 3.06.74.8 1.18 1.83 1.18 3.09 0 4.43-2.7 5.41-5.28 5.69.42.36.8 1.09.8 2.2 0 1.59-.02 2.87-.02 3.26 0 .31.21.68.8.56A10.52 10.52 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z" />
      </svg>
      GitHub
    </a>
  </div>

  <div class="header-meta">
    Tenant: $(HtmlEncode $tenantId) |
    Subscriptions: $totalSubs |
    Run (UTC): $(HtmlEncode $runTimeUtc) |
    User: $(HtmlEncode $userName)
  </div>
</div>
<div class="main">
"@
[void]$htmlSb.AppendLine($header)

[void]$htmlSb.AppendLine(@"
<div class="section">
  <div class="table-title">About this report</div>
  <div class="sub-meta">
    This report provides a high-level health overview of your Azure subscriptions. It focuses on common
    governance, protection and hygiene issues that typically surface during health checks and readiness
    reviews.
  </div>
  <ul class="about-list">
    <li><strong>Governance</strong> - Resource groups without management locks.</li>
    <li><strong>Backup</strong> - Azure VMs that do not appear to be protected by Azure Backup.</li>
    <li><strong>Compute hygiene</strong> - VMs using legacy disk types (HDD / unmanaged) and VMs with high CPU (P95 over last 7 days).</li>
    <li><strong>Storage</strong> - TLS &lt; 1.2, public blob access enabled, soft delete unclear.</li>
    <li><strong>Network</strong> - Subnets and NICs without NSG, and NSG rules exposing RDP/SSH from the Internet.</li>
    <li><strong>Key Vault</strong> - Key Vaults without purge protection and objects expiring soon.</li>
    <li><strong>Activity Log</strong> - Whether subscription Activity Log diagnostics are configured (any destination).</li>
    <li><strong>SQL</strong> - Inventory of SQL instances (Azure SQL logical servers, Managed Instances, SQL on Azure VMs).</li>
    <li><strong>Azure Policy</strong> - Inventory of Policy assignments at subscription scope.</li>
    <li><strong>Defender for Cloud</strong> - Defender plan coverage per subscription (Standard vs Free). Free tier means the workload is not actively monitored by Defender.</li>
    <li><strong>Stopped VMs</strong> - Virtual Machines in OS-stopped state (not deallocated). These still incur compute charges.</li>
    <li><strong>Resource Tagging</strong> - Resource groups and VMs with no tags (or missing required tags if -RequiredTags is specified).</li>
    <li><strong>Public-facing Resources</strong> - App Services, Storage Accounts, and SQL servers/Managed Instances with public network access not explicitly disabled.</li>
    <li><strong>Privileged Identity</strong> - Permanent Owner/Contributor role assignments for users and groups that should be managed via PIM instead of direct assignment.</li>
  </ul>
</div>
"@)

[void]$htmlSb.AppendLine("<div class='summary-cards'>")

$subsNaSpan = ''
if ($anyNotAssessed) {
    $subsNaSpan = "`n    &nbsp;&middot;&nbsp;`n    <span class='bad' style='color:#b45309'><span id='summary-subs-na'>$subsNaPercent</span>% not fully assessed</span>"
}
$rgNaSpan = ''
if ($rgNaGlobal -gt 0) {
    $rgNaSpan = "`n    &nbsp;&middot;&nbsp;`n    <span class='bad' style='color:#b45309'><span id='summary-rg-na'>$rgNaPercent</span>% not assessed</span>"
}
$vmNaSpan = ''
if ($vmNaGlobal -gt 0) {
    $vmNaSpan = "`n    &nbsp;&middot;&nbsp;`n    <span class='bad' style='color:#b45309'><span id='summary-vm-na'>$vmNaPercent</span>% not assessed</span>"
}

[void]$htmlSb.AppendLine(@"
<div class='card'>
  <div class='card-title'>Subscriptions</div>
  <div class='card-value'><span id='summary-subs-value'>$totalSubs</span></div>
  <div class='card-sub'>
    <span class='bad'><span id='summary-subs-bad'>$subsBadPercent</span>% affected</span>
    &nbsp;&middot;&nbsp;
    <span class='good'><span id='summary-subs-good'>$subsGoodPercent</span>% healthy</span>$subsNaSpan
  </div>
</div>
"@)

[void]$htmlSb.AppendLine(@"
<div class='card'>
  <div class='card-title'>RGs without locks</div>
  <div class='card-value'><span id='summary-rg-value'>$totalRgNoLocks</span></div>
  <div class='card-sub'>
    <span class='bad'><span id='summary-rg-bad'>$rgBadPercent</span>% affected</span>
    &nbsp;&middot;&nbsp;
    <span class='good'><span id='summary-rg-good'>$rgGoodPercent</span>% ok</span>$rgNaSpan
  </div>
</div>
"@)

[void]$htmlSb.AppendLine(@"
<div class='card'>
  <div class='card-title'>VMs without backup</div>
  <div class='card-value'><span id='summary-vm-value'>$totalVmNoBackup</span></div>
  <div class='card-sub'>
    <span class='bad'><span id='summary-vm-bad'>$vmBadPercent</span>% affected</span>
    &nbsp;&middot;&nbsp;
    <span class='good'><span id='summary-vm-good'>$vmGoodPercent</span>% ok</span>$vmNaSpan
  </div>
</div>
"@)

[void]$htmlSb.AppendLine(@"
<div class='card'>
  <div class='card-title'>Storage risks</div>
  <div class='card-value'><span id='summary-storage-value'>$totalStorageRisks</span></div>
  <div class='card-sub'>
    <span class='bad'><span id='summary-storage-bad'>$storageBadPercent</span>% affected</span>
    &nbsp;&middot;&nbsp;
    <span class='good'><span id='summary-storage-good'>$storageGoodPercent</span>% ok</span>
  </div>
</div>
"@)

[void]$htmlSb.AppendLine("</div>")  # summary-cards

[void]$htmlSb.AppendLine(@"
<div class='section'>
  <div class='table-title'>Risk overview</div>
  <div class='sub-meta'>Global risk distribution and per-subscription concentration.</div>
  <div class='charts-grid'>
    <div class='chart-card'>
      <div class='chart-title'>Risk by category</div>
      <div class='chart-sub'>Split of all findings across categories (includes Activity Log diagnostics missing).</div>
      <canvas id='riskDonut'></canvas>
    </div>
    <div class='chart-card'>
      <div class='chart-title'>Heat map by subscription</div>
      <div class='chart-sub'>Subscriptions (rows) vs categories (columns). Colour indicates severity based on finding count.</div>
      <canvas id='heatMap'></canvas>
      <div class='heatmap-legend'>
        <span class='heat-legend-dot heat-none'></span>None&nbsp;&nbsp;
        <span class='heat-legend-dot heat-low'></span>Low&nbsp;&nbsp;
        <span class='heat-legend-dot heat-med'></span>Medium&nbsp;&nbsp;
        <span class='heat-legend-dot heat-high'></span>High
      </div>
    </div>
  </div>
</div>
"@)

[void]$htmlSb.AppendLine("<div class='section'>")
[void]$htmlSb.AppendLine("<div class='table-title'>Top 5 subscriptions by issue count</div>")
[void]$htmlSb.AppendLine("<div class='chart-card chart-card-full'><canvas id='topSubsChart'></canvas></div>")
[void]$htmlSb.AppendLine("<div class='table-scroll'><table><thead><tr><th>Subscription</th><th>Score</th><th>Approx. issues</th></tr></thead><tbody>")
foreach ($ts in $topSubs) {
    [void]$htmlSb.AppendLine("<tr><td>$(HtmlEncode $ts.Name)</td><td>$(HtmlEncode $ts.Score)</td><td>$(HtmlEncode $ts.Issues)</td></tr>")
}
[void]$htmlSb.AppendLine("</tbody></table></div></div>")

# Checks whose Azure read failed: shown only when there is something to show.
# (@() around an empty generic list throws on some PowerShell builds, so use the list directly.)
if ($Results.ContainsKey('NotAssessed') -and $Results.NotAssessed.Count -gt 0) {
    $notAssessed = $Results.NotAssessed.ToArray()
    $subNameById = @{}
    foreach ($s in $subscriptions) { $subNameById[[string]$s.Id] = $s.Name }

    $notAssessedRows = foreach ($na in $notAssessed) {
        $naSubName = $subNameById[[string]$na.SubscriptionId]
        if (-not $naSubName) { $naSubName = $na.SubscriptionId }
        [pscustomobject]@{
            Subscription = $naSubName
            Checks       = (@($na.CheckIds) -join ', ')
            Scope        = $na.Scope
            Reason       = $na.Reason
        }
    }

    [void]$htmlSb.AppendLine("<div class='section'>")
    [void]$htmlSb.AppendLine((New-TableHtml -Data $notAssessedRows -Id 'not-assessed' -Title 'Checks not fully assessed'))
    [void]$htmlSb.AppendLine((New-NoteHtml -Text 'Note: The Azure read for these checks failed, so the report shows no findings for them. This is not the same as passing. Check the permissions of the account that ran the report and run it again.'))
    [void]$htmlSb.AppendLine("</div>")
}

[void]$htmlSb.AppendLine("<div class='subscription-filters'>")
[void]$htmlSb.AppendLine("<div class='subscription-filters-controls'><strong>Subscriptions:</strong> <button type='button' id='btn-select-all'>Select all</button><button type='button' id='btn-clear-all'>Clear all</button></div>")
[void]$htmlSb.AppendLine("<div class='subscription-list'>")
foreach ($sub in $subscriptions) {
    $sid   = $sub.Id
    $sname = $sub.Name
    [void]$htmlSb.AppendLine("<label><input type='checkbox' class='sub-toggle' data-sub-id='$([System.Net.WebUtility]::HtmlEncode($sid))' checked /> $(HtmlEncode $sname)</label>")
}
[void]$htmlSb.AppendLine("</div></div>")

#-----------------------------
# Per subscription sections
#-----------------------------
foreach ($sub in $subscriptions) {
    $sid   = $sub.Id
    $sname = $sub.Name

    $govSub        = $govResults          | Where-Object { $_.SubscriptionId -eq $sid }
    $vmSub         = $vmResults           | Where-Object { $_.SubscriptionId -eq $sid }
    $vmDiskSub     = $vmDiskModernResults | Where-Object { $_.SubscriptionId -eq $sid }
    $vmCpuSub      = $vmCpuHighResults    | Where-Object { $_.SubscriptionId -eq $sid }
    $diskSub       = $diskResults         | Where-Object { $_.SubscriptionId -eq $sid }
    $pipSub        = $pipResults          | Where-Object { $_.SubscriptionId -eq $sid }
    $storageSub    = $storageResults      | Where-Object { $_.SubscriptionId -eq $sid }
    $kvSub         = $kvResults           | Where-Object { $_.SubscriptionId -eq $sid }
    $kvExpSub      = $kvExpiryResults     | Where-Object { $_.SubscriptionId -eq $sid }
    $nsgSubnetsSub = $nsgSubnetsMissing   | Where-Object { $_.SubscriptionId -eq $sid }
    $nsgNicsSub    = $nsgNicsMissing      | Where-Object { $_.SubscriptionId -eq $sid }
    $nsgRulesSub   = $nsgOpenMgmtRules    | Where-Object { $_.SubscriptionId -eq $sid }

    $actLogSub     = $activityLogDiagResults  | Where-Object { $_.SubscriptionId -eq $sid }
    $sqlSub        = $sqlInstanceResults      | Where-Object { $_.SubscriptionId -eq $sid }
    $policySub     = $policyAssignmentResults | Where-Object { $_.SubscriptionId -eq $sid }

    $defenderSub      = $defenderResults        | Where-Object { $_.SubscriptionId -eq $sid }
    $vmStoppedSub2    = $vmStoppedResults       | Where-Object { $_.SubscriptionId -eq $sid }
    $taggingGapSub    = $taggingGapResults      | Where-Object { $_.SubscriptionId -eq $sid }
    $publicAppSub     = $publicAppServiceResults | Where-Object { $_.SubscriptionId -eq $sid }
    $publicSqlSub     = $publicSqlResults        | Where-Object { $_.SubscriptionId -eq $sid }
    $publicStorageSub = $storageResults          | Where-Object { $_.SubscriptionId -eq $sid -and $_.PublicNetworkAccess -ne 'Disabled' -and $_.DefaultAction -eq 'Allow' }
    $privIdentitySub2 = $privIdentityResults     | Where-Object { $_.SubscriptionId -eq $sid }

    $stats         = $subStats | Where-Object { $_.Id -eq $sid }

    $rgWithoutLocks   = $stats.RgBad
    $vmWithoutBackup  = $stats.VmBad
    $unattachedDisks  = ($diskSub | Measure-Object).Count
    $freePips         = ($pipSub  | Measure-Object).Count
    $storageRisksSub  = $stats.StorageBad
    $scoreSub         = $stats.Score

    $rgTotalSub       = $stats.RgTotal
    $vmTotalSub       = $stats.VmTotal
    $storageTotalSub  = $stats.StorageTotal
    $hasIssue         = $stats.HasIssue

    $storageSubDisplay = $storageSub | Select-Object `
        SubscriptionId, SubscriptionName, ResourceGroup, StorageAccountName, Location, Kind, Replication, `
        MinimumTlsVersion, AllowBlobPublicAccess, SoftDeleteEnabled, PublicNetworkAccess, DefaultAction, RiskCategory

    $kvSubDisplay = $kvSub | Select-Object `
        SubscriptionId, SubscriptionName, ResourceGroup, VaultName, Location, SoftDelete, PurgeProtection

    $actLogSubDisplay = $actLogSub | Select-Object `
        SubscriptionId, SubscriptionName, DiagnosticConfigured, Destinations, IsRisk

    $sqlSubDisplay = $sqlSub | Select-Object `
        SubscriptionId, SubscriptionName, ResourceGroup, ResourceType, Name, Location

    $policySubDisplay = $policySub | Select-Object `
        SubscriptionId, SubscriptionName, DisplayName, Scope, PolicyDefinitionId

    $vmCpuSubDisplay = $vmCpuSub | Select-Object `
        SubscriptionId, SubscriptionName, ResourceGroup, VMName, Location, CpuAvg7d, CpuP95_7d, CpuMaxSample7d, Threshold, IsRisk

    $defenderSubDisplay    = $defenderSub    | Select-Object SubscriptionId, SubscriptionName, PlanName, Tier, IsRisk
    $vmStoppedSubDisplay   = $vmStoppedSub2  | Select-Object SubscriptionId, SubscriptionName, ResourceGroup, VMName, Location, PowerState
    $taggingGapSubDisplay  = $taggingGapSub  | Select-Object SubscriptionId, SubscriptionName, ResourceType, ResourceGroup, ResourceName, Location, MissingTags

    $publicAppSubDisplay     = $publicAppSub     | Select-Object SubscriptionId, SubscriptionName, ResourceGroup, AppServiceName, Location, Kind, PublicNetworkAccess
    $publicSqlSubDisplay     = $publicSqlSub     | Select-Object SubscriptionId, SubscriptionName, ResourceGroup, ResourceType, Name, Location, PublicNetworkAccess
    $publicStorageSubDisplay = $publicStorageSub | Select-Object SubscriptionId, SubscriptionName, ResourceGroup, StorageAccountName, Location, Kind, PublicNetworkAccess, DefaultAction
    $privIdentitySubDisplay  = $privIdentitySub2 | Select-Object SubscriptionId, SubscriptionName, PrincipalName, PrincipalType, PrincipalId, Role, Scope

    $sidSafe = SafeHtmlId -Id $sid

    # Failed reads of this subscription for the checks behind each section.
    $naSub = @()
    if ($naBySub.ContainsKey([string]$sid)) { $naSub = $naBySub[[string]$sid].ToArray() }
    $naFor = {
        param([string[]]$CheckIds)
        @($naSub | Where-Object { $naIds = @($_.CheckIds); @($CheckIds | Where-Object { $naIds -contains $_ }).Count -gt 0 })
    }

    $govHtml        = New-TableHtml -Data $govSub             -Id "gov-$sidSafe"      -Title "Governance - Resource group locks" -NotAssessed (& $naFor 'GOV-002')
    $vmHtml         = New-TableHtml -Data $vmSub              -Id "vm-$sidSafe"       -Title "Compute - Virtual machines without backup" -NotAssessed (& $naFor 'BCR-001')
    $vmDiskHtml     = New-TableHtml -Data $vmDiskSub          -Id "vmdisk-$sidSafe"   -Title "Compute - VMs with legacy disk types (HDD / unmanaged)" -NotAssessed (& $naFor 'CMP-004')
    $vmCpuHtml      = New-TableHtml -Data $vmCpuSubDisplay    -Id "vmcpu-$sidSafe"    -Title "Compute - VMs with high CPU (P95 over last 7 days)" -NotAssessed (& $naFor 'CMP-005')
    $diskHtml       = New-TableHtml -Data $diskSub            -Id "disk-$sidSafe"     -Title "Compute - Unattached disks" -NotAssessed (& $naFor 'CMP-001')
    $pipHtml        = New-TableHtml -Data $pipSub             -Id "pip-$sidSafe"      -Title "Compute - Unattached Public IPs" -NotAssessed (& $naFor 'CMP-002')
    $storageHtml    = New-TableHtml -Data $storageSubDisplay  -Id "stg-$sidSafe"      -Title "Storage accounts" -NotAssessed (& $naFor 'STG-001', 'STG-002', 'STG-003', 'STG-004', 'STG-005')
    $kvHtml         = New-TableHtml -Data $kvSubDisplay       -Id "kv-$sidSafe"       -Title "Key Vaults - configuration" -NotAssessed (& $naFor 'SEC-001')
    $kvExpHtml      = New-TableHtml -Data $kvExpSub           -Id "kvexp-$sidSafe"    -Title "Key Vault objects expiring in next 90 days" -NotAssessed (& $naFor 'SEC-002')
    $nsgSubnetsHtml = New-TableHtml -Data $nsgSubnetsSub      -Id "nsgsub-$sidSafe"   -Title "Network - subnets without NSG" -NotAssessed (& $naFor 'NET-001')
    $nsgNicsHtml    = New-TableHtml -Data $nsgNicsSub         -Id "nsgnic-$sidSafe"   -Title "Network - NICs without NSG" -NotAssessed (& $naFor 'NET-002')
    $nsgRulesHtml   = New-TableHtml -Data $nsgRulesSub        -Id "nsgrule-$sidSafe"  -Title "Network - NSG rules exposing RDP/SSH from Internet" -NotAssessed (& $naFor 'NET-003')

    $actLogHtml     = New-TableHtml -Data $actLogSubDisplay   -Id "actlog-$sidSafe"   -Title "Activity Log - diagnostic settings (any destination)" -NotAssessed (& $naFor 'SEC-007')
    $sqlHtml        = New-TableHtml -Data $sqlSubDisplay      -Id "sql-$sidSafe"      -Title "SQL - instances inventory (Azure SQL / MI / SQL on VM)" -NotAssessed (& $naFor 'CMP-006')
    $policyHtml     = New-TableHtml -Data $policySubDisplay   -Id "pol-$sidSafe"      -Title "Azure Policy - assignments (subscription scope)" -NotAssessed (& $naFor 'GOV-004')

    $defenderHtml     = New-TableHtml -Data $defenderSubDisplay   -Id "def-$sidSafe"    -Title "Defender for Cloud - plan coverage" -NotAssessed (& $naFor 'SEC-003')
    $vmStoppedHtml    = New-TableHtml -Data $vmStoppedSubDisplay  -Id "vstop-$sidSafe"  -Title "Compute - VMs in stopped state (not deallocated)" -NotAssessed (& $naFor 'CMP-003')
    $taggingGapHtml   = New-TableHtml -Data $taggingGapSubDisplay -Id "tag-$sidSafe"    -Title "Tagging gaps - resource groups and VMs" -NotAssessed (& $naFor 'GOV-003')

    $publicAppHtml     = New-TableHtml -Data $publicAppSubDisplay     -Id "pubapp-$sidSafe"   -Title "Security - App Services with public network access enabled" -NotAssessed (& $naFor 'SEC-004')
    $publicSqlHtml     = New-TableHtml -Data $publicSqlSubDisplay     -Id "pubsql-$sidSafe"   -Title "Security - SQL servers/Managed Instances with public network access enabled" -NotAssessed (& $naFor 'SEC-005')
    $publicStorageHtml = New-TableHtml -Data $publicStorageSubDisplay -Id "pubstg-$sidSafe"   -Title "Security - Storage Accounts with no network firewall (DefaultAction: Allow)" -NotAssessed (& $naFor 'STG-005')
    $privIdentityHtml  = New-TableHtml -Data $privIdentitySubDisplay  -Id "privid-$sidSafe"   -Title "Security - Permanent Owner/Contributor assignments (users/groups without PIM)" -NotAssessed (& $naFor 'SEC-006')

    # ---- v1.0.6+ UI note: metrics disclaimer under CPU table ----
    $cpuNote = "Note: CPU metrics may be missing for some VMs if Azure Monitor metrics are not available/disabled, the VM was recently created, the VM was deallocated for long periods, or you don't have permission to read metrics. Missing metrics are not treated as a failure by this report."
    $vmCpuHtml = $vmCpuHtml + (New-NoteHtml -Text $cpuNote)

    $stoppedNote = "Note: 'VM stopped' means the OS was shut down but the VM was not deallocated. Azure still charges for compute in this state. Deallocated VMs are not listed here."
    $vmStoppedHtml = $vmStoppedHtml + (New-NoteHtml -Text $stoppedNote)

    $taggingNote = "Note: Only resource groups and virtual machines are checked for tagging gaps. Use -RequiredTags to specify required tag names; if omitted, resources with no tags at all are reported."
    $taggingGapHtml = $taggingGapHtml + (New-NoteHtml -Text $taggingNote)

    $publicAppNote = "Note: App Services listed here have PublicNetworkAccess not explicitly set to 'Disabled'. This means they may be reachable from the public internet. Consider enabling access restrictions or VNet integration."
    $publicAppHtml = $publicAppHtml + (New-NoteHtml -Text $publicAppNote)

    $publicSqlNote = "Note: SQL logical servers where publicNetworkAccess is not Disabled, and Managed Instances where publicDataEndpointEnabled is true, are listed here."
    $publicSqlHtml = $publicSqlHtml + (New-NoteHtml -Text $publicSqlNote)

    $publicStorageNote = "Note: Storage Accounts where public network access is not 'Disabled' and the network firewall default action is 'Allow' (no IP or VNet rules applied) are listed here. This is separate from blob-level public access."
    $publicStorageHtml = $publicStorageHtml + (New-NoteHtml -Text $publicStorageNote)

    $privIdentityNote = "Note: Only permanent direct role assignments for users and groups are returned here. PIM-eligible (not yet activated) assignments do not appear as permanent assignments and are not listed. Service principals and managed identities are excluded."
    $privIdentityHtml = $privIdentityHtml + (New-NoteHtml -Text $privIdentityNote)

    $issueFlag = if ($hasIssue) { 1 } else { 0 }

    # Marked only when a read failed for this subscription, so complete runs render as before.
    $naAttr  = ''
    $naBadge = ''
    if ($naSub.Count -gt 0) {
        $naAttr  = " data-not-assessed='1'"
        if ($rgNaBySub[[string]$sid]) { $naAttr += " data-rg-unknown='$($rgNaBySub[[string]$sid])'" }
        if ($vmNaBySub[[string]$sid]) { $naAttr += " data-vm-unknown='$($vmNaBySub[[string]$sid])'" }
        $naBadge = " <span style='color:#b45309'>(Not fully assessed: $($naSub.Count) read(s) failed)</span>"
    }

    [void]$htmlSb.AppendLine("<div class='section sub-section' data-subscription-id='$([System.Net.WebUtility]::HtmlEncode($sid))' data-rg-no-locks='$rgWithoutLocks' data-rg-total='$rgTotalSub' data-vm-no-backup='$vmWithoutBackup' data-vm-total='$vmTotalSub' data-storage-risks='$storageRisksSub' data-storage-total='$storageTotalSub' data-has-issue='$issueFlag'$naAttr>")
    [void]$htmlSb.AppendLine("<div class='sub-header'><strong>Subscription:</strong> $(HtmlEncode $sname)$naBadge</div>")
    [void]$htmlSb.AppendLine("<div class='sub-meta'>$(HtmlEncode $sid)</div>")

    [void]$htmlSb.AppendLine("<div class='sub-metrics'>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>Score</div><div class='sub-card-value'>$(HtmlEncode $scoreSub)</div></div>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>RGs without locks</div><div class='sub-card-value'>$(HtmlEncode $rgWithoutLocks)</div></div>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>VMs without backup</div><div class='sub-card-value'>$(HtmlEncode $vmWithoutBackup)</div></div>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>Unattached disks</div><div class='sub-card-value'>$(HtmlEncode $unattachedDisks)</div></div>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>Unattached Public IPs</div><div class='sub-card-value'>$(HtmlEncode $freePips)</div></div>")
    [void]$htmlSb.AppendLine("<div class='sub-card'><div class='sub-card-title'>Storage risks</div><div class='sub-card-value'>$(HtmlEncode $storageRisksSub)</div></div>")
    [void]$htmlSb.AppendLine("</div>")

    [void]$htmlSb.AppendLine($govHtml)
    [void]$htmlSb.AppendLine($vmHtml)
    [void]$htmlSb.AppendLine($vmDiskHtml)
    [void]$htmlSb.AppendLine($vmCpuHtml)
    [void]$htmlSb.AppendLine($diskHtml)
    [void]$htmlSb.AppendLine($pipHtml)
    [void]$htmlSb.AppendLine($storageHtml)
    [void]$htmlSb.AppendLine($kvHtml)
    [void]$htmlSb.AppendLine($kvExpHtml)
    [void]$htmlSb.AppendLine($nsgSubnetsHtml)
    [void]$htmlSb.AppendLine($nsgNicsHtml)
    [void]$htmlSb.AppendLine($nsgRulesHtml)

    [void]$htmlSb.AppendLine($actLogHtml)
    [void]$htmlSb.AppendLine($sqlHtml)
    [void]$htmlSb.AppendLine($policyHtml)
    [void]$htmlSb.AppendLine($defenderHtml)
    [void]$htmlSb.AppendLine($vmStoppedHtml)
    [void]$htmlSb.AppendLine($taggingGapHtml)
    [void]$htmlSb.AppendLine($publicAppHtml)
    [void]$htmlSb.AppendLine($publicSqlHtml)
    [void]$htmlSb.AppendLine($publicStorageHtml)
    [void]$htmlSb.AppendLine($privIdentityHtml)

    [void]$htmlSb.AppendLine("</div>")
}

[void]$htmlSb.AppendLine("<div class='footer'>Report generated at $(HtmlEncode $runTimeUtc) (UTC)</div>")
[void]$htmlSb.AppendLine("</div>") # main

#=============================
# JavaScript for live summary + select/clear all + export CSV
#=============================
$js = @'
<script>
document.addEventListener("DOMContentLoaded", function () {
  function updateSummary() {
    var checkboxes = document.querySelectorAll(".sub-toggle");
    var subsTotalSelected = 0;
    var subsBad = 0;
    var rgBad = 0, rgTotal = 0;
    var vmBad = 0, vmTotal = 0;
    var storageBad = 0, storageTotal = 0;

    checkboxes.forEach(function (cb) {
      var subId = cb.getAttribute("data-sub-id");
      var section = document.querySelector(".sub-section[data-subscription-id='" + subId + "']");
      if (!section) { return; }

      if (!cb.checked) {
        section.classList.add("hidden-sub");
        return;
      }

      section.classList.remove("hidden-sub");
      subsTotalSelected++;

      var rgBadSub = parseInt(section.getAttribute("data-rg-no-locks") || "0");
      var rgTotalSub = parseInt(section.getAttribute("data-rg-total") || "0");
      var vmBadSub = parseInt(section.getAttribute("data-vm-no-backup") || "0");
      var vmTotalSub = parseInt(section.getAttribute("data-vm-total") || "0");
      var storageBadSub = parseInt(section.getAttribute("data-storage-risks") || "0");
      var storageTotalSub = parseInt(section.getAttribute("data-storage-total") || "0");
      var hasIssue = section.getAttribute("data-has-issue") === "1";

      rgBad += rgBadSub;
      rgTotal += rgTotalSub;
      vmBad += vmBadSub;
      vmTotal += vmTotalSub;
      storageBad += storageBadSub;
      storageTotal += storageTotalSub;

      if (hasIssue) { subsBad++; }
    });

    function calcPerc(bad, total) {
      if (!total || total === 0) {
        return { bad: 0, good: 0 };
      }
      var badP = Math.round((bad * 100) / total);
      return { bad: badP, good: 100 - badP };
    }

    var pSubs = calcPerc(subsBad, subsTotalSelected || 0);
    var pRg = calcPerc(rgBad, rgTotal);
    var pVm = calcPerc(vmBad, vmTotal);
    var pStg = calcPerc(storageBad, storageTotal);

    function setText(id, value) {
      var el = document.getElementById(id);
      if (el) { el.textContent = value; }
    }

    setText("summary-subs-value", subsTotalSelected);
    setText("summary-rg-value", rgBad);
    setText("summary-vm-value", vmBad);
    setText("summary-storage-value", storageBad);

    setText("summary-subs-bad", pSubs.bad);
    setText("summary-subs-good", pSubs.good);
    setText("summary-rg-bad", pRg.bad);
    setText("summary-rg-good", pRg.good);
    setText("summary-vm-bad", pVm.bad);
    setText("summary-vm-good", pVm.good);
    setText("summary-storage-bad", pStg.bad);
    setText("summary-storage-good", pStg.good);
  }

  function tableToCsv(table) {
    var rows = Array.from(table.querySelectorAll("tr"));
    return rows.map(function (row) {
      var cells = Array.from(row.querySelectorAll("th,td"));
      return cells.map(function (cell) {
        var text = cell.textContent || "";
        text = text.replace(/"/g, '""');
        return '"' + text + '"';
      }).join(",");
    }).join("\r\n");
  }

  function downloadCsv(csv, filename) {
    var blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  document.querySelectorAll(".export-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var tableId = btn.getAttribute("data-table-id");
      var table = document.getElementById(tableId);
      if (!table) { return; }
      var csv = tableToCsv(table);
      var stamp = new Date().toISOString().replace(/[:\.]/g, "-");
      var filename = tableId + "_" + stamp + ".csv";
      downloadCsv(csv, filename);
    });
  });

  document.querySelectorAll(".sub-toggle").forEach(function (cb) {
    cb.addEventListener("change", updateSummary);
  });

  var btnSelectAll = document.getElementById("btn-select-all");
  if (btnSelectAll) {
    btnSelectAll.addEventListener("click", function () {
      document.querySelectorAll(".sub-toggle").forEach(function (cb) {
        cb.checked = true;
      });
      updateSummary();
    });
  }

  var btnClearAll = document.getElementById("btn-clear-all");
  if (btnClearAll) {
    btnClearAll.addEventListener("click", function () {
      document.querySelectorAll(".sub-toggle").forEach(function (cb) {
        cb.checked = false;
      });
      updateSummary();
    });
  }

  updateSummary();
});
</script>
'@

#=============================
# JavaScript for charts (donut, heat map, top-5)
#=============================
$chartsJs = @"
<script>
document.addEventListener('DOMContentLoaded', function () {
  if (typeof Chart === 'undefined') { return; }

  var donutData = $categoryJson;
  var heatMapData = $heatMapJson;
  var topSubsData = $topSubsJson;

  if (!Array.isArray(donutData)) { donutData = []; }
  if (!Array.isArray(heatMapData)) { heatMapData = []; }
  if (!Array.isArray(topSubsData)) { topSubsData = []; }

  // ----- Risk donut -----
  var donutCanvas = document.getElementById('riskDonut');
  if (donutCanvas && donutData.length > 0) {
    var ctxD = donutCanvas.getContext('2d');
    new Chart(ctxD, {
      type: 'doughnut',
      data: {
        labels: donutData.map(function (x) { return x.Category; }),
        datasets: [{
          data: donutData.map(function (x) { return x.Count; }),
          borderWidth: 1
        }]
      },
      options: {
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: '#374151', font: { size: 11 } }
          }
        }
      }
    });
  }

  // ----- Heat map (subscription vs category) -----
  var heatCanvas = document.getElementById('heatMap');
  if (heatCanvas && heatMapData.length > 0) {
    var ctxH = heatCanvas.getContext('2d');

    // Keep heatmap focused on risk categories (exclude SQL/Policy inventory)
    var categories = ['Governance','Backup','Compute','Storage','Network','KeyVault','ActivityLog','PublicAccess','PrivIdentity'];
    var subs = heatMapData.map(function (r) { return r.Subscription; });

    function countToSeverity(count) {
      if (count >= 10) return 3;
      if (count >= 4)  return 2;
      if (count >= 1)  return 1;
      return 0;
    }
    function sevToColor(v) {
      if (v === 3) return 'rgba(220,38,38,0.95)';
      if (v === 2) return 'rgba(249,115,22,0.95)';
      if (v === 1) return 'rgba(250,204,21,0.9)';
      return 'rgba(243,244,246,1)';
    }

    var values = [];
    heatMapData.forEach(function (row) {
      categories.forEach(function (cat) {
        var count = row[cat] || 0;
        var sev = countToSeverity(count);
        values.push({ x: cat, y: row.Subscription, v: sev, count: count });
      });
    });

    new Chart(ctxH, {
      type: 'matrix',
      data: {
        datasets: [{
          data: values,
          borderWidth: 1,
          borderColor: 'rgba(209,213,219,1)',
          width: function(ctx) {
            var a = ctx.chart.chartArea || {};
            return (a.right - a.left) / categories.length - 4;
          },
          height: function(ctx) {
            var a = ctx.chart.chartArea || {};
            return (a.bottom - a.top) / subs.length - 4;
          },
          backgroundColor: function(ctx) {
            return sevToColor(ctx.raw.v);
          }
        }]
      },
      options: {
        maintainAspectRatio: false,
        scales: {
          x: { type: 'category', labels: categories, offset: true, ticks: { color: '#4b5563', font: { size: 10 } }, grid: { display: false } },
          y: { type: 'category', labels: subs, offset: true, ticks: { color: '#4b5563', font: { size: 10 } }, grid: { display: false } }
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: function(items) {
                var r = items[0].raw;
                return r.y + ' / ' + r.x;
              },
              label: function(ctx) {
                var r = ctx.raw;
                var count = r.count || 0;
                if (r.v === 3) return count + ' item(s) - High';
                if (r.v === 2) return count + ' item(s) - Medium';
                if (r.v === 1) return count + ' item(s) - Low';
                return 'No items';
              }
            }
          }
        }
      }
    });
  }

  // ----- Top 5 subscriptions bar chart -----
  var topCanvas = document.getElementById('topSubsChart');
  if (topCanvas && topSubsData.length > 0) {
    var ctxT = topCanvas.getContext('2d');
    new Chart(ctxT, {
      type: 'bar',
      data: {
        labels: topSubsData.map(function (x) { return x.Name; }),
        datasets: [{
          data: topSubsData.map(function (x) { return x.Issues; }),
          borderWidth: 1
        }]
      },
      options: {
        indexAxis: 'y',
        scales: {
          x: { ticks: { color: '#4b5563', precision: 0 }, grid: { color: 'rgba(229,231,235,1)' } },
          y: { ticks: { color: '#4b5563' }, grid: { display: false } }
        },
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: function (ctx) { return ctx.raw + ' finding(s)'; } } }
        }
      }
    });
  }
});
</script>
"@

if ($anyNotAssessed) {
    # Recount the not-assessed share when subscriptions are toggled, so a subscription with a
    # failed read and no findings never counts as healthy. Only runs when a read failed.
    # Resource groups whose locks, and VMs whose backup, could not be read count the same way.
    # Each pair is (text to find, replacement). The replacements are in parentheses because the
    # comma binds tighter than +.
    $jsUnknown = @'
    setText("summary-storage-good", pStg.good);
    var rgNa = 0, vmNa = 0;
    checkboxes.forEach(function (cb) {
      if (!cb.checked) { return; }
      var s = document.querySelector(".sub-section[data-subscription-id='" + cb.getAttribute("data-sub-id") + "']");
      if (!s) { return; }
      rgNa += parseInt(s.getAttribute("data-rg-unknown") || "0");
      vmNa += parseInt(s.getAttribute("data-vm-unknown") || "0");
    });
    var rgNaP = rgTotal ? Math.round((rgNa * 100) / rgTotal) : 0;
    var vmNaP = vmTotal ? Math.round((vmNa * 100) / vmTotal) : 0;
    setText("summary-rg-na", rgNaP);
    setText("summary-rg-good", rgTotal ? Math.max(0, 100 - pRg.bad - rgNaP) : 0);
    setText("summary-vm-na", vmNaP);
    setText("summary-vm-good", vmTotal ? Math.max(0, 100 - pVm.bad - vmNaP) : 0);
'@
    $jsEdits = @(
        @('    var subsBad = 0;', ('    var subsBad = 0;' + "`n" + '    var subsNa = 0;')),
        @('      if (hasIssue) { subsBad++; }', '      if (hasIssue) { subsBad++; } else if (section.getAttribute("data-not-assessed") === "1") { subsNa++; }'),
        @('    setText("summary-subs-good", pSubs.good);',
          ('    var naP = subsTotalSelected ? Math.round((subsNa * 100) / subsTotalSelected) : 0;' + "`n" +
           '    setText("summary-subs-good", subsTotalSelected ? Math.max(0, 100 - pSubs.bad - naP) : 0);' + "`n" +
           '    setText("summary-subs-na", naP);')),
        @('    setText("summary-storage-good", pStg.good);', (($jsUnknown -replace "`r`n", "`n").TrimEnd("`n")))
    )
    foreach ($edit in $jsEdits) {
        $jsLf = $js -replace "`r`n", "`n"
        if (-not $jsLf.Contains($edit[0])) { throw "ConvertTo-AhcHtml: the summary script no longer contains '$($edit[0])'." }
        $js = $jsLf.Replace($edit[0], $edit[1])
    }
}

[void]$htmlSb.AppendLine($js)
[void]$htmlSb.AppendLine($chartsJs)
[void]$htmlSb.AppendLine("</body></html>")

return $htmlSb.ToString()
}
