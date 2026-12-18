function Invoke-AhcMonitoringCollector {
<#
.SYNOPSIS
    Collects Activity Log diagnostic setting coverage for one subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name

$subResourceId   = "/subscriptions/$sid"
$diagConfigured  = $false
$diagDestinations = @()

$naBefore = $Results.NotAssessed.Count
$diagSettings = Invoke-AhcRead -Results $Results -CheckIds @('SEC-007') -SubscriptionId $sid -Scope 'activityLog' -ScriptBlock {
    Get-AzDiagnosticSetting -ResourceId $subResourceId -ErrorAction Stop -WarningAction SilentlyContinue
}
$diagReadFailed = $Results.NotAssessed.Count -gt $naBefore

if ($diagSettings) {
    $diagConfigured = $true
    foreach ($d in @($diagSettings)) {
        if ($d.WorkspaceId)                 { $diagDestinations += "Log Analytics" }
        if ($d.StorageAccountId)            { $diagDestinations += "Storage" }
        if ($d.EventHubAuthorizationRuleId) { $diagDestinations += "Event Hub" }
        if ($d.MarketplacePartnerId)        { $diagDestinations += "Partner" }
    }
}

$diagDestinations = ($diagDestinations | Select-Object -Unique)

# A failed read says nothing about the configuration, so no row (and no "not configured" finding).
if (-not $diagReadFailed) {
    $Results.Rows.ActivityLogDiag.Add([pscustomobject]@{
        SubscriptionId         = $sid
        SubscriptionName       = $sname
        DiagnosticConfigured   = $diagConfigured
        Destinations           = ($diagDestinations -join ', ')
        IsRisk                 = (-not $diagConfigured)
        ResourceId             = $subResourceId
    })
}

# SEC-007 evaluates the subscription only when the read worked.
if (-not $diagReadFailed) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-007' -Count 1 }
}
