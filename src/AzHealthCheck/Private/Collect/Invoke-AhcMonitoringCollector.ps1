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

try {
    $diagSettings = Get-AzDiagnosticSetting -ResourceId $subResourceId -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    if ($diagSettings) {
        $diagConfigured = $true
        foreach ($d in @($diagSettings)) {
            if ($d.WorkspaceId)                 { $diagDestinations += "Log Analytics" }
            if ($d.StorageAccountId)            { $diagDestinations += "Storage" }
            if ($d.EventHubAuthorizationRuleId) { $diagDestinations += "Event Hub" }
            if ($d.MarketplacePartnerId)        { $diagDestinations += "Partner" }
        }
    }
} catch { }

$diagDestinations = ($diagDestinations | Select-Object -Unique)

$Results.Rows.ActivityLogDiag.Add([pscustomobject]@{
    SubscriptionId         = $sid
    SubscriptionName       = $sname
    DiagnosticConfigured   = $diagConfigured
    Destinations           = ($diagDestinations -join ', ')
    IsRisk                 = (-not $diagConfigured)
})
}
