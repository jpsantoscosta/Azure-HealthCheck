function Invoke-AhcCollection {
<#
.SYNOPSIS
    Connects if needed, walks every enabled subscription and returns the filled results container.
#>
[CmdletBinding()]
[OutputType([hashtable])]
param(
    [Parameter(Mandatory)][hashtable]$Settings
)

#=============================
# Connect to Azure (no custom grid)
#=============================
$ctx = Get-AzContext -ErrorAction SilentlyContinue
if (-not $ctx) {
    Connect-AzAccount -ErrorAction Stop | Out-Null
    $ctx = Get-AzContext -ErrorAction Stop
}

# Az.Network wraps Microsoft.Azure.PowerShell.Cmdlets.Network, which contains cmdlets
# with non-standard verb names. Pre-loading it with -DisableNameChecking (the documented
# PowerShell mechanism for acknowledging known non-standard verbs) prevents the warning
# from appearing when the sub-module is auto-loaded the first time a network cmdlet runs.
$_netCmdletsModule = Get-Module -ListAvailable -Name 'Microsoft.Azure.PowerShell.Cmdlets.Network*' |
    Sort-Object Version -Descending | Select-Object -First 1
if ($_netCmdletsModule) {
    Import-Module $_netCmdletsModule.Name -DisableNameChecking -ErrorAction SilentlyContinue
}
Remove-Variable _netCmdletsModule -ErrorAction SilentlyContinue
Import-Module Az.Network -DisableNameChecking -ErrorAction SilentlyContinue

# Get all subs scoped to the authenticated tenant -- prevents token errors for other tenants
$tenantId = $ctx.Tenant.Id
$subscriptions = @(Get-AzSubscription -TenantId $tenantId -WarningAction SilentlyContinue |
    Where-Object { $_.State -in @('Enabled', 'Warned') } |
    Sort-Object Name)

if (-not $subscriptions) {
    throw "No subscriptions found for the current login."
}

$runTime    = (Get-Date).ToUniversalTime()
$userName   = $ctx.Account.Id

Write-Info ("Processing {0} subscription(s) under tenant {1}" -f $subscriptions.Count, $tenantId)

#=============================
# Data collections
#=============================
$results = New-AhcResults -TenantId $tenantId -UserName $userName -RunTime $runTime -Subscriptions $subscriptions -Settings $Settings

#=============================
# Per-subscription processing
#=============================
foreach ($sub in $subscriptions) {

    $sid   = $sub.Id
    $sname = $sub.Name

    Write-Info ("[{0:D2}/{1}] Starting '{2}' ({3})" -f
        ($subscriptions.IndexOf($sub) + 1),
        $subscriptions.Count,
        $sname, $sid
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    Set-AzContext -SubscriptionId $sid -ErrorAction Stop | Out-Null

    # GOV-001 evaluates every subscription walked.
    Add-AhcEvaluated -Results $results -CheckId 'GOV-001' -Count 1

    Invoke-AhcGovernanceCollector -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcComputeCollector    -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcStorageCollector    -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcKeyVaultCollector   -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcNetworkCollector    -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcMonitoringCollector -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcInventoryCollector  -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcSecurityCollector   -Results $results -Subscription $sub -Settings $results.Context.Settings

    Add-AhcSubscriptionStats -Results $results -Subscription $sub

    $sw.Stop()
    Write-Info ("[{0:D2}/{1}] Finished '{2}' ({3}) in {4}" -f
        ($subscriptions.IndexOf($sub) + 1),
        $subscriptions.Count,
        $sname, $sid,
        $sw.Elapsed.ToString()
    )
}

Write-AhcProductionScopeWarning -Production $results.Context.Settings.Production -Subscriptions $subscriptions -ResourceGroups $results.ResourceGroups.ToArray()

$results
}
