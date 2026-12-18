function Add-AhcNotAssessed {
<#
.SYNOPSIS
    Records that one or more checks could not be assessed for a scope in a subscription.
.DESCRIPTION
    Invoke-AhcRead calls this when a read throws. Collectors call it directly when a read worked
    but did not return what the check needs, so the check is never shown as passed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][string[]]$CheckIds,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$Scope,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Reason
)

$Results.NotAssessed.Add([pscustomobject]@{
    CheckIds       = @($CheckIds)
    SubscriptionId = $SubscriptionId
    Scope          = $Scope
    Reason         = $Reason
})
}
