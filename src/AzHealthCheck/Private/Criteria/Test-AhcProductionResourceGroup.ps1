function Test-AhcProductionResourceGroup {
<#
.SYNOPSIS
    True when the resource group is in production scope: Production is null, or the subscription is
    listed (ID or name), the group name matches a pattern, or the group carries the tag.
#>
[CmdletBinding()]
[OutputType([bool])]
param(
    [Parameter(Mandatory)][object]$ResourceGroup,
    [Parameter(Mandatory)][object]$Subscription,
    [AllowNull()][object]$Production
)

if ($null -eq $Production) { return $true }
$names = @($Production.PSObject.Properties.Name)

if ($names -contains 'subscriptions') {
    foreach ($s in @($Production.subscriptions)) {
        if ($s -ieq [string]$Subscription.Id -or $s -ieq [string]$Subscription.Name) { return $true }
    }
}
if ($names -contains 'resourceGroupPatterns') {
    foreach ($p in @($Production.resourceGroupPatterns)) {
        if ([string]$ResourceGroup.ResourceGroupName -like $p) { return $true }
    }
}
if ($names -contains 'tag' -and $ResourceGroup.Tags) {
    foreach ($key in @($ResourceGroup.Tags.Keys)) {
        if ($key -ieq [string]$Production.tag.name -and [string]$ResourceGroup.Tags[$key] -ieq [string]$Production.tag.value) { return $true }
    }
}
return $false
}
