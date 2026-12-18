function Resolve-AhcResourceGroupName {
<#
.SYNOPSIS
    The resource group name as Get-AzResourceGroup gives it.
.DESCRIPTION
    Get-AzVM and Get-AzDisk return the group name in upper case. Names is a PowerShell hashtable built
    from the subscription's group list, and a PowerShell hashtable ignores case, so the lookup finds the
    name as the group was created. A name that is not in the table, for example when the group list
    could not be read, is returned as given.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Names,
    [AllowNull()][object]$Name
)

if ($Name -and $Names.ContainsKey([string]$Name)) { return $Names[[string]$Name] }
return $Name
}
