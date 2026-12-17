function Add-AhcEvaluated {
<#
.SYNOPSIS
    Adds to the number of items a check evaluated.
.DESCRIPTION
    Collectors call this only after the read for that scope succeeded, so a scope recorded in
    Results.NotAssessed never counts as evaluated. The count is added to Results.Evaluated[CheckId].
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][string]$CheckId,
    [Parameter(Mandatory)][int]$Count
)

$current = 0
if ($Results.Evaluated.ContainsKey($CheckId)) { $current = [int]$Results.Evaluated[$CheckId] }
$Results.Evaluated[$CheckId] = $current + $Count
}
