function Get-AhcCheckStatus {
<#
.SYNOPSIS
    Derives the status of one check from its row count, its not-assessed count and its evaluated count.
.DESCRIPTION
    check:     Fail when there are rows; else NotAssessed when a read failed; else NotApplicable when nothing
               was evaluated; else Pass.
    inventory: NotAssessed when there are no rows and a read failed; else Info.
#>
[CmdletBinding()]
[OutputType([string])]
param(
    [Parameter(Mandatory)][ValidateSet('check', 'inventory')][string]$Kind,
    [Parameter(Mandatory)][int]$RowCount,
    [Parameter(Mandatory)][int]$NotAssessedCount,
    [AllowNull()][Nullable[int]]$Evaluated
)

if ($Kind -eq 'inventory') {
    if ($RowCount -eq 0 -and $NotAssessedCount -gt 0) { return 'NotAssessed' }
    return 'Info'
}
if ($RowCount -gt 0) { return 'Fail' }
if ($NotAssessedCount -gt 0) { return 'NotAssessed' }
if ($null -ne $Evaluated -and $Evaluated -eq 0) { return 'NotApplicable' }
return 'Pass'
}
