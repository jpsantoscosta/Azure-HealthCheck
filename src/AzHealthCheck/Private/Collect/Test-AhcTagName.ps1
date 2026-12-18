function Test-AhcTagName {
<#
.SYNOPSIS
    True when a tag collection holds the tag name, compared without regard to case.
.DESCRIPTION
    Azure treats tag names as case-insensitive, but Az returns resource group tags in a Hashtable
    and VM tags in a Dictionary[string,string], and both compare keys with case.
#>
[CmdletBinding()]
[OutputType([bool])]
param(
    [AllowNull()][object]$Tags,
    [Parameter(Mandatory)][string]$Name
)

if ($null -eq $Tags) { return $false }
foreach ($key in @($Tags.Keys)) {
    if ([string]$key -ieq $Name) { return $true }
}
return $false
}
