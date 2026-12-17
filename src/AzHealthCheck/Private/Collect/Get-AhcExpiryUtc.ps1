function Get-AhcExpiryUtc {
<#
.SYNOPSIS
    Returns the expiry date of a Key Vault secret, certificate or key in UTC, or $null when it has none.
.DESCRIPTION
    The Az list cmdlets return the date in a top-level Expires property; older objects carried it
    under Attributes.Expires. A DateTimeOffset gives its UtcDateTime, a date with no kind is taken
    as UTC (Key Vault stores UTC), and a local date is converted.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][AllowNull()][object]$Item
)

if ($null -eq $Item) { return $null }
$exp = $null
if ($Item.PSObject.Properties.Name -contains 'Expires') { $exp = $Item.Expires }
if (-not $exp -and $Item.PSObject.Properties.Name -contains 'Attributes' -and $Item.Attributes) { $exp = $Item.Attributes.Expires }
if (-not $exp) { return $null }

if ($exp -is [System.DateTimeOffset]) { return $exp.UtcDateTime }
$exp = [datetime]$exp
if ($exp.Kind -eq [System.DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($exp, [System.DateTimeKind]::Utc) }
$exp.ToUniversalTime()
}
