function Read-AhcCriteria {
<#
.SYNOPSIS
    Reads and validates a client criteria file and returns the parsed object.
.DESCRIPTION
    Validates by hand with the same rules as schemas/criteria.schema.json, because Test-Json does not
    exist on Windows PowerShell 5.1. Throws "Criteria file '<path>' was not found." for a missing file
    and "Criteria file '<path>' is not valid: <details>" for anything else wrong.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path
)

if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "Criteria file '$Path' was not found."
}

$fail = {
    param([string]$Details)
    throw "Criteria file '$Path' is not valid: $Details"
}

$text = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath, (New-Object System.Text.UTF8Encoding $false))
try { $criteria = ConvertFrom-Json -InputObject $text -ErrorAction Stop }
catch { & $fail "the file is not valid JSON ($($_.Exception.Message))" }

$isObject = { param($v) ($v -is [System.Management.Automation.PSCustomObject]) }
$isStringArray = {
    param($v)
    if ($v -isnot [array]) { return $false }
    foreach ($item in $v) { if ($item -isnot [string]) { return $false } }
    $true
}
# ConvertFrom-Json gives Int32, Int64 or Decimal on 5.1 and Int64 or Double on 7.
$isInteger = {
    param($v)
    if ($v -isnot [int] -and $v -isnot [long] -and $v -isnot [decimal] -and $v -isnot [double]) { return $false }
    if ($v -is [double] -and ([double]::IsNaN($v) -or [double]::IsInfinity($v))) { return $false }
    [math]::Floor([double]$v) -eq [double]$v
}
$checkNames = {
    param($obj, [string[]]$Allowed, [string]$Where)
    foreach ($n in $obj.PSObject.Properties.Name) {
        if ($Allowed -cnotcontains $n) { & $fail "unknown property '$n' in $Where" }
    }
}

if (-not (& $isObject $criteria)) { & $fail 'the top level must be a JSON object' }
& $checkNames $criteria @('requiredTags', 'cpuHighThresholdPercent', 'cpuTopNPerSubscription', 'production') 'the file'

if ($criteria.PSObject.Properties.Name -contains 'requiredTags') {
    if (-not (& $isStringArray $criteria.requiredTags)) { & $fail "'requiredTags' must be an array of strings" }
}
if ($criteria.PSObject.Properties.Name -contains 'cpuHighThresholdPercent') {
    $v = $criteria.cpuHighThresholdPercent
    if (-not (& $isInteger $v) -or $v -lt 1 -or $v -gt 100) { & $fail "'cpuHighThresholdPercent' must be an integer from 1 to 100" }
}
if ($criteria.PSObject.Properties.Name -contains 'cpuTopNPerSubscription') {
    $v = $criteria.cpuTopNPerSubscription
    if (-not (& $isInteger $v) -or $v -lt 0) { & $fail "'cpuTopNPerSubscription' must be an integer of 0 or more" }
}
if ($criteria.PSObject.Properties.Name -contains 'production') {
    $prod = $criteria.production
    if (-not (& $isObject $prod)) { & $fail "'production' must be an object" }
    & $checkNames $prod @('subscriptions', 'resourceGroupPatterns', 'tag') "'production'"
    if (@($prod.PSObject.Properties).Count -eq 0) { & $fail "'production' must have at least one of subscriptions, resourceGroupPatterns or tag" }
    foreach ($key in 'subscriptions', 'resourceGroupPatterns') {
        if ($prod.PSObject.Properties.Name -contains $key -and -not (& $isStringArray $prod.$key)) {
            & $fail "'production.$key' must be an array of strings"
        }
    }
    if ($prod.PSObject.Properties.Name -contains 'tag') {
        $tag = $prod.tag
        if (-not (& $isObject $tag)) { & $fail "'production.tag' must be an object with name and value" }
        & $checkNames $tag @('name', 'value') "'production.tag'"
        foreach ($key in 'name', 'value') {
            if ($tag.PSObject.Properties.Name -notcontains $key) { & $fail "'production.tag.$key' is required" }
            if ($tag.$key -isnot [string] -or $tag.$key.Length -eq 0) { & $fail "'production.tag.$key' must be a non-empty string" }
        }
    }
}

$criteria
}
