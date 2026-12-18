function ConvertTo-AhcEvidenceValue {
<#
.SYNOPSIS
    Normalises one row value for JSON: plain strings, ISO 8601 UTC dates, numbers and booleans as they are.
#>
[CmdletBinding()]
param(
    [AllowNull()][object]$Value,
    [string]$Column
)

$iso = 'yyyy-MM-ddTHH:mm:ssZ'
$culture = [System.Globalization.CultureInfo]::InvariantCulture

if ($null -eq $Value) { return $null }
if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString($iso, $culture) }
if ($Value -is [bool]) { return $Value }
if ($Value -is [string]) {
    # The HTML row keeps the collector's 'u' format (yyyy-MM-dd HH:mm:ssZ); the evidence uses ISO 8601.
    if ($Column -eq 'ExpiresOn' -and $Value -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z$') {
        return ($Value -replace ' ', 'T')
    }
    return [string]$Value
}
if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) {
    # A whole-number double is written as 90 by Windows PowerShell 5.1 and as 90.0 by PowerShell 7.
    # Emit it as an integer so both editions write the same text.
    if (-not [double]::IsNaN([double]$Value) -and -not [double]::IsInfinity([double]$Value) -and
        [math]::Abs([double]$Value) -lt 1e15 -and [math]::Floor([double]$Value) -eq [double]$Value) {
        return [long]$Value
    }
    return $Value
}
if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) { return $Value }
return [string]$Value
}

function ConvertTo-AhcEvidence {
<#
.SYNOPSIS
    Builds the evidence object (an ordered hashtable) from the collector results and the check catalog.
.DESCRIPTION
    One entry per catalog check, in catalog order. Rows come from the check map: the rows that fail the
    check, or every row for an inventory. values holds exactly the catalog evidenceColumns. Arrays are
    built as [object[]] so single-item arrays stay arrays when written as JSON.
#>
[CmdletBinding()]
[OutputType([System.Collections.Specialized.OrderedDictionary])]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Catalog
)

$iso = 'yyyy-MM-ddTHH:mm:ssZ'
$culture = [System.Globalization.CultureInfo]::InvariantCulture
$manifest = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot '../../AzHealthCheck.psd1')
$map = Get-AhcCheckMap
$ctx = $Results.Context

# GOV-004 and CMP-006 are plain inventories with no meaningful "evaluated" count.
$noEvaluatedCount = @('GOV-004', 'CMP-006')

# The evidence holds catalog checks only, so a failed read or a count under any other id would
# vanish without a trace. Stop instead.
$catalogIds = @($Catalog.checks | ForEach-Object { [string]$_.id })
foreach ($na in $Results.NotAssessed) {
    foreach ($naId in @($na.CheckIds)) {
        if ($catalogIds -notcontains [string]$naId) {
            throw "A failed read names check '$naId', which is not in the check catalog."
        }
    }
}
foreach ($evId in @($Results.Evaluated.Keys)) {
    if ($catalogIds -notcontains [string]$evId) {
        throw "An evaluated count names check '$evId', which is not in the check catalog."
    }
}

$subscriptions = New-Object 'System.Collections.Generic.List[object]'
foreach ($s in @($ctx.Subscriptions)) {
    $subscriptions.Add([ordered]@{ id = [string]$s.Id; name = [string]$s.Name; state = [string]$s.State })
}

$checks = New-Object 'System.Collections.Generic.List[object]'
foreach ($check in @($Catalog.checks)) {
    $id      = [string]$check.id
    $entry   = $map[$id]
    $columns = @($check.evidenceColumns)

    $source = @()
    if ($entry.Source -eq 'Subscriptions') {
        $source = @($ctx.Subscriptions)
    }
    else {
        $source = $Results.Rows[$entry.Rows].ToArray()
        if ($entry.Filter) { $source = @($source | Where-Object -FilterScript $entry.Filter) }
    }

    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($row in $source) {
        $values = [ordered]@{}
        foreach ($col in $columns) {
            $prop = $col
            if ($entry.Source -eq 'Subscriptions') {
                if ($col -eq 'SubscriptionId') { $prop = 'Id' }
                elseif ($col -eq 'SubscriptionName') { $prop = 'Name' }
            }
            if ($row.PSObject.Properties.Name -notcontains $prop) {
                throw "Check $id evidence column '$col' is missing on its row type."
            }
            $values[$col] = ConvertTo-AhcEvidenceValue -Value $row.$prop -Column $col
        }

        if ($entry.Source -eq 'Subscriptions') {
            $rowSub = [string]$row.Id
            $rowRes = '/subscriptions/' + $rowSub
        }
        else {
            $rowSub = [string]$row.SubscriptionId
            $rowRes = $null
            if ($row.PSObject.Properties.Name -contains 'ResourceId' -and $row.ResourceId) { $rowRes = [string]$row.ResourceId }
        }
        $rows.Add([ordered]@{ subscriptionId = $rowSub; resourceId = $rowRes; values = $values })
    }

    $notAssessed = New-Object 'System.Collections.Generic.List[object]'
    # Enumerate the list directly: @() around an empty List[object] fails in some PowerShell 7 builds.
    foreach ($na in $Results.NotAssessed) {
        if (@($na.CheckIds) -contains $id) {
            $notAssessed.Add([ordered]@{ subscriptionId = [string]$na.SubscriptionId; scope = [string]$na.Scope; reason = [string]$na.Reason })
        }
    }

    $evaluated = $null
    if ($Results.Evaluated.ContainsKey($id)) { $evaluated = [int]$Results.Evaluated[$id] }
    elseif ($noEvaluatedCount -notcontains $id) { $evaluated = 0 }

    $status = Get-AhcCheckStatus -Kind ([string]$check.kind) -RowCount $rows.Count -NotAssessedCount $notAssessed.Count -Evaluated $evaluated

    $checks.Add([ordered]@{
        id          = $id
        status      = $status
        counts      = [ordered]@{ evaluated = $evaluated; rows = $rows.Count; notAssessed = $notAssessed.Count }
        rows        = [object[]]$rows.ToArray()
        notAssessed = [object[]]$notAssessed.ToArray()
    })
}

$settings = $ctx.Settings
[ordered]@{
    schemaVersion = '1.0'
    tool          = [ordered]@{ name = 'AzHealthCheck'; version = [string]$manifest.ModuleVersion }
    catalog       = [ordered]@{ version = [string]$Catalog.version }
    run           = [ordered]@{
        startedUtc    = ([datetime]$ctx.RunTime).ToUniversalTime().ToString($iso, $culture)
        tenantId      = [string]$ctx.TenantId
        executedBy    = [string]$ctx.UserName
        subscriptions = [object[]]$subscriptions.ToArray()
        parameters    = [ordered]@{
            requiredTags             = [string[]]@($settings.RequiredTags)
            cpuHighThresholdPercent  = [int]$settings.CpuHighThresholdPercent
            cpuTopNPerSubscription   = [int]$settings.CpuTopNPerSubscription
        }
        criteria      = $settings.Criteria
        pseudonymised = $false
    }
    checks        = [object[]]$checks.ToArray()
}
}
