<#
.SYNOPSIS
Compares two health check HTML reports, ignoring the run timestamps.
.DESCRIPTION
Drops lines containing 'Run (UTC):' or 'Report generated at', normalises line endings and
outputs the differences as Compare-Object results ('<=' baseline only, '=>' candidate only).
Each table row (<tr> to </tr>) is joined into one line and compared as a whole, so a value that
moves to another row is a difference. Rows and lines that only change order are not.
Both files are read as UTF-8, so a BOM on either side is not a difference.
Exit code: 0 when there are no differences, 1 otherwise.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$Candidate
)

$ErrorActionPreference = 'Stop'

function Get-HtmlLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    # ReadAllText with a UTF-8 decoder strips a BOM when there is one.
    $text = [System.IO.File]::ReadAllText($full, (New-Object System.Text.UTF8Encoding $false))
    $text = $text.TrimStart([char]0xFEFF)
    $lines = $text -split "`r`n|`n|`r"
    @($lines | Where-Object { $_ -notmatch 'Run \(UTC\):|Report generated at' })
}

$a = @(Get-HtmlLines -Path $Baseline)
$b = @(Get-HtmlLines -Path $Candidate)
# Trailing newline: drop trailing empty lines on both sides.
function Remove-TrailingBlank {
    param([string[]]$Lines)
    $n = $Lines.Count
    while ($n -gt 0 -and $Lines[$n - 1] -eq '') { $n-- }
    if ($n -eq 0) { return @() }
    @($Lines[0..($n - 1)])
}
$a = @(Remove-TrailingBlank -Lines $a)
$b = @(Remove-TrailingBlank -Lines $b)

# The report puts each cell on its own line. Join the lines of each table row, so cells are
# compared together with the other cells of their row.
function Join-TableRow {
    param([string[]]$Lines)
    $joined = New-Object 'System.Collections.Generic.List[string]'
    $row = $null
    foreach ($line in $Lines) {
        if ($null -ne $row) {
            [void]$row.Append($line)
            if ($line -match '</tr>') { $joined.Add($row.ToString()); $row = $null }
        }
        elseif ($line -match '<tr[\s>]' -and $line -notmatch '</tr>') {
            $row = New-Object System.Text.StringBuilder
            [void]$row.Append($line)
        }
        else { $joined.Add($line) }
    }
    if ($null -ne $row) { $joined.Add($row.ToString()) }
    $joined.ToArray()
}
$a = @(Join-TableRow -Lines $a)
$b = @(Join-TableRow -Lines $b)

$diff = @(Compare-Object -ReferenceObject $a -DifferenceObject $b -CaseSensitive)
if ($diff.Count -gt 0) {
    if ($MyInvocation.InvocationName -ne '&') {
        # Started by path or with -File: write the lines now, because pipeline output still
        # pending when 'exit' runs is lost.
        foreach ($d in $diff) { [Console]::Out.WriteLine(("{0} {1}" -f $d.SideIndicator, $d.InputObject)) }
    } else {
        # Called with the call operator, as a script or a test does: hand the Compare-Object results to the caller.
        $diff
    }
    exit 1
}
exit 0
