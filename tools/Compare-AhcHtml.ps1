<#
.SYNOPSIS
Compares two health check HTML reports, ignoring the run timestamps.
.DESCRIPTION
Drops lines containing 'Run (UTC):' or 'Report generated at', normalises line endings and
outputs the differing lines as Compare-Object results ('<=' baseline only, '=>' candidate only).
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

$a = Get-HtmlLines -Path $Baseline
$b = Get-HtmlLines -Path $Candidate
# Trailing newline: drop trailing empty lines on both sides.
while ($a.Count -gt 0 -and $a[-1] -eq '') { $a = @($a[0..($a.Count - 2)]) }
while ($b.Count -gt 0 -and $b[-1] -eq '') { $b = @($b[0..($b.Count - 2)]) }

$diff = @(Compare-Object -ReferenceObject $a -DifferenceObject $b -CaseSensitive)
if ($diff.Count -gt 0) {
    $diff
    exit 1
}
exit 0
