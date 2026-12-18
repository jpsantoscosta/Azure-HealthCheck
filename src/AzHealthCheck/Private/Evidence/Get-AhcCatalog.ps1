function Get-AhcCatalog {
    <#
    .SYNOPSIS
    Reads and parses the check catalog (checks.json).
    .DESCRIPTION
    Returns the parsed catalog object with version, sections and checks. The file is read as UTF-8.
    Wrap .checks, .ncsc and similar members in @() before counting or indexing: Windows PowerShell 5.1
    returns a single-element JSON array as a scalar.
    #>
    [CmdletBinding()]
    param(
        [string]$Path = (Join-Path $PSScriptRoot '../../catalog/checks.json')
    )
    if (-not (Test-Path -LiteralPath $Path)) { throw "Catalog file not found: $Path" }
    $text = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath, [System.Text.Encoding]::UTF8)
    $text | ConvertFrom-Json
}
