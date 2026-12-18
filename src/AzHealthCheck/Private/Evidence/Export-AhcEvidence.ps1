function Export-AhcEvidence {
<#
.SYNOPSIS
    Writes the evidence object as JSON, UTF-8 without a byte order mark.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][object]$Evidence,
    [Parameter(Mandatory)][string]$Path
)

# -InputObject, never the pipeline, so single-item arrays stay arrays on Windows PowerShell 5.1.
$json = ConvertTo-Json -InputObject $Evidence -Depth 20
[System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding $false))
}
