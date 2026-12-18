# Golden-file comparison for generated HTML.
# Normalises CRLF to LF and trims all trailing CR and LF characters on both sides before comparing.
# Set $env:AHC_UPDATE_GOLDEN = '1' to write the actual output to the golden path instead.

function ConvertTo-AhcNormalisedHtml {
    param([string]$Text)
    ($Text -replace "`r`n", "`n").TrimEnd("`r", "`n")
}

function Assert-AhcGoldenHtml {
    param(
        [Parameter(Mandatory)][string]$Actual,
        [Parameter(Mandatory)][string]$GoldenPath
    )

    $normalisedActual = ConvertTo-AhcNormalisedHtml -Text $Actual

    if ($env:AHC_UPDATE_GOLDEN -eq '1') {
        $dir = Split-Path -Parent $GoldenPath
        [void][System.IO.Directory]::CreateDirectory($dir)
        [System.IO.File]::WriteAllText($GoldenPath, $normalisedActual + "`n", [System.Text.UTF8Encoding]::new($false))
        return
    }

    if (-not [System.IO.File]::Exists($GoldenPath)) {
        throw "Golden file not found: $GoldenPath (set AHC_UPDATE_GOLDEN=1 to create it from the legacy script)"
    }

    $expected = ConvertTo-AhcNormalisedHtml -Text ([System.IO.File]::ReadAllText($GoldenPath, [System.Text.Encoding]::UTF8))
    $normalisedActual | Should -BeExactly $expected
}
