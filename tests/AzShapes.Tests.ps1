# Checks that the fictitious tenant objects have the shape of the real Az output types, so a
# collector that reads a property Az does not return fails here instead of passing on a fixture.
# The check runs in a child process of the same edition, so the real Az modules stay out of this
# process, where the stubs live. Skipped when the Az modules it reflects on are not installed.
Describe 'Fixture object shapes' {
    BeforeAll {
        $script:Helper = Join-Path $PSScriptRoot 'helpers/Test-AhcAzShapes.ps1'
        $script:Fixture = Join-Path $PSScriptRoot 'fixtures/FictitiousTenant.ps1'
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $exe = 'powershell.exe' } else { $exe = 'pwsh' }
        $script:Exe = Join-Path $PSHOME $exe
    }

    $azMissing = $false
    foreach ($m in 'Az.Resources', 'Az.Compute', 'Az.Storage', 'Az.KeyVault', 'Az.Network', 'Az.Websites', 'Az.Security') {
        if (-not (Get-Module -ListAvailable -Name $m)) { $azMissing = $true }
    }

    It 'uses only property names that the real Az output types have' -Skip:$azMissing {
        $errFile = [System.IO.Path]::GetTempFileName()
        try {
            $out = @(& $script:Exe -NoProfile -File $script:Helper -FixturePath $script:Fixture 2>$errFile | ForEach-Object { "$_" })
            $exit = $LASTEXITCODE
            $stderr = (Get-Content -LiteralPath $errFile -Raw)
        } finally {
            Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
        }
        # The known Az.Network unapproved-verbs warning is on stderr and does not matter here.
        $why = "child stderr: $stderr"
        $exit | Should -Be 0 -Because $why

        $summary = @($out | Where-Object { $_ -match '^checked (\d+) objects$' })
        $summary.Count | Should -Be 1 -Because "the helper must print its summary line. $why"
        [int]($summary[0] -replace '\D', '') | Should -BeGreaterThan 0 -Because "the helper must check at least one object. $why"

        $problems = @($out | Where-Object { $_ -like 'PROBLEM *' })
        $problems | Should -BeNullOrEmpty
    }
}
