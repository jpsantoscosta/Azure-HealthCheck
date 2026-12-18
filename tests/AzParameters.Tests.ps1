# Checks the Az commands under src/ against the real parameters of the installed Az modules.
# The check runs in a child process of the same edition, so the real Az modules stay out of this
# process, where the stubs live. Skipped when Az.Resources is not installed.
Describe 'Az command parameters' {
    BeforeAll {
        $script:Helper = Join-Path $PSScriptRoot 'helpers/Test-AhcAzParameters.ps1'
        $script:Src = Join-Path $PSScriptRoot '../src'
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $exe = 'powershell.exe' } else { $exe = 'pwsh' }
        $script:Exe = Join-Path $PSHOME $exe
    }

    It 'uses only parameters that the installed Az cmdlets have' -Skip:(-not (Get-Module -ListAvailable -Name Az.Resources)) {
        $errFile = [System.IO.Path]::GetTempFileName()
        try {
            $out = @(& $script:Exe -NoProfile -File $script:Helper -Path $script:Src 2>$errFile | ForEach-Object { "$_" })
            $exit = $LASTEXITCODE
            $stderr = (Get-Content -LiteralPath $errFile -Raw)
        } finally {
            Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
        }
        # The known Az.Network unapproved-verbs warning is on stderr and does not matter here.
        $why = "child stderr: $stderr"
        $exit | Should -Be 0 -Because $why

        $summary = @($out | Where-Object { $_ -match '^checked (\d+) commands$' })
        $summary.Count | Should -Be 1 -Because "the helper must print its summary line. $why"
        [int]($summary[0] -replace '\D', '') | Should -BeGreaterThan 0 -Because "the helper must check at least one command. $why"

        $missing = @($out | Where-Object { $_ -match ' not installed$' })
        Write-Host "Commands not installed (ignored): $($missing.Count)"
        $missing | Should -Not -Contain 'Get-AzResourceLock not installed'

        $bad = @($out | Where-Object { $_ -match '\.ps1:\d+ \S+ -\S+$' })
        $bad | Should -BeNullOrEmpty
    }
}
