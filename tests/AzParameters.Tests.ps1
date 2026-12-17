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
        $out = @(& $script:Exe -NoProfile -File $script:Helper -Path $script:Src 2>$null | ForEach-Object { "$_" })
        $missing = @($out | Where-Object { $_ -match ' not installed$' })
        $bad = @($out | Where-Object { $_ -match '\.ps1:\d+ \S+ -\S+$' })
        Write-Host "Commands not installed (ignored): $($missing.Count)"
        $bad | Should -BeNullOrEmpty
    }
}
