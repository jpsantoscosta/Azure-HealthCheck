# Regenerates examples/sample-evidence.json from the fictitious Base tenant.
# Run from the repo root: pwsh -NoProfile -File tests/tools/Update-SampleEvidence.ps1
# The fixture uses Pester mocks, so the run happens inside a small Pester container.
$repo   = Resolve-Path (Join-Path $PSScriptRoot '../..')
$target = Join-Path $repo 'examples/sample-evidence.json'

$minimum = [version]'6.0.0'
if (-not (Get-Module -Name Pester | Where-Object { $_.Version -ge $minimum })) {
    Import-Module -Name Pester -MinimumVersion $minimum
}

$container = New-PesterContainer -ScriptBlock {
    param($Repo, $Target)
    Describe 'Update sample evidence' {
        BeforeAll {
            . (Join-Path $Repo 'tests/helpers/AzStubs.ps1')
            . (Join-Path $Repo 'tests/fixtures/FictitiousTenant.ps1')
            Import-Module (Join-Path $Repo 'src/AzHealthCheck/AzHealthCheck.psd1') -Force
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Write-Host { } -ModuleName AzHealthCheck
        }
        It 'writes the sample' {
            $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'sample') -OutputFormat Json
            $dir = Split-Path -Parent $Target
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            Copy-Item -LiteralPath $r.EvidencePath -Destination $Target -Force
            Test-Path -LiteralPath $Target | Should -BeTrue
        }
    }
} -Data @{ Repo = "$repo"; Target = $target }

# Invoke-Pester does not throw when a test fails, so check the result before reporting success.
$run = Invoke-Pester -Container $container -Output Minimal -PassThru
if ($run.Result -ne 'Passed' -or $run.PassedCount -lt 1) {
    throw "Sample evidence was not regenerated: the Pester run reported '$($run.Result)'. $target is unchanged or incomplete."
}
Write-Host "Wrote $target"
