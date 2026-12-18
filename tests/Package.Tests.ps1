Describe 'Packaging' {
    BeforeAll {
        $repo = (Resolve-Path "$PSScriptRoot/..").Path
        $manifestPath = "$repo/src/AzHealthCheck/AzHealthCheck.psd1"
    }
    It 'has a valid manifest at 2.0.0 for Windows PowerShell 5.1 and PowerShell 7' {
        $m = Test-ModuleManifest $manifestPath
        $m.Version.ToString() | Should -Be '2.0.0'
        $m.PowerShellVersion.ToString() | Should -Be '5.1'
        $m.CompatiblePSEditions | Should -Be @('Desktop', 'Core')
    }
    It 'carries the gallery metadata' {
        $p = (Import-PowerShellDataFile $manifestPath).PrivateData.PSData
        $p.Tags | Should -Be @('getpractical', 'Azure', 'HealthCheck', 'Governance', 'Security', 'NCSC')
        $p.LicenseUri | Should -Be 'https://github.com/jpsantoscosta/Azure-HealthCheck/blob/main/LICENSE'
        $p.ProjectUri | Should -Be 'https://github.com/jpsantoscosta/Azure-HealthCheck'
        $p.Prerelease | Should -Be ''
        $p.ReleaseNotes | Should -Be '2.0.0 - Module release: evidence JSON keyed by a check catalog, not-assessed reporting, criteria file. HTML report unchanged.'
    }
    It 'calls no write Az cmdlet' {
        # Invoke-AzResourceAction and Invoke-AzRestMethod can change anything, so Invoke-Az counts as a write.
        # Invoke-AzHealthCheck is this module's own command.
        $hits = Get-ChildItem "$repo/src" -Recurse -Include *.ps1, *.psm1 |
            Select-String -Pattern '\b(New|Set|Remove|Update|Start|Stop|Restart|Enable|Disable|Register|Unregister|Move|Add|Invoke)-Az\w+' -AllMatches |
            Where-Object { @($_.Matches | ForEach-Object { $_.Value } | Where-Object { $_ -notin @('Set-AzContext', 'Invoke-AzHealthCheck') }).Count -gt 0 }
        $hits | Should -BeNullOrEmpty
    }
    It 'scans the module file and Invoke-Az calls for writes' {
        $probe = Join-Path $TestDrive 'probe.psm1'
        Set-Content -LiteralPath $probe -Value 'Invoke-AzRestMethod -Method PUT -Path x'
        $hit = Get-ChildItem $TestDrive -Recurse -Include *.ps1, *.psm1 |
            Select-String -Pattern '\b(New|Set|Remove|Update|Start|Stop|Restart|Enable|Disable|Register|Unregister|Move|Add|Invoke)-Az\w+'
        @($hit).Count | Should -Be 1
    }
    It 'keeps source ASCII only' {
        Get-ChildItem "$repo/src" -Recurse -File | ForEach-Object { [IO.File]::ReadAllBytes($_.FullName) | Where-Object { $_ -gt 127 } } | Should -BeNullOrEmpty
    }
    It 'marks the legacy script as 1.3.0 and points to the module' {
        $s = Get-Content "$repo/Invoke-AzHealthCheck.ps1" -Raw
        ($s -match '\.VERSION 1\.3\.0') | Should -BeTrue
        ($s -match 'Install-Module AzHealthCheck') | Should -BeTrue
    }
    It 'keeps the legacy script ASCII only and its release notes intact' {
        [IO.File]::ReadAllBytes("$repo/Invoke-AzHealthCheck.ps1") | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
        $s = Get-Content "$repo/Invoke-AzHealthCheck.ps1" -Raw
        ($s -match 'v1\.2\.1 - Fix resource lock detection') | Should -BeTrue
        ($s -match 'v1\.3\.0 - Superseded by the AzHealthCheck module\. A lock on a subscription-level resource no longer marks every resource group as locked\. Key Vault, web app, storage, network and lock checks now read what Azure returns and no longer flag protected or unsupported resources\.') | Should -BeTrue
    }
    It 'has no em or en dashes in the README or the writing style page' {
        foreach ($f in 'README.md', 'docs/writing-style.md') {
            $t = [IO.File]::ReadAllText("$repo/$f", [Text.Encoding]::UTF8)
            $t.Contains([string][char]0x2014) | Should -BeFalse -Because $f
            $t.Contains([string][char]0x2013) | Should -BeFalse -Because $f
        }
    }
}
