# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
Describe 'Legacy script with a lock on a subscription-level resource' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant -Variant 'Base', 'SubscriptionResourceLock'
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Out-File { $global:AhcLegacyLockHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
        Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    AfterAll { Remove-Variable -Name AhcLegacyLockHtml -Scope Global -ErrorAction SilentlyContinue }
    It 'still reports the groups that are unlocked in the Base fixture' {
        Assert-AhcGoldenHtml -Actual $global:AhcLegacyLockHtml -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
}
