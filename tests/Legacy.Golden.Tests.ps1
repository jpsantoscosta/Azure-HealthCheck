# Core only: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on; real Az objects do.
Describe 'Legacy script against the fictitious tenant' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Out-File { $global:AhcLegacyHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
        Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    It 'matches the committed golden HTML' {
        Assert-AhcGoldenHtml -Actual $global:AhcLegacyHtml -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'never queries the disabled subscription' {
        Should -Invoke Set-AzContext -Scope Describe -Times 2 -Exactly
        Should -Invoke Set-AzContext -Scope Describe -Times 0 -ParameterFilter { $SubscriptionId -like 'cccccccc*' }
    }
    It 'tells the user the script is superseded by the module' {
        Should -Invoke Write-Warning -Scope Describe -Times 1 -Exactly -ParameterFilter { $Message -like '*superseded by the AzHealthCheck module*Install-Module AzHealthCheck*' }
    }
}
