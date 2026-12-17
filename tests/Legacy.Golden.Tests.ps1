Describe 'Legacy script against the fictitious tenant' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant
        Mock Write-Host { }
        Mock Out-File { $global:AhcLegacyHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    It 'matches the committed golden HTML' {
        Assert-AhcGoldenHtml -Actual $global:AhcLegacyHtml -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'never queries the disabled subscription' {
        Should -Invoke Set-AzContext -Scope Describe -Times 2 -Exactly
        Should -Invoke Set-AzContext -Scope Describe -Times 0 -ParameterFilter { $SubscriptionId -like 'cccccccc*' }
    }
}
