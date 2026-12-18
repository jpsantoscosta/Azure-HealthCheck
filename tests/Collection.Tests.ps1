Describe 'Invoke-AhcCollection' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:R = InModuleScope AzHealthCheck {
            Invoke-AhcCollection -Settings @{ RequiredTags = @(); CpuHighThresholdPercent = 80; CpuTopNPerSubscription = 20; Production = $null }
        }
    }
    It 'records totals per subscription' {
        $script:R.Totals['aaaaaaaa-0000-0000-0000-000000000001'].Rg | Should -Be 3
        $script:R.Totals['aaaaaaaa-0000-0000-0000-000000000001'].Vm | Should -Be 2
        $script:R.Totals['bbbbbbbb-0000-0000-0000-000000000002'].Storage | Should -Be 0
    }
    It 'keeps stats in subscription order' {
        $script:R.SubStats.Name | Should -Be @('Contoso Development', 'Contoso Production')
    }
    It 'renders without touching Azure' {
        InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) $null = ConvertTo-AhcHtml -Results $R }
        Should -Invoke Get-AzVM -ModuleName AzHealthCheck -Scope Describe -Times 2 -Exactly
    }
}
