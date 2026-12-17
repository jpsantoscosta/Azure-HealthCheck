Describe 'AzHealthCheck module' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:Out = Join-Path $TestDrive 'out dir/new'
        $script:Result = Invoke-AzHealthCheck -OutputPath $script:Out
    }
    It 'writes HTML identical to the legacy golden' {
        Assert-AhcGoldenHtml -Actual (Get-Content $script:Result.HtmlPath -Raw) -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'creates a missing output folder with spaces in its path' {
        Split-Path $script:Result.HtmlPath | Should -Be (Resolve-Path $script:Out).Path
    }
    It 'names the file as the legacy script did' {
        Split-Path $script:Result.HtmlPath -Leaf | Should -Be 'Azure-HealthCheck_11111111-1111-1111-1111-111111111111_MULTI_20261217-090000.html'
    }
    It 'exports only Invoke-AzHealthCheck' {
        (Get-Command -Module AzHealthCheck).Name | Should -Be @('Invoke-AzHealthCheck')
    }
}

Describe 'AzHealthCheck module with a single subscription that has issues' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant SingleSub
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:Html = Get-Content (Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'single')).HtmlPath -Raw
    }
    It 'reports the one subscription as affected and none as healthy' {
        $script:Html | Should -Match "id='summary-subs-bad'>100<"
        $script:Html | Should -Match "id='summary-subs-good'>0<"
    }
}
