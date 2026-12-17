Describe 'Client criteria file' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:Repo = Join-Path $PSScriptRoot '..'

        function script:Invoke-WithCriteria {
            param([string]$Json, [hashtable]$Extra = @{})
            $file = Join-Path $TestDrive ('criteria-' + [guid]::NewGuid().ToString('N') + '.json')
            [System.IO.File]::WriteAllText($file, $Json, (New-Object System.Text.UTF8Encoding $false))
            $out = Join-Path $TestDrive ('out-' + [guid]::NewGuid().ToString('N'))
            $r = Invoke-AzHealthCheck -CriteriaPath $file -OutputPath $out @Extra
            [System.IO.File]::ReadAllText($r.EvidencePath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        }
        function script:Get-Check { param($E, $Id) $E.checks | Where-Object id -eq $Id }
    }

    It 'limits GOV-002 by resource group pattern' {
        $E = Invoke-WithCriteria '{"production":{"resourceGroupPatterns":["rg-prod-*"]}}'
        $c = Get-Check $E 'GOV-002'
        $c.counts.evaluated | Should -Be 2
        @($c.rows).Count | Should -Be 1
        $c.rows[0].values.ResourceGroup | Should -Be 'rg-prod-data'
    }
    It 'limits GOV-002 by subscription name' {
        $E = Invoke-WithCriteria '{"production":{"subscriptions":["Contoso Production"]}}'
        $c = Get-Check $E 'GOV-002'
        $c.counts.evaluated | Should -Be 3
        @($c.rows).Count | Should -Be 2
    }
    It 'limits GOV-002 by tag, ignoring case' {
        $E = Invoke-WithCriteria '{"production":{"tag":{"name":"environment","value":"PRODUCTION"}}}'
        $c = Get-Check $E 'GOV-002'
        $c.counts.evaluated | Should -Be 2
        @($c.rows).Count | Should -Be 1
    }
    It 'uses requiredTags from the file' {
        $E = Invoke-WithCriteria '{"requiredTags":["Owner"]}'
        @((Get-Check $E 'GOV-003').rows).Count | Should -Be 4
    }
    It 'lets an explicit parameter win over the file' {
        $E = Invoke-WithCriteria '{"requiredTags":["Owner"]}' @{ RequiredTags = 'Environment' }
        @((Get-Check $E 'GOV-003').rows).Count | Should -Be 2
    }
    It 'uses cpuHighThresholdPercent from the file' {
        $E = Invoke-WithCriteria '{"cpuHighThresholdPercent":95}'
        (Get-Check $E 'CMP-005').status | Should -Be 'Pass'
    }
    It 'keeps the criteria depth in the evidence' {
        $E = Invoke-WithCriteria '{"production":{"tag":{"name":"Environment","value":"Production"}}}'
        $E.run.criteria.production.tag.value | Should -Be 'Production'
    }
    It 'rejects <Name>' -ForEach @(
        @{ Name = 'a string where an array is required'; Json = '{"requiredTags":"Owner"}' }
        @{ Name = 'an unknown top-level property'; Json = '{"unknown":1}' }
        @{ Name = 'an unknown nested property'; Json = '{"production":{"tag":{"name":"a","value":"b","x":1}}}' }
        @{ Name = 'a non-string array element'; Json = '{"requiredTags":["Owner",1]}' }
        @{ Name = 'a fractional threshold'; Json = '{"cpuHighThresholdPercent":95.5}' }
        @{ Name = 'a threshold above 100'; Json = '{"cpuHighThresholdPercent":101}' }
        @{ Name = 'a threshold of 0'; Json = '{"cpuHighThresholdPercent":0}' }
        @{ Name = 'a negative top N'; Json = '{"cpuTopNPerSubscription":-1}' }
        @{ Name = 'a string threshold'; Json = '{"cpuHighThresholdPercent":"80"}' }
        @{ Name = 'an empty production object'; Json = '{"production":{}}' }
        @{ Name = 'a tag without a value'; Json = '{"production":{"tag":{"name":"a"}}}' }
        @{ Name = 'a tag with an empty name'; Json = '{"production":{"tag":{"name":"","value":"b"}}}' }
        @{ Name = 'broken JSON'; Json = '{"requiredTags":' }
        @{ Name = 'a non-object root'; Json = '["a"]' }
    ) {
        { Invoke-WithCriteria $Json } | Should -Throw '*is not valid*'
    }
    It 'accepts the shipped example' {
        $E = Invoke-WithCriteria ([System.IO.File]::ReadAllText((Join-Path $script:Repo 'examples/criteria.example.json')))
        $E.run.criteria.cpuHighThresholdPercent | Should -Be 90
    }
    It 'throws for a missing file' {
        { Invoke-AzHealthCheck -CriteriaPath (Join-Path $TestDrive 'nope.json') -OutputPath (Join-Path $TestDrive 'o') } | Should -Throw '*was not found*'
    }
    It 'writes null criteria and keeps the golden HTML without a criteria file' {
        $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'plain')
        $E = [System.IO.File]::ReadAllText($r.EvidencePath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        $E.run.criteria | Should -BeNullOrEmpty
        Assert-AhcGoldenHtml -Actual (Get-Content $r.HtmlPath -Raw) -GoldenPath "$PSScriptRoot/golden/fictitious-tenant.html"
    }
    It 'matches the criteria schema with the example file' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
        $raw = [System.IO.File]::ReadAllText((Join-Path $script:Repo 'examples/criteria.example.json'))
        $raw | Test-Json -SchemaFile (Join-Path $script:Repo 'schemas/criteria.schema.json') | Should -BeTrue
    }
    It 'writes evidence with criteria that matches the evidence schema' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
        $file = Join-Path $TestDrive 'ex.json'
        Copy-Item (Join-Path $script:Repo 'examples/criteria.example.json') $file
        $r = Invoke-AzHealthCheck -CriteriaPath $file -OutputPath (Join-Path $TestDrive 'schema-out')
        [System.IO.File]::ReadAllText($r.EvidencePath) | Test-Json -SchemaFile (Join-Path $script:Repo 'schemas/evidence.schema.json') | Should -BeTrue
    }
    It 'rejects a bad file against the criteria schema' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
        '{"requiredTags":"Owner"}' | Test-Json -SchemaFile (Join-Path $script:Repo 'schemas/criteria.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }
}

Describe 'Production scope entries that match nothing' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
    }
    Context 'Some entries match and some do not' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Write-Warning { } -ModuleName AzHealthCheck
            $p = [pscustomobject]@{
                subscriptions         = @('contoso production', 'Contoso Missing', 'bbbbbbbb-0000-0000-0000-000000000002')
                resourceGroupPatterns = @('RG-PROD-*', 'rg-nothing-*')
                tag                   = [pscustomobject]@{ name = 'Environment'; value = 'Nowhere' }
            }
            InModuleScope AzHealthCheck -Parameters @{ P = $p } { param($P) Invoke-AhcCollection -Settings @{ Production = $P } | Out-Null }
        }
        It 'warns about the subscription that matched nothing' {
            Should -Invoke Write-Warning -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { $Message -like "*subscription 'Contoso Missing'*" }
        }
        It 'warns about the pattern that matched nothing' {
            Should -Invoke Write-Warning -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { $Message -like "*pattern 'rg-nothing-*'*" }
        }
        It 'warns about the tag that no resource group carries' {
            Should -Invoke Write-Warning -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { $Message -like "*tag 'Environment' = 'Nowhere'*" }
        }
        It 'does not warn about the entries that matched, whatever their case' {
            Should -Invoke Write-Warning -ModuleName AzHealthCheck -Scope Context -Times 3 -Exactly
        }
    }
    Context 'No production scope' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Write-Warning { } -ModuleName AzHealthCheck
            InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} | Out-Null }
        }
        It 'writes no warning' {
            Should -Invoke Write-Warning -ModuleName AzHealthCheck -Scope Context -Times 0 -Exactly
        }
    }
}

Describe 'Test-AhcProductionResourceGroup' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
    }
    It 'is true when Production is null' {
        InModuleScope AzHealthCheck {
            Test-AhcProductionResourceGroup -ResourceGroup ([pscustomobject]@{ ResourceGroupName = 'x'; Tags = $null }) -Subscription ([pscustomobject]@{ Id = '1'; Name = 'n' }) -Production $null | Should -BeTrue
        }
    }
    It 'is false when nothing matches' {
        InModuleScope AzHealthCheck {
            $p = [pscustomobject]@{ subscriptions = @('other'); resourceGroupPatterns = @('rg-prod-*') }
            Test-AhcProductionResourceGroup -ResourceGroup ([pscustomobject]@{ ResourceGroupName = 'rg-dev'; Tags = @{ a = 'b' } }) -Subscription ([pscustomobject]@{ Id = '1'; Name = 'n' }) -Production $p | Should -BeFalse
        }
    }
}
