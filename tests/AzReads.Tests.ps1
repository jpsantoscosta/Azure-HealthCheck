# Key Vault, Key Vault object expiry and App Service public access, read from the properties the
# real Az cmdlets return (see tests/AzShapes.Tests.ps1 for the shapes).
Describe 'Key Vault protection flags' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'
    }

    Context 'Every vault can be read' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'reads the flags from each vault, not from the vault list' {
            $prod = @($script:R.Rows.Kv | Where-Object VaultName -eq 'kv-prod-app')
            $prod[0].PurgeProtection | Should -BeTrue
            $prod[0].SoftDelete | Should -BeTrue
            $legacy = @($script:R.Rows.Kv | Where-Object VaultName -eq 'kv-legacy')
            $legacy[0].PurgeProtection | Should -BeFalse
            Should -Invoke Get-AzKeyVault -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { $VaultName -eq 'kv-prod-app' -and $ResourceGroupName -eq 'rg-prod-app' }
            Should -Invoke Get-AzKeyVault -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { $VaultName -eq 'kv-legacy' -and $ResourceGroupName -eq 'rg-prod-data' }
        }
        It 'counts both vaults as evaluated for SEC-001' {
            $script:R.Evaluated['SEC-001'] | Should -Be 2
        }
    }

    Context 'One vault cannot be read' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant Base, KvDetailDenied
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
            $script:E = InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) ConvertTo-AhcEvidence -Results $R -Catalog (Get-AhcCatalog) }
        }
        It 'records SEC-001 not assessed with the vault name as scope' {
            $na = @($script:R.NotAssessed | Where-Object { 'SEC-001' -in $_.CheckIds })
            $na.Count | Should -Be 1
            $na[0].Scope | Should -Be 'kv-legacy'
            $na[0].SubscriptionId | Should -Be $script:SubA
            $na[0].CheckIds | Should -Be @('SEC-001')
            $na[0].Reason | Should -Match 'Forbidden'
        }
        It 'shows the flags as Unknown and never reports the vault as unprotected' {
            $legacy = @($script:R.Rows.Kv | Where-Object VaultName -eq 'kv-legacy')
            $legacy[0].PurgeProtection | Should -Be 'Unknown'
            $legacy[0].SoftDelete | Should -Be 'Unknown'
            $c = $script:E.checks | Where-Object { $_.id -eq 'SEC-001' }
            @($c.rows).Count | Should -Be 0
            $c.status | Should -Be 'NotAssessed'
            $c.counts.evaluated | Should -Be 1
        }
        It 'still reads the objects in that vault for SEC-002' {
            Should -Invoke Get-AzKeyVaultSecret -ModuleName AzHealthCheck -Scope Context -ParameterFilter { $VaultName -eq 'kv-legacy' }
        }
    }
}

Describe 'Key Vault object expiry' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
    }

    It 'reads the top-level Expires of the list items' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $rows = $r.Rows.KvExpiry.ToArray()
        $rows.Count | Should -Be 1
        $rows[0].Name | Should -Be 'sql-conn'
        $rows[0].ExpiresOn | Should -Be '2027-01-16 00:00:00Z'
        $rows[0].DaysToExpiry | Should -Be 30
    }
    It 'falls back to Attributes.Expires on older object shapes' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Get-AzKeyVaultKey {
            if ($VaultName -eq 'kv-prod-app') {
                [pscustomobject]@{ Name = 'old-key'; Id = 'https://kv-prod-app.vault.azure.net/keys/old-key'; Attributes = [pscustomobject]@{ Expires = [datetime]::new(2027, 2, 1, 0, 0, 0, [System.DateTimeKind]::Utc) } }
            }
        } -ModuleName AzHealthCheck
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $key = @($r.Rows.KvExpiry | Where-Object Name -eq 'old-key')
        $key.Count | Should -Be 1
        $key[0].ObjectType | Should -Be 'Key'
        $key[0].ExpiresOn | Should -Be '2027-02-01 00:00:00Z'
    }

    Context 'Get-AhcExpiryUtc' {
        It 'returns <Expected> for <Case>' -ForEach @(
            @{ Case = 'a UTC date';                    Item = [pscustomobject]@{ Expires = [datetime]::new(2027, 1, 16, 0, 0, 0, [System.DateTimeKind]::Utc) };         Expected = '2027-01-16T00:00:00Z' }
            @{ Case = 'a date with no kind, as UTC';   Item = [pscustomobject]@{ Expires = [datetime]::new(2027, 1, 16, 0, 0, 0) };                                     Expected = '2027-01-16T00:00:00Z' }
            @{ Case = 'a DateTimeOffset';              Item = [pscustomobject]@{ Expires = [System.DateTimeOffset]::new(2027, 1, 16, 2, 0, 0, [TimeSpan]::FromHours(2)) }; Expected = '2027-01-16T00:00:00Z' }
            @{ Case = 'the Attributes fallback';       Item = [pscustomobject]@{ Attributes = [pscustomobject]@{ Expires = [datetime]::new(2027, 3, 1, 6, 0, 0, [System.DateTimeKind]::Utc) } }; Expected = '2027-03-01T06:00:00Z' }
            @{ Case = 'no expiry';                     Item = [pscustomobject]@{ Expires = $null };                                                                      Expected = $null }
        ) {
            $got = InModuleScope AzHealthCheck -Parameters @{ Item = $Item } { param($Item) Get-AhcExpiryUtc -Item $Item }
            if ($null -eq $Expected) { $got | Should -BeNullOrEmpty }
            else {
                $got.Kind | Should -Be ([System.DateTimeKind]::Utc)
                $got.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) | Should -Be $Expected
            }
        }
        It 'converts a local time to UTC' {
            $local = [datetime]::new(2027, 1, 16, 12, 0, 0, [System.DateTimeKind]::Local)
            $got = InModuleScope AzHealthCheck -Parameters @{ L = $local } { param($L) Get-AhcExpiryUtc -Item ([pscustomobject]@{ Expires = $L }) }
            $got | Should -Be $local.ToUniversalTime()
            $got.Kind | Should -Be ([System.DateTimeKind]::Utc)
        }
    }
}

Describe 'App Service public network access' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'
        function script:New-SiteResource([object]$Access) {
            [pscustomobject]@{
                Name = 'app-prod-web'; ResourceGroupName = 'rg-prod-app'; Location = 'uksouth'; ResourceType = 'Microsoft.Web/sites'
                ResourceId = "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Web/sites/app-prod-web"
                Properties = [pscustomobject]@{ publicNetworkAccess = $Access }
            }
        }
    }

    It 'reads the site resource and lists an unset value as Enabled (default)' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $rows = $r.Rows.PublicAppService.ToArray()
        $rows.Count | Should -Be 1
        $rows[0].PublicNetworkAccess | Should -Be 'Enabled (default)'
        $r.Evaluated['SEC-004'] | Should -Be 1
        Should -Invoke Get-AzResource -ModuleName AzHealthCheck -Times 1 -Exactly -ParameterFilter { $ResourceType -eq 'Microsoft.Web/sites' -and $ExpandProperties }
    }
    It 'does not list an app whose site resource says Disabled' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $global:AhcTestSite = New-SiteResource 'Disabled'
        Mock Get-AzResource { if ($ResourceType -eq 'Microsoft.Web/sites') { $global:AhcTestSite } } -ModuleName AzHealthCheck
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $r.Rows.PublicAppService.ToArray().Count | Should -Be 0
        $r.Evaluated['SEC-004'] | Should -Be 1
    }
    It 'lists an app whose site resource says Enabled with that value' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $global:AhcTestSite = New-SiteResource 'Enabled'
        Mock Get-AzResource { if ($ResourceType -eq 'Microsoft.Web/sites') { $global:AhcTestSite } } -ModuleName AzHealthCheck
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $r.Rows.PublicAppService.ToArray()[0].PublicNetworkAccess | Should -Be 'Enabled'
    }
    It 'records SEC-004 not assessed for the subscription and lists no app when the site read fails' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant Base, SiteAccessDenied
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $na = @($r.NotAssessed | Where-Object { 'SEC-004' -in $_.CheckIds })
        $na.Count | Should -Be 1
        $na[0].SubscriptionId | Should -Be $script:SubA
        $na[0].Scope | Should -Be 'Microsoft.Web/sites'
        $r.Rows.PublicAppService.ToArray().Count | Should -Be 0
        $r.Evaluated.ContainsKey('SEC-004') | Should -BeFalse
    }
    It 'records SEC-004 not assessed for an app with no site resource, and lists nothing for it' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Get-AzResource { } -ModuleName AzHealthCheck -ParameterFilter { $ResourceType -eq 'Microsoft.Web/sites' }
        $r = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        $na = @($r.NotAssessed | Where-Object { 'SEC-004' -in $_.CheckIds })
        $na.Count | Should -Be 1
        $na[0].Scope | Should -Be 'app-prod-web'
        $r.Rows.PublicAppService.ToArray().Count | Should -Be 0
    }
    AfterAll { Remove-Variable -Name AhcTestSite -Scope Global -ErrorAction SilentlyContinue }
}
