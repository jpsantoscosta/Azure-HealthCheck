Describe 'Checks that could not be assessed' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'
    }

    Context 'A read that fails after returning some objects' {
        It 'returns nothing and records the read, so a partial list is never used' {
            $out = InModuleScope AzHealthCheck {
                $r = @{ NotAssessed = New-Object 'System.Collections.Generic.List[object]' }
                $o = @(Invoke-AhcRead -Results $r -CheckIds @('CMP-003') -SubscriptionId 'sub-1' -Scope 'virtualMachines' -ScriptBlock {
                    'vm-page-1'
                    throw 'Second page failed'
                })
                [pscustomobject]@{ Out = $o; NotAssessed = $r.NotAssessed.ToArray() }
            }
            @($out.Out).Count | Should -Be 0
            @($out.NotAssessed).Count | Should -Be 1
            $out.NotAssessed[0].Reason | Should -Be 'Second page failed'
        }
    }

    Context 'No read errors' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records nothing and renders no section' {
            $script:R.NotAssessed.Count | Should -Be 0
            $html = InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) ConvertTo-AhcHtml -Results $R }
            $html | Should -Not -Match 'Checks not fully assessed'
        }
    }

    Context 'LockReadDenied' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant Base, LockReadDenied
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records GOV-002 as not assessed for A only' {
            $na = @($script:R.NotAssessed | Where-Object { 'GOV-002' -in $_.CheckIds })
            $na.Count | Should -Be 1
            $na[0].SubscriptionId | Should -Be $script:SubA
            $na[0].Scope | Should -Be 'locks'
            $na[0].Reason | Should -Match 'AuthorizationFailed'
        }
        It 'reports no unlocked RGs for A, and still reports B' {
            @($script:R.Rows.Gov | Where-Object SubscriptionId -like 'aaaaaaaa*').Count | Should -Be 0
            @($script:R.Rows.Gov | Where-Object SubscriptionId -like 'bbbbbbbb*').Count | Should -Be 1
        }
        It 'still collects the tagging gaps for A' {
            @($script:R.Rows.TaggingGap | Where-Object SubscriptionId -like 'aaaaaaaa*').Count | Should -BeGreaterThan 0
        }
    }

    Context 'SecretsDenied' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant Base, SecretsDenied
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records kv-prod-app/secrets and lists no secret rows' {
            ($script:R.NotAssessed | Where-Object Scope -eq 'kv-prod-app/secrets').CheckIds | Should -Be @('SEC-002')
            @($script:R.Rows.KvExpiry | Where-Object ObjectType -eq 'Secret').Count | Should -Be 0
        }
    }

    Context 'VmReadDenied' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant Base, VmReadDenied
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'marks the VM-fed checks not assessed for A and keeps the rest of A' {
            ($script:R.NotAssessed | Where-Object Scope -eq 'virtualMachines').CheckIds |
                Should -Be @('GOV-003', 'CMP-003', 'CMP-004', 'CMP-005', 'BCR-001')
            @($script:R.Rows.Storage | Where-Object SubscriptionId -like 'aaaaaaaa*').Count | Should -Be 3
            $script:R.Rows.Vm.Count | Should -Be 0
        }
        It 'shows the not-assessed section in the HTML with the subscription name' {
            $html = InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) ConvertTo-AhcHtml -Results $R }
            $html | Should -Match 'Checks not fully assessed'
            $html | Should -Match "id='not-assessed'"
            $html | Should -Match 'GOV-003, CMP-003, CMP-004, CMP-005, BCR-001'
        }
    }

    Context 'Backup items unreadable for one vault' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Get-AzRecoveryServicesBackupItem {
                throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.RecoveryServices/vaults/backupFabrics/protectedItems/read'
            } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records the vault and reports no unprotected VMs for A' {
            $na = @($script:R.NotAssessed | Where-Object Scope -eq 'rsv-prod')
            $na.Count | Should -Be 1
            $na[0].CheckIds | Should -Be @('BCR-001')
            $na[0].SubscriptionId | Should -Be $script:SubA
            @($script:R.Rows.Vm | Where-Object SubscriptionId -eq $script:SubA).Count | Should -Be 0
        }
        It 'keeps the other VM rows for A' {
            $script:R.Totals[$script:SubA].Vm | Should -Be 2
        }
    }

    Context 'Blob service read fails for one storage account' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Get-AzStorageBlobServiceProperty {
                if ($AccountName -eq 'stprodapp01') { throw 'AuthorizationFailed: no blob service read permission' }
                [pscustomobject]@{ DeleteRetentionPolicy = [pscustomobject]@{ Enabled = $true } }
            } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'reports soft delete as Unknown even though the file read succeeded' {
            $row = @($script:R.Rows.Storage | Where-Object StorageAccountName -eq 'stprodapp01')
            $row.Count | Should -Be 1
            $row[0].SoftDeleteEnabled | Should -Be 'Unknown'
        }
        It 'records STG-004 with the account name as scope' {
            $na = @($script:R.NotAssessed | Where-Object Scope -eq 'stprodapp01')
            $na.Count | Should -Be 1
            $na[0].CheckIds | Should -Be @('STG-004')
        }
    }

    Context 'Blob-only storage account kind' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Get-AzStorageAccount {
                [pscustomobject]@{
                    StorageAccountName = 'stblobonly01'; ResourceGroupName = 'rg-x'; Location = 'uksouth'; Kind = 'BlobStorage'
                    Sku = [pscustomobject]@{ Name = 'Standard_LRS' }; MinimumTlsVersion = 'TLS1_2'
                    AllowBlobPublicAccess = $false; NetworkRuleSet = [pscustomobject]@{ DefaultAction = 'Deny' }
                }
            } -ModuleName AzHealthCheck
            Mock Get-AzStorageBlobServiceProperty {
                [pscustomobject]@{ DeleteRetentionPolicy = [pscustomobject]@{ Enabled = $true } }
            } -ModuleName AzHealthCheck
            Mock Get-AzStorageFileServiceProperty { throw 'NotSupported: no file service on a BlobStorage account' } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'uses the blob read, records nothing and never calls the file read' {
            $row = @($script:R.Rows.Storage | Where-Object StorageAccountName -eq 'stblobonly01')
            $row[0].SoftDeleteEnabled | Should -Be 'Enabled'
            @($script:R.NotAssessed | Where-Object { 'STG-004' -in $_.CheckIds }).Count | Should -Be 0
            Should -Invoke Get-AzStorageFileServiceProperty -ModuleName AzHealthCheck -Times 0 -Exactly
        }
    }

    Context 'Metric read fails for one VM' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Get-AzMetric { throw 'Forbidden: no metrics read permission' } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records CMP-005 with the VM name as scope' {
            $na = @($script:R.NotAssessed | Where-Object { 'CMP-005' -in $_.CheckIds -and $_.Scope -ne 'virtualMachines' })
            $na.Count | Should -BeGreaterThan 0
            $na[0].Scope | Should -Not -Match '/'
            $na[0].Reason | Should -Match 'Forbidden'
        }
    }
}

Describe 'Invoke-AhcRead' {
    BeforeAll {
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
    }
    It 'returns the output and records nothing on success' {
        InModuleScope AzHealthCheck {
            $r = @{ NotAssessed = New-Object 'System.Collections.Generic.List[object]' }
            $out = Invoke-AhcRead -Results $r -CheckIds 'X-1' -SubscriptionId 's' -Scope 'sc' -ScriptBlock { 1, 2 }
            @($out).Count | Should -Be 2
            $r.NotAssessed.Count | Should -Be 0
        }
    }
    It 'records the first line of the message, cut to 300 characters, and returns null' {
        InModuleScope AzHealthCheck {
            $r = @{ NotAssessed = New-Object 'System.Collections.Generic.List[object]' }
            $long = ('x' * 400) + "`nsecond line"
            $out = Invoke-AhcRead -Results $r -CheckIds 'X-1', 'X-2' -SubscriptionId 's' -Scope 'sc' -ScriptBlock { throw $long }
            $out | Should -BeNullOrEmpty
            $r.NotAssessed.Count | Should -Be 1
            $r.NotAssessed[0].Reason.Length | Should -Be 300
            $r.NotAssessed[0].CheckIds | Should -Be @('X-1', 'X-2')
            $r.NotAssessed[0].Scope | Should -Be 'sc'
            $r.NotAssessed[0].SubscriptionId | Should -Be 's'
        }
    }
    It 'records the first line with text when the message starts with blank lines' {
        InModuleScope AzHealthCheck {
            $r = @{ NotAssessed = New-Object 'System.Collections.Generic.List[object]' }
            Invoke-AhcRead -Results $r -CheckIds 'X-1' -SubscriptionId 's' -Scope 'sc' -ScriptBlock { throw "`r`n   `nForbidden: no access`nStatusCode: 403" } | Out-Null
            $r.NotAssessed[0].Reason | Should -Be 'Forbidden: no access'
        }
    }
}
