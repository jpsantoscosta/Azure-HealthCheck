# NET-001, NET-002, STG-005 and CMP-002 report only what Azure leaves exposed or unused: subnets that
# support a network security group, NICs with no group at either level, storage accounts that accept
# traffic from all networks, and public IP addresses that nothing uses.
Describe 'Network, storage and public IP exposure' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'
        function script:Get-Run {
            param([string[]]$Variant = @('Base'))
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant $Variant
            InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
    }

    Context 'Base tenant' {
        BeforeAll {
            $script:R = Get-Run
            $script:E = InModuleScope AzHealthCheck -Parameters @{ R = $script:R } { param($R) ConvertTo-AhcEvidence -Results $R -Catalog (Get-AhcCatalog) }
            function script:Get-Check { param($Id) $script:E.checks | Where-Object { $_.id -eq $Id } }
        }
        It 'skips the subnets that do not support a network security group' {
            $names = @($script:R.Rows.NsgSubnetsMissing.ToArray() | ForEach-Object { $_.SubnetName })
            $names | Should -Be @('snet-legacy')
            $script:R.Evaluated['NET-001'] | Should -Be 2
        }
        It 'lists a NIC only when neither it nor its subnet has a network security group' {
            $names = @($script:R.Rows.NsgNicsMissing.ToArray() | ForEach-Object { $_.NicName })
            $names | Should -Be @('nic-legacy01')
        }
        It 'skips private endpoint NICs and evaluates the others' {
            $script:R.Evaluated['NET-002'] | Should -Be 3
            @($script:R.NotAssessed | Where-Object { 'NET-002' -in $_.CheckIds }).Count | Should -Be 0
        }
        It 'keeps the real public network access value and the firewall default action on storage rows' {
            $rows = $script:R.Rows.Storage.ToArray()
            ($rows | Where-Object StorageAccountName -eq 'stprodapp01').PublicNetworkAccess | Should -Be 'Enabled'
            ($rows | Where-Object StorageAccountName -eq 'stprodapp01').DefaultAction | Should -Be 'Deny'
            ($rows | Where-Object StorageAccountName -eq 'stlegacy01').PublicNetworkAccess | Should -Be 'Enabled (default)'
            ($rows | Where-Object StorageAccountName -eq 'stprivate01').PublicNetworkAccess | Should -Be 'Disabled'
            ($rows | Where-Object StorageAccountName -eq 'stprivate01').DefaultAction | Should -Be 'Allow'
        }
        It 'reports a storage account as open only when public access is on and the firewall allows all' {
            $c = Get-Check 'STG-005'
            @($c.rows | ForEach-Object { $_.values.StorageAccountName }) | Should -Be @('stlegacy01')
            $c.rows[0].values.PublicNetworkAccess | Should -Be 'Enabled (default)'
            $c.rows[0].values.DefaultAction | Should -Be 'Allow'
            $c.counts.evaluated | Should -Be 3
        }
        It 'counts a public IP address used by a NAT gateway as attached' {
            $names = @($script:R.Rows.Pip.ToArray() | ForEach-Object { $_.PublicIpName })
            $names | Should -Be @('pip-orphan01')
            $script:R.Evaluated['CMP-002'] | Should -Be 3
            Should -Invoke Get-AzNatGateway -ModuleName AzHealthCheck -Scope Context -Times 1 -Exactly -ParameterFilter { -not $ResourceGroupName }
        }
    }

    Context 'NAT gateway read denied in Contoso Production' {
        BeforeAll { $script:R = Get-Run -Variant Base, NatReadDenied }
        It 'records CMP-002 not assessed for the subscription and lists no public IP there' {
            $na = @($script:R.NotAssessed | Where-Object { 'CMP-002' -in $_.CheckIds })
            $na.Count | Should -Be 1
            $na[0].SubscriptionId | Should -Be $script:SubA
            $na[0].Scope | Should -Be 'natGateways'
            @($script:R.Rows.Pip.ToArray() | Where-Object SubscriptionId -eq $script:SubA).Count | Should -Be 0
            $script:R.Evaluated.ContainsKey('CMP-002') | Should -BeFalse
        }
    }

    Context 'Virtual network read denied in Contoso Production' {
        BeforeAll { $script:R = Get-Run -Variant Base, VNetReadDenied }
        It 'records NET-001 and NET-002 not assessed for the virtual networks' {
            $na = @($script:R.NotAssessed | Where-Object { $_.Scope -eq 'virtualNetworks' })
            $na.Count | Should -Be 1
            $na[0].CheckIds | Should -Be @('NET-001', 'NET-002')
        }
        It 'lists no NIC whose subnet could not be read, and evaluates only the NIC with its own group' {
            $script:R.Rows.NsgNicsMissing.Count | Should -Be 0
            $script:R.Evaluated['NET-002'] | Should -Be 1
        }
    }

    Context 'A NIC whose subnet was not returned' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            Mock Get-AzNetworkInterface {
                if ($global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
                    [pscustomobject]@{
                        Name = 'nic-elsewhere'; ResourceGroupName = 'rg-prod-app'; Location = 'uksouth'; NetworkSecurityGroup = $null; PrivateEndpoint = $null
                        Id = '/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-prod-app/providers/Microsoft.Network/networkInterfaces/nic-elsewhere'
                        IpConfigurations = @([pscustomobject]@{ Name = 'ipconfig1'; Subnet = [pscustomobject]@{ Id = '/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-other/providers/Microsoft.Network/virtualNetworks/vnet-other/subnets/snet-x' } })
                    }
                }
            } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'records NET-002 not assessed for that NIC and does not list it' {
            $na = @($script:R.NotAssessed | Where-Object { 'NET-002' -in $_.CheckIds })
            $na.Count | Should -Be 1
            $na[0].Scope | Should -Be 'nic-elsewhere'
            $script:R.Rows.NsgNicsMissing.Count | Should -Be 0
            $script:R.Evaluated.ContainsKey('NET-002') | Should -BeFalse
        }
    }
}
