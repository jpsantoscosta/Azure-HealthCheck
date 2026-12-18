# Fictitious tenant served through Pester mocks.
# ASCII only: non-ASCII characters are built with [char] codes.
# Data is stored in $global:AhcFixtureData (keyed by subscription id) so mock bodies, which run
# in the caller or module scope, can read it without helper functions.

$script:AhcSubA = 'aaaaaaaa-0000-0000-0000-000000000001'
$script:AhcSubB = 'bbbbbbbb-0000-0000-0000-000000000002'
$script:AhcSubC = 'cccccccc-0000-0000-0000-000000000003'

function New-AhcFixtureData {
    param([string[]]$Variant = @('Base'))

    $a = $script:AhcSubA
    $b = $script:AhcSubB
    $loc = 'uksouth'

    $rgId   = { param($s, $rg) "/subscriptions/$s/resourceGroups/$rg" }
    # Called as (sub, rg, 'Provider/type', name) or (sub, rg, 'Provider', 'type', name): the last form used to lose the name.
    $resId  = { param($s, $rg, $type, $name, $leaf) if ($leaf) { "/subscriptions/$s/resourceGroups/$rg/providers/$type/$name/$leaf" } else { "/subscriptions/$s/resourceGroups/$rg/providers/$type/$name" } }

    # Tag collections as Az returns them: a resource group's Tags is a .NET Hashtable and a VM's Tags
    # is a Dictionary[string,string]. Both compare keys with case, unlike a PowerShell @{} literal.
    $rgTags = { param([hashtable]$h) $t = New-Object System.Collections.Hashtable; foreach ($k in $h.Keys) { $t[$k] = $h[$k] }; , $t }
    $vmTags = { param([hashtable]$h) $t = New-Object 'System.Collections.Generic.Dictionary[string,string]'; foreach ($k in $h.Keys) { $t[$k] = $h[$k] }; , $t }

    # ---- Subscription A ----
    $vmAppId    = & $resId $a 'rg-prod-app'  'Microsoft.Compute' 'virtualMachines' 'vm-app01'
    $vmLegacyId = & $resId $a 'rg-prod-data' 'Microsoft.Compute' 'virtualMachines' 'vm-legacy01'

    $dataA = @{
        ResourceGroups = @(
            [pscustomobject]@{ ResourceGroupName = 'rg-prod-app';  Location = $loc; Tags = (& $rgTags @{ Environment = 'Production'; Owner = 'ops' }); ResourceId = (& $rgId $a 'rg-prod-app') }
            [pscustomobject]@{ ResourceGroupName = 'rg-prod-data'; Location = $loc; Tags = (& $rgTags @{ Environment = 'Production' });               ResourceId = (& $rgId $a 'rg-prod-data') }
            [pscustomobject]@{ ResourceGroupName = 'rg-shared';    Location = $loc; Tags = $null;                                         ResourceId = (& $rgId $a 'rg-shared') }
        )
        Locks = @(
            # Real Az shape: the level is under Properties and LockId equals ResourceId. There is no
            # top-level Level; the legacy script reads Properties.level first.
            [pscustomobject]@{
                Name = 'lock-delete'; ResourceGroupName = 'rg-prod-app'
                ResourceId = (& $resId $a 'rg-prod-app' 'Microsoft.Authorization/locks' 'lock-delete')
                LockId = (& $resId $a 'rg-prod-app' 'Microsoft.Authorization/locks' 'lock-delete')
                ResourceName = 'rg-prod-app'; ResourceType = 'Microsoft.Resources/resourceGroups'
                Properties = [pscustomobject]@{ level = 'CanNotDelete' }
            }
        )
        Vms = @(
            [pscustomobject]@{
                Name = 'vm-app01'; ResourceGroupName = 'rg-prod-app'; Location = $loc; Id = $vmAppId
                PowerState = 'VM running'; Tags = (& $vmTags @{ Environment = 'Production'; Owner = 'ops' })
                StorageProfile = [pscustomobject]@{
                    OSDisk    = [pscustomobject]@{ ManagedDisk = [pscustomobject]@{ StorageAccountType = 'Premium_LRS' }; Vhd = $null }
                    DataDisks = @()
                }
            }
            [pscustomobject]@{
                Name = 'vm-legacy01'; ResourceGroupName = 'rg-prod-data'; Location = $loc; Id = $vmLegacyId
                PowerState = 'VM stopped'; Tags = $null
                StorageProfile = [pscustomobject]@{
                    OSDisk    = [pscustomobject]@{ ManagedDisk = [pscustomobject]@{ StorageAccountType = 'Standard_LRS' }; Vhd = $null }
                    DataDisks = @(
                        [pscustomobject]@{ Name = 'vm-legacy01-data0'; ManagedDisk = $null; Vhd = [pscustomobject]@{ Uri = 'https://stlegacy01.blob.core.windows.net/vhds/vm-legacy01-data0.vhd' } }
                    )
                }
            }
        )
        CpuAverages = @{
            $vmAppId    = 90.0
            $vmLegacyId = 10.0
        }
        Vaults = @(
            [pscustomobject]@{ Name = 'rsv-prod'; ResourceGroupName = 'rg-prod-data'; Location = $loc; ID = (& $resId $a 'rg-prod-data' 'Microsoft.RecoveryServices' 'vaults' 'rsv-prod') }
        )
        BackupItems = @(
            [pscustomobject]@{
                Name = 'iaasvmcontainerv2;rg-prod-app;vm-app01;vm-app01'
                Id = ((& $resId $a 'rg-prod-data' 'Microsoft.RecoveryServices' 'vaults' 'rsv-prod') + '/backupFabrics/Azure/protectionContainers/iaasvmcontainerv2;rg-prod-app;vm-app01/protectedItems/vm;iaasvmcontainerv2;rg-prod-app;vm-app01')
                Properties = [pscustomobject]@{ FriendlyName = 'vm-app01' }
            }
        )
        Disks = @(
            [pscustomobject]@{ Name = 'vm-app01-os';    ResourceGroupName = 'rg-prod-app';  Location = $loc; ManagedBy = $vmAppId;    Sku = [pscustomobject]@{ Name = 'Premium_LRS' };  DiskSizeGB = 128; Id = (& $resId $a 'rg-prod-app'  'Microsoft.Compute' 'disks' 'vm-app01-os') }
            [pscustomobject]@{ Name = 'vm-legacy01-os'; ResourceGroupName = 'rg-prod-data'; Location = $loc; ManagedBy = $vmLegacyId; Sku = [pscustomobject]@{ Name = 'Standard_LRS' }; DiskSizeGB = 128; Id = (& $resId $a 'rg-prod-data' 'Microsoft.Compute' 'disks' 'vm-legacy01-os') }
            [pscustomobject]@{ Name = 'disk-orphan01';  ResourceGroupName = 'rg-prod-data'; Location = $loc; ManagedBy = $null;       Sku = [pscustomobject]@{ Name = 'Standard_LRS' }; DiskSizeGB = 128; Id = (& $resId $a 'rg-prod-data' 'Microsoft.Compute' 'disks' 'disk-orphan01') }
        )
        PublicIps = @(
            [pscustomobject]@{
                Name = 'pip-app01'; ResourceGroupName = 'rg-prod-app'; Location = $loc
                IpConfiguration = [pscustomobject]@{ Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'networkInterfaces' 'nic-app01') + '/ipConfigurations/ipconfig1') }
                PublicIpAllocationMethod = 'Static'; Sku = [pscustomobject]@{ Name = 'Standard' }; IpAddress = '20.0.0.9'
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'publicIPAddresses' 'pip-app01')
            }
            [pscustomobject]@{
                Name = 'pip-orphan01'; ResourceGroupName = 'rg-prod-data'; Location = $loc
                IpConfiguration = $null
                PublicIpAllocationMethod = 'Static'; Sku = [pscustomobject]@{ Name = 'Standard' }; IpAddress = '20.0.0.10'
                Id = (& $resId $a 'rg-prod-data' 'Microsoft.Network' 'publicIPAddresses' 'pip-orphan01')
            }
            # Used by a NAT gateway: Az gives it no IpConfiguration, and only the NAT gateway refers to it.
            [pscustomobject]@{
                Name = 'pip-natgw01'; ResourceGroupName = 'rg-prod-app'; Location = $loc
                IpConfiguration = $null
                PublicIpAllocationMethod = 'Static'; Sku = [pscustomobject]@{ Name = 'Standard' }; IpAddress = '20.0.0.11'
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'publicIPAddresses' 'pip-natgw01')
            }
        )
        # The reference is lower case on purpose: Azure does not guarantee the same casing of an ID everywhere.
        NatGateways = @(
            [pscustomobject]@{
                Name = 'natgw-prod'; ResourceGroupName = 'rg-prod-app'; Location = $loc
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'natGateways' 'natgw-prod')
                PublicIpAddresses   = @([pscustomobject]@{ Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'publicIPAddresses' 'pip-natgw01').ToLowerInvariant() })
                PublicIpAddressesV6 = @()
            }
        )
        StorageAccounts = @(
            [pscustomobject]@{
                StorageAccountName = 'stprodapp01'; ResourceGroupName = 'rg-prod-app'; Location = $loc; Kind = 'StorageV2'
                Sku = [pscustomobject]@{ Name = 'Standard_GRS' }; MinimumTlsVersion = 'TLS1_2'; AllowBlobPublicAccess = $false
                PublicNetworkAccess = 'Enabled'; NetworkRuleSet = [pscustomobject]@{ DefaultAction = 'Deny' }
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Storage' 'storageAccounts' 'stprodapp01')
            }
            [pscustomobject]@{
                StorageAccountName = 'stlegacy01'; ResourceGroupName = 'rg-prod-data'; Location = $loc; Kind = 'Storage'
                Sku = [pscustomobject]@{ Name = 'Standard_LRS' }; MinimumTlsVersion = 'TLS1_0'; AllowBlobPublicAccess = $true
                # An older account: Az returns no public network access value, which Azure treats as Enabled.
                PublicNetworkAccess = $null; NetworkRuleSet = [pscustomobject]@{ DefaultAction = 'Allow' }
                Id = (& $resId $a 'rg-prod-data' 'Microsoft.Storage' 'storageAccounts' 'stlegacy01')
            }
            # Public network access is off, so the firewall default action of Allow opens nothing.
            [pscustomobject]@{
                StorageAccountName = 'stprivate01'; ResourceGroupName = 'rg-prod-app'; Location = $loc; Kind = 'StorageV2'
                Sku = [pscustomobject]@{ Name = 'Standard_LRS' }; MinimumTlsVersion = 'TLS1_2'; AllowBlobPublicAccess = $false
                PublicNetworkAccess = 'Disabled'; NetworkRuleSet = [pscustomobject]@{ DefaultAction = 'Allow' }
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Storage' 'storageAccounts' 'stprivate01')
            }
        )
        SoftDelete = @{ stprodapp01 = $true; stlegacy01 = $false; stprivate01 = $true }
        # Real Az shape: the vault list returns identity items without the protection flags; the
        # flags come from Get-AzKeyVault -VaultName -ResourceGroupName (KvDetails).
        KeyVaults = @(
            [pscustomobject]@{ VaultName = 'kv-prod-app'; ResourceGroupName = 'rg-prod-app';  Location = $loc; ResourceId = (& $resId $a 'rg-prod-app'  'Microsoft.KeyVault' 'vaults' 'kv-prod-app') }
            [pscustomobject]@{ VaultName = 'kv-legacy';   ResourceGroupName = 'rg-prod-data'; Location = $loc; ResourceId = (& $resId $a 'rg-prod-data' 'Microsoft.KeyVault' 'vaults' 'kv-legacy') }
        )
        KvDetails = @{
            'kv-prod-app' = [pscustomobject]@{ VaultName = 'kv-prod-app'; ResourceGroupName = 'rg-prod-app';  Location = $loc; EnableSoftDelete = $true; EnablePurgeProtection = $true;  ResourceId = (& $resId $a 'rg-prod-app'  'Microsoft.KeyVault' 'vaults' 'kv-prod-app') }
            'kv-legacy'   = [pscustomobject]@{ VaultName = 'kv-legacy';   ResourceGroupName = 'rg-prod-data'; Location = $loc; EnableSoftDelete = $true; EnablePurgeProtection = $false; ResourceId = (& $resId $a 'rg-prod-data' 'Microsoft.KeyVault' 'vaults' 'kv-legacy') }
        }
        # Real Az shape: the list items carry the expiry date in a top-level Expires (UTC), with no Attributes.
        KvSecrets = @{
            'kv-prod-app' = @(
                [pscustomobject]@{ Name = 'sql-conn'; Id = 'https://kv-prod-app.vault.azure.net/secrets/sql-conn'; Expires = [datetime]::new(2027,1,16,0,0,0,[System.DateTimeKind]::Utc) }
            )
        }
        KvCerts = @{
            'kv-prod-app' = @(
                [pscustomobject]@{ Name = 'web-tls'; Id = 'https://kv-prod-app.vault.azure.net/certificates/web-tls'; Expires = [datetime]::new(2027,7,5,0,0,0,[System.DateTimeKind]::Utc) }
            )
        }
        KvKeys = @{
            'kv-prod-app' = @(
                [pscustomobject]@{ Name = 'cmk'; Id = 'https://kv-prod-app.vault.azure.net/keys/cmk'; Expires = $null }
            )
        }
        VNets = @(
            [pscustomobject]@{
                Name = 'vnet-prod'; ResourceGroupName = 'rg-prod-app'; Location = $loc
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod')
                Subnets = @(
                    [pscustomobject]@{ Name = 'snet-app';    Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-app');    NetworkSecurityGroup = [pscustomobject]@{ Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'networkSecurityGroups' 'nsg-app') } }
                    [pscustomobject]@{ Name = 'snet-legacy'; Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-legacy'); NetworkSecurityGroup = $null }
                    # Azure does not support a network security group on these subnets, so NET-001 skips them.
                    [pscustomobject]@{ Name = 'GatewaySubnet';       Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/GatewaySubnet');       NetworkSecurityGroup = $null }
                    [pscustomobject]@{ Name = 'AzureFirewallSubnet'; Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/AzureFirewallSubnet'); NetworkSecurityGroup = $null }
                )
            }
        )
        # Each NIC names its subnet in IpConfigurations[].Subnet.Id. NET-002 is a finding only when neither the
        # NIC nor its subnet has a network security group, and private endpoint NICs are skipped.
        Nics = @(
            [pscustomobject]@{ Name = 'nic-app01';    ResourceGroupName = 'rg-prod-app';  Location = $loc; Id = (& $resId $a 'rg-prod-app'  'Microsoft.Network' 'networkInterfaces' 'nic-app01');    NetworkSecurityGroup = [pscustomobject]@{ Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'networkSecurityGroups' 'nsg-app') }; PrivateEndpoint = $null
                IpConfigurations = @([pscustomobject]@{ Name = 'ipconfig1'; Subnet = [pscustomobject]@{ Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-app') } }) }
            [pscustomobject]@{ Name = 'nic-legacy01'; ResourceGroupName = 'rg-prod-data'; Location = $loc; Id = (& $resId $a 'rg-prod-data' 'Microsoft.Network' 'networkInterfaces' 'nic-legacy01'); NetworkSecurityGroup = $null; PrivateEndpoint = $null
                IpConfigurations = @([pscustomobject]@{ Name = 'ipconfig1'; Subnet = [pscustomobject]@{ Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-legacy') } }) }
            # No NSG of its own, but its subnet has one: not a finding.
            [pscustomobject]@{ Name = 'nic-app02';    ResourceGroupName = 'rg-prod-app';  Location = $loc; Id = (& $resId $a 'rg-prod-app'  'Microsoft.Network' 'networkInterfaces' 'nic-app02');    NetworkSecurityGroup = $null; PrivateEndpoint = $null
                IpConfigurations = @([pscustomobject]@{ Name = 'ipconfig1'; Subnet = [pscustomobject]@{ Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-app') } }) }
            # A private endpoint NIC in a subnet without an NSG: skipped.
            [pscustomobject]@{ Name = 'pe-kv-prod-app.nic'; ResourceGroupName = 'rg-prod-app'; Location = $loc; Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'networkInterfaces' 'pe-kv-prod-app.nic'); NetworkSecurityGroup = $null
                PrivateEndpoint = [pscustomobject]@{ Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'privateEndpoints' 'pe-kv-prod-app') }
                IpConfigurations = @([pscustomobject]@{ Name = 'privateEndpointIpConfig'; Subnet = [pscustomobject]@{ Id = ((& $resId $a 'rg-prod-app' 'Microsoft.Network' 'virtualNetworks' 'vnet-prod') + '/subnets/snet-legacy') } }) }
        )
        Nsgs = @(
            [pscustomobject]@{
                Name = 'nsg-app'; ResourceGroupName = 'rg-prod-app'; Location = $loc
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Network' 'networkSecurityGroups' 'nsg-app')
                SecurityRules = @(
                    # Real Az shape: SourceAddressPrefix and DestinationPortRange are lists that hold every prefix and port.
                    [pscustomobject]@{ Name = 'AllowRdpInternet'; Direction = 'Inbound'; Access = 'Allow'; SourceAddressPrefix = @('*');          DestinationPortRange = @('3389'); Priority = 100 }
                    [pscustomobject]@{ Name = 'AllowHttpsVnet';   Direction = 'Inbound'; Access = 'Allow'; SourceAddressPrefix = @('10.0.0.0/8'); DestinationPortRange = @('443');  Priority = 200 }
                )
            }
        )
        DiagSettings = @(
            [pscustomobject]@{
                Name = 'activity-to-law'; Id = "/subscriptions/$a/providers/microsoft.insights/diagnosticSettings/activity-to-law"
                WorkspaceId = (& $resId $a 'rg-prod-data' 'Microsoft.OperationalInsights' 'workspaces' 'law-prod')
                StorageAccountId = $null; EventHubAuthorizationRuleId = $null; MarketplacePartnerId = $null
            }
        )
        Resources = @{
            'Microsoft.Sql/servers' = @(
                [pscustomobject]@{
                    Name = 'sql-prod-01'; ResourceGroupName = 'rg-prod-data'; Location = $loc; ResourceType = 'Microsoft.Sql/servers'
                    ResourceId = (& $resId $a 'rg-prod-data' 'Microsoft.Sql' 'servers' 'sql-prod-01')
                    Properties = [pscustomobject]@{ publicNetworkAccess = 'Enabled' }
                }
            )
            # The site resource holds the app's public network access (properties.publicNetworkAccess);
            # Get-AzWebApp does not return it. The ID casing differs from the web app's on purpose: Azure
            # does not guarantee the same casing, so the collectors match IDs case-insensitively.
            'Microsoft.Web/sites' = @(
                [pscustomobject]@{
                    Name = 'app-prod-web'; ResourceGroupName = 'rg-prod-app'; Location = $loc; ResourceType = 'Microsoft.Web/sites'
                    ResourceId = (& $resId $a 'rg-prod-app' 'microsoft.web' 'sites' 'app-prod-web')
                    Properties = [pscustomobject]@{ publicNetworkAccess = $null }
                }
            )
        }
        PolicyAssignments = @(
            [pscustomobject]@{
                Name = 'allowed-locations'; DisplayName = 'Allowed locations'; Scope = "/subscriptions/$a"
                PolicyDefinitionId = '/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c'
                ResourceId = "/subscriptions/$a/providers/Microsoft.Authorization/policyAssignments/allowed-locations"
            }
        )
        Defender = @(
            [pscustomobject]@{ Name = 'VirtualMachines'; PricingTier = 'Standard'; Id = "/subscriptions/$a/providers/Microsoft.Security/pricings/VirtualMachines" }
            [pscustomobject]@{ Name = 'StorageAccounts'; PricingTier = 'Free'; Id = "/subscriptions/$a/providers/Microsoft.Security/pricings/StorageAccounts" }
        )
        WebApps = @(
            [pscustomobject]@{
                Name = 'app-prod-web'; ResourceGroup = 'rg-prod-app'; Location = $loc; Kind = 'app'
                Id = (& $resId $a 'rg-prod-app' 'Microsoft.Web' 'sites' 'app-prod-web')
            }
        )
        RoleAssignments = @(
            [pscustomobject]@{ RoleDefinitionName = 'Owner';       ObjectType = 'User';             ObjectId = '00000000-0000-0000-0000-0000000000a1'; DisplayName = 'Alice Admin'; Scope = "/subscriptions/$a"; RoleAssignmentId = "/subscriptions/$a/providers/Microsoft.Authorization/roleAssignments/10000000-0000-0000-0000-000000000001" }
            [pscustomobject]@{ RoleDefinitionName = 'Contributor'; ObjectType = 'ServicePrincipal'; ObjectId = '00000000-0000-0000-0000-0000000000b2'; DisplayName = 'deploy-sp';   Scope = "/subscriptions/$a"; RoleAssignmentId = "/subscriptions/$a/providers/Microsoft.Authorization/roleAssignments/10000000-0000-0000-0000-000000000002" }
            [pscustomobject]@{ RoleDefinitionName = 'Reader';      ObjectType = 'Group';            ObjectId = '00000000-0000-0000-0000-0000000000c3'; DisplayName = 'Auditors';    Scope = "/subscriptions/$a"; RoleAssignmentId = "/subscriptions/$a/providers/Microsoft.Authorization/roleAssignments/10000000-0000-0000-0000-000000000003" }
        )
    }

    # ---- Subscription B ----
    $devRgName = 'rg-dev-sandbox'
    $devEnv    = 'Dev'
    if ($Variant -contains 'SpecialChars') {
        $devRgName = 'rg-caf' + [char]0x00E9 + '-</script>'
        $devEnv    = 'Dev "quoted"'
    }
    $dataB = @{
        ResourceGroups = @(
            [pscustomobject]@{ ResourceGroupName = $devRgName; Location = $loc; Tags = (& $rgTags @{ Environment = $devEnv }); ResourceId = (& $rgId $b $devRgName) }
        )
        Locks             = @()
        Vms               = @()
        CpuAverages       = @{}
        Vaults            = @()
        BackupItems       = @()
        Disks             = @()
        PublicIps         = @()
        NatGateways       = @()
        StorageAccounts   = @()
        SoftDelete        = @{}
        KeyVaults         = @()
        KvDetails         = @{}
        KvSecrets         = @{}
        KvCerts           = @{}
        KvKeys            = @{}
        VNets             = @()
        Nics              = @()
        Nsgs              = @()
        DiagSettings      = @()
        Resources         = @{}
        PolicyAssignments = @()
        Defender          = @(
            [pscustomobject]@{ Name = 'VirtualMachines'; PricingTier = 'Free'; Id = "/subscriptions/$b/providers/Microsoft.Security/pricings/VirtualMachines" }
        )
        WebApps           = @()
        RoleAssignments   = @()
    }

    if ($Variant -contains 'SubscriptionResourceLock') {
        # A lock on a subscription-level resource (outside any resource group): it has no ResourceGroupName and
        # its ID is not a subscription scope lock ID.
        $pricingLockId = "/subscriptions/$a/providers/Microsoft.Security/pricings/VirtualMachines/providers/Microsoft.Authorization/locks/lk-pricing"
        $dataA.Locks = @($dataA.Locks) + [pscustomobject]@{
            Name = 'lk-pricing'; ResourceId = $pricingLockId; LockId = $pricingLockId
            ResourceType = 'Microsoft.Security/pricings'
            Properties = [pscustomobject]@{ level = 'CanNotDelete' }
        }
    }

    if ($Variant -contains 'UpperCaseComputeRg') {
        # Get-AzVM and Get-AzDisk return the resource group name in upper case, as seen on real Azure,
        # while Get-AzResourceGroup returns it as the group was created.
        foreach ($vm in @($dataA.Vms))    { $vm.ResourceGroupName   = $vm.ResourceGroupName.ToUpperInvariant() }
        foreach ($disk in @($dataA.Disks)) { $disk.ResourceGroupName = $disk.ResourceGroupName.ToUpperInvariant() }
    }

    $subscriptions = @(
        [pscustomobject]@{ Id = $a; Name = 'Contoso Production';  State = 'Enabled';  TenantId = '11111111-1111-1111-1111-111111111111' }
        [pscustomobject]@{ Id = $b; Name = 'Contoso Development'; State = 'Enabled';  TenantId = '11111111-1111-1111-1111-111111111111' }
        [pscustomobject]@{ Id = $script:AhcSubC; Name = 'Contoso Legacy'; State = 'Disabled'; TenantId = '11111111-1111-1111-1111-111111111111' }
    )
    if ($Variant -contains 'SingleSub') {
        $subscriptions = @($subscriptions | Where-Object { $_.Id -eq $b })
    }

    @{
        Variants      = $Variant
        Subscriptions = $subscriptions
        Context       = [pscustomobject]@{
            Tenant  = [pscustomobject]@{ Id = '11111111-1111-1111-1111-111111111111' }
            Account = [pscustomobject]@{ Id = 'consultant@contoso.example' }
        }
        BySub         = @{ $a = $dataA; $b = $dataB }
    }
}

function Register-AhcFictitiousTenant {
    [CmdletBinding()]
    param(
        [string]$ModuleName,
        [string[]]$Variant = @('Base')
    )

    $global:AhcFixtureData = New-AhcFixtureData -Variant $Variant
    $global:AhcFixtureSubscriptionId = $null

    # Mock splatting: add -ModuleName only when given.
    $m = @{}
    if ($ModuleName) { $m['ModuleName'] = $ModuleName }

    Mock Get-Date {
        $d = [datetime]::new(2026, 12, 17, 9, 0, 0, [System.DateTimeKind]::Utc)
        if ($Format) { $d.ToString($Format) } else { $d }
    } @m

    Mock Get-AzContext { $global:AhcFixtureData.Context } @m
    Mock Connect-AzAccount { throw 'Connect-AzAccount must not be called: the fixture supplies a context' } @m
    Mock Get-AzSubscription { $global:AhcFixtureData.Subscriptions } @m
    Mock Set-AzContext { $global:AhcFixtureSubscriptionId = $SubscriptionId } @m

    Mock Get-AzResourceGroup { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].ResourceGroups } @m
    Mock Get-AzResourceLock {
        if ($global:AhcFixtureData.Variants -contains 'LockReadDenied' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.Authorization/locks/read'
        }
        $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Locks
    } @m
    Mock Get-AzVM {
        if ($global:AhcFixtureData.Variants -contains 'VmReadDenied' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.Compute/virtualMachines/read'
        }
        $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Vms
    } @m
    Mock Get-AzRecoveryServicesVault {
        if ($global:AhcFixtureData.Variants -contains 'VaultReadDenied' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.RecoveryServices/vaults/read'
        }
        $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Vaults
    } @m
    Mock Get-AzRecoveryServicesBackupItem { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].BackupItems } @m
    Mock Get-AzMetric {
        $avg = $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].CpuAverages[$ResourceId]
        if ($null -ne $avg) {
            [pscustomobject]@{
                Id   = $ResourceId
                Data = @(1..168 | ForEach-Object { [pscustomobject]@{ Average = $avg } })
            }
        }
    } @m
    Mock Get-AzDisk { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Disks } @m
    Mock Get-AzPublicIpAddress { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].PublicIps } @m
    Mock Get-AzNatGateway {
        if ($global:AhcFixtureData.Variants -contains 'NatReadDenied' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.Network/natGateways/read'
        }
        $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].NatGateways
    } @m
    Mock Get-AzStorageAccount { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].StorageAccounts } @m
    Mock Get-AzStorageBlobServiceProperty {
        $on = $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].SoftDelete[$AccountName]
        [pscustomobject]@{ DeleteRetentionPolicy = [pscustomobject]@{ Enabled = [bool]$on } }
    } @m
    Mock Get-AzStorageFileServiceProperty {
        $on = $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].SoftDelete[$AccountName]
        [pscustomobject]@{ ShareDeleteRetentionPolicy = [pscustomobject]@{ Enabled = [bool]$on } }
    } @m
    Mock Get-AzKeyVault {
        $kvData = $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId]
        if ($VaultName) {
            if ($global:AhcFixtureData.Variants -contains 'KvDetailDenied' -and $VaultName -eq 'kv-legacy') {
                throw 'Forbidden: the client does not have authorization to perform action Microsoft.KeyVault/vaults/read on kv-legacy'
            }
            $kvData.KvDetails[$VaultName]
        }
        else { $kvData.KeyVaults }
    } @m
    Mock Get-AzKeyVaultSecret {
        if ($global:AhcFixtureData.Variants -contains 'SecretsDenied' -and $VaultName -eq 'kv-prod-app') {
            throw 'Forbidden: the user, group or application does not have secrets list permission on key vault kv-prod-app'
        }
        foreach ($o in @($global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].KvSecrets[$VaultName])) { if ($null -ne $o) { $o } }
    } @m
    Mock Get-AzKeyVaultCertificate { foreach ($o in @($global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].KvCerts[$VaultName])) { if ($null -ne $o) { $o } } } @m
    Mock Get-AzKeyVaultKey { foreach ($o in @($global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].KvKeys[$VaultName])) { if ($null -ne $o) { $o } } } @m
    Mock Get-AzVirtualNetwork {
        if ($global:AhcFixtureData.Variants -contains 'VNetReadDenied' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.Network/virtualNetworks/read'
        }
        $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].VNets
    } @m
    Mock Get-AzNetworkInterface { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Nics } @m
    Mock Get-AzNetworkSecurityGroup { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Nsgs } @m
    Mock Get-AzDiagnosticSetting { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].DiagSettings } @m
    Mock Get-AzResource {
        if ($global:AhcFixtureData.Variants -contains 'SiteAccessDenied' -and $ResourceType -eq 'Microsoft.Web/sites' -and $global:AhcFixtureSubscriptionId -like 'aaaaaaaa*') {
            throw 'AuthorizationFailed: the client does not have authorization to perform action Microsoft.Web/sites/read'
        }
        foreach ($o in @($global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Resources[$ResourceType])) { if ($null -ne $o) { $o } }
    } @m
    Mock Get-AzPolicyAssignment { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].PolicyAssignments } @m
    Mock Get-AzSecurityPricing { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].Defender } @m
    Mock Get-AzWebApp {
        if ($global:AhcFixtureData.Variants -notcontains 'NoWebApps') {
            $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].WebApps
        }
    } @m
    Mock Get-AzRoleAssignment { $global:AhcFixtureData.BySub[$global:AhcFixtureSubscriptionId].RoleAssignments } @m
}
