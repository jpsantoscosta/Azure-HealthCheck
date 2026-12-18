function Invoke-AhcNetworkCollector {
<#
.SYNOPSIS
    Collects subnets and NICs without an NSG, and inbound NSG rules that expose management ports to the internet.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name

# Azure does not support a network security group on these subnets, so NET-001 skips them.
$nsgUnsupportedSubnets = @('GatewaySubnet', 'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'RouteServerSubnet')

# NET-002 needs the subnets too: a NIC without its own group is covered by its subnet's group.
$naBefore = $Results.NotAssessed.Count
$vNets = @(Invoke-AhcRead -Results $Results -CheckIds @('NET-001', 'NET-002') -SubscriptionId $sid -Scope 'virtualNetworks' -ScriptBlock {
    Get-AzVirtualNetwork -ErrorAction Stop
})
$vnetReadOk = ($Results.NotAssessed.Count -eq $naBefore)

# Subnet ID (lower case) -> whether it has a network security group.
$subnetHasNsg = @{}
foreach ($vnet in $vNets) {
    foreach ($subnet in $vnet.Subnets) {
        if ($subnet.Id) { $subnetHasNsg[([string]$subnet.Id).ToLowerInvariant()] = [bool]$subnet.NetworkSecurityGroup }
        if ($subnet.Name -in $nsgUnsupportedSubnets) { continue }
        Add-AhcEvaluated -Results $Results -CheckId 'NET-001' -Count 1
        if (-not $subnet.NetworkSecurityGroup) {
            $Results.Rows.NsgSubnetsMissing.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $vnet.ResourceGroupName
                VNetName         = $vnet.Name
                SubnetName       = $subnet.Name
                ResourceId       = $subnet.Id
            })
        }
    }
}

$nics = @(Invoke-AhcRead -Results $Results -CheckIds @('NET-002') -SubscriptionId $sid -Scope 'networkInterfaces' -ScriptBlock {
    Get-AzNetworkInterface -ErrorAction Stop
})
foreach ($nic in $nics) {
    # A private endpoint NIC takes no network security group of its own, so it is skipped.
    if ($nic.PrivateEndpoint) { continue }
    if ($nic.NetworkSecurityGroup) {
        Add-AhcEvaluated -Results $Results -CheckId 'NET-002' -Count 1
        continue
    }

    # Without a group of its own, the NIC is a finding only when its subnet has none either. A NIC
    # whose subnet was not read is not evaluated; a failed virtual network read is already recorded.
    $nicSubnetIds = @($nic.IpConfigurations | ForEach-Object { if ($_ -and $_.Subnet -and $_.Subnet.Id) { ([string]$_.Subnet.Id).ToLowerInvariant() } } | Select-Object -Unique)
    $unknownSubnets = @($nicSubnetIds | Where-Object { -not $subnetHasNsg.ContainsKey($_) })
    if ($unknownSubnets.Count -gt 0) {
        if ($vnetReadOk) {
            Add-AhcNotAssessed -Results $Results -CheckIds @('NET-002') -SubscriptionId $sid -Scope $nic.Name -Reason 'The subnet of this network interface was not returned by the virtual network read.'
        }
        continue
    }
    Add-AhcEvaluated -Results $Results -CheckId 'NET-002' -Count 1
    $subnetsWithoutNsg = @($nicSubnetIds | Where-Object { -not $subnetHasNsg[$_] })
    if ($nicSubnetIds.Count -eq 0 -or $subnetsWithoutNsg.Count -gt 0) {
        $Results.Rows.NsgNicsMissing.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $nic.ResourceGroupName
            NicName          = $nic.Name
            Location         = $nic.Location
            ResourceId       = $nic.Id
        })
    }
}

$nsgs = @(Invoke-AhcRead -Results $Results -CheckIds @('NET-003') -SubscriptionId $sid -Scope 'networkSecurityGroups' -ScriptBlock {
    Get-AzNetworkSecurityGroup -ErrorAction Stop
})
if ($nsgs.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'NET-003' -Count $nsgs.Count }
foreach ($nsg in $nsgs) {
    foreach ($rule in $nsg.SecurityRules) {
        if ($rule.Direction -ne 'Inbound' -or $rule.Access -ne 'Allow') { continue }

        $srcPrefixes = @()
        if ($rule.SourceAddressPrefix)   { $srcPrefixes += $rule.SourceAddressPrefix }
        if ($rule.SourceAddressPrefixes) { $srcPrefixes += $rule.SourceAddressPrefixes }

        $isInternet = $false
        foreach ($sp in $srcPrefixes) {
            if ($sp -in @('*','0.0.0.0/0','Internet')) { $isInternet = $true; break }
        }
        if (-not $isInternet) { continue }

        $destPorts = @()
        if ($rule.DestinationPortRange)  { $destPorts += $rule.DestinationPortRange }
        if ($rule.DestinationPortRanges) { $destPorts += $rule.DestinationPortRanges }

        $exposesMgmt = $false
        foreach ($p in $destPorts) {
            if ($p -eq '*') { $exposesMgmt = $true; break }
            if ($p -match '^\d+$') {
                if ($p -in @('22','3389')) { $exposesMgmt = $true; break }
            }
            elseif ($p -match '^(\d+)-(\d+)$') {
                $from = [int]$Matches[1]
                $to   = [int]$Matches[2]
                if ((22 -ge $from -and 22 -le $to) -or (3389 -ge $from -and 3389 -le $to)) {
                    $exposesMgmt = $true; break
                }
            }
        }

        if ($exposesMgmt) {
            $Results.Rows.NsgOpenMgmtRules.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $nsg.ResourceGroupName
                NsgName          = $nsg.Name
                RuleName         = $rule.Name
                Source           = ($srcPrefixes -join ',')
                DestinationPorts = ($destPorts -join ',')
                Priority         = $rule.Priority
                ResourceId       = $nsg.Id
            })
        }
    }
}
}
