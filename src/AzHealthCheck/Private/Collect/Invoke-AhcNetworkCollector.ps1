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

$vNets = @(Invoke-AhcRead -Results $Results -CheckIds @('NET-001') -SubscriptionId $sid -Scope 'virtualNetworks' -ScriptBlock {
    Get-AzVirtualNetwork -ErrorAction Stop
})
foreach ($vnet in $vNets) {
    foreach ($subnet in $vnet.Subnets) {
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
if ($nics.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'NET-002' -Count $nics.Count }
foreach ($nic in $nics) {
    if (-not $nic.NetworkSecurityGroup) {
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
