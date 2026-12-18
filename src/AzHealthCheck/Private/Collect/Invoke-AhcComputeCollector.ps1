function Invoke-AhcComputeCollector {
<#
.SYNOPSIS
    Collects VM backup, stopped state, VM tags, legacy disks and CPU, unattached disks and unattached public IPs for one subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name
$RequiredTags = @($Settings.RequiredTags)

$CpuHighThresholdPercent = $Settings.CpuHighThresholdPercent
$CpuTopNPerSubscription  = $Settings.CpuTopNPerSubscription

# Get-AzVM and Get-AzDisk give the resource group name in upper case. Rows use the name from the
# group list that the governance collector read for this subscription.
$rgNames = @{}
foreach ($ahcRg in $Results.ResourceGroups.ToArray()) {
    if ([string]$ahcRg.ResourceId -like "/subscriptions/$sid/*") {
        $rgNames[[string]$ahcRg.ResourceGroupName] = [string]$ahcRg.ResourceGroupName
    }
}

$naBefore = $Results.NotAssessed.Count
$vmList   = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-003', 'CMP-003', 'CMP-004', 'CMP-005', 'BCR-001') -SubscriptionId $sid -Scope 'virtualMachines' -ScriptBlock {
    Get-AzVM -Status -ErrorAction Stop
})
$vmReadFailed = $Results.NotAssessed.Count -gt $naBefore
$vmTotalSub   = $vmList.Count

# A VM read that worked evaluates the VM-fed checks. GOV-003 adds its resource groups in the governance collector.
if (-not $vmReadFailed) {
    foreach ($ahcVmCheck in @('GOV-003', 'CMP-003', 'CMP-004')) {
        Add-AhcEvaluated -Results $Results -CheckId $ahcVmCheck -Count $vmTotalSub
    }
}

$protectedVmNames = [System.Collections.Generic.HashSet[string]]::new()

# When protection cannot be determined (vault list or any backup-item read failed), no VM is
# reported as unprotected: that would be a finding without evidence.
$backupUnknown = $false

if (-not $vmReadFailed) {
    $naBefore = $Results.NotAssessed.Count
    $vaults = @(Invoke-AhcRead -Results $Results -CheckIds @('BCR-001') -SubscriptionId $sid -Scope 'vaults' -ScriptBlock {
        Get-AzRecoveryServicesVault -ErrorAction Stop
    })
    if ($Results.NotAssessed.Count -gt $naBefore) { $backupUnknown = $true }
} else {
    $vaults = @()
}

foreach ($vault in $vaults) {
    $vaultScope = if ($vault.Name) { [string]$vault.Name } else { 'vault' }
    $naBefore = $Results.NotAssessed.Count
    $items = @(Invoke-AhcRead -Results $Results -CheckIds @('BCR-001') -SubscriptionId $sid -Scope $vaultScope -ScriptBlock {
        Get-AzRecoveryServicesBackupItem `
            -VaultId $vault.ID `
            -BackupManagementType AzureVM `
            -WorkloadType AzureVM `
            -ErrorAction Stop
    })
    if ($Results.NotAssessed.Count -gt $naBefore) { $backupUnknown = $true }

    foreach ($item in $items) {
        $vmName = $null

        if ($item.PSObject.Properties.Name -contains 'Properties' -and
            $item.Properties -and
            $item.Properties.PSObject.Properties.Name -contains 'FriendlyName' -and
            $item.Properties.FriendlyName) {

            $vmName = $item.Properties.FriendlyName
        }
        elseif ($item.PSObject.Properties.Name -contains 'FriendlyName' -and $item.FriendlyName) {
            $vmName = $item.FriendlyName
        }
        elseif ($item.Name -and ($item.Name -match ';([^;]+)$')) {
            $vmName = $Matches[1]
        }

        if ($vmName) { [void]$protectedVmNames.Add($vmName.ToLowerInvariant()) }
    }
}

# BCR-001 evaluates the VMs only when protection could be determined.
if (-not $vmReadFailed -and -not $backupUnknown) { Add-AhcEvaluated -Results $Results -CheckId 'BCR-001' -Count $vmTotalSub }

# CPU window
$cpuEnd   = Get-Date
$cpuStart = $cpuEnd.AddDays(-7)

Write-Info ("Fetching CPU metrics for {0} VM(s) (one API call per VM -- may take a moment)..." -f $vmList.Count)
foreach ($vm in $vmList) {
    $vmName   = $vm.Name
    $rgName   = Resolve-AhcResourceGroupName -Names $rgNames -Name $vm.ResourceGroupName
    $location = $vm.Location

    # Backup protection
    $isProtected = $protectedVmNames.Contains($vmName.ToLowerInvariant())

    # v1.1.0 - Stopped VM check (OS-stopped but not deallocated -- still incurring compute charges)
    $powerState = ''
    if ($vm.PSObject.Properties.Name -contains 'PowerState') { $powerState = $vm.PowerState }
    if ($powerState -eq 'VM stopped') {
        $Results.Rows.VmStopped.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $rgName
            VMName           = $vmName
            Location         = $location
            PowerState       = $powerState
            ResourceId       = $vm.Id
        })
    }

    # v1.1.0 - Tagging gap check for this VM
    $missingVmTags = @()
    if ($RequiredTags.Count -gt 0) {
        foreach ($tagName in $RequiredTags) {
            if (-not (Test-AhcTagName -Tags $vm.Tags -Name $tagName)) {
                $missingVmTags += $tagName
            }
        }
    } else {
        if (-not $vm.Tags -or $vm.Tags.Count -eq 0) {
            $missingVmTags += '(no tags)'
        }
    }
    if ($missingVmTags.Count -gt 0) {
        $Results.Rows.TaggingGap.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceType     = 'VirtualMachine'
            ResourceGroup    = $rgName
            ResourceName     = $vmName
            Location         = $location
            MissingTags      = ($missingVmTags -join ', ')
            ResourceId       = $vm.Id
        })
    }

    if (-not $isProtected -and -not $backupUnknown) {
        $Results.Rows.Vm.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $rgName
            VMName           = $vmName
            Location         = $location
            BackupProtected  = $false
            ResourceId       = $vm.Id
        })
    }

    # Disk modernisation (HDD / unmanaged)
    $hasHdd       = $false
    $hasUnmanaged = $false
    $osDiskType   = ''
    $dataTypes    = @()

    $osDisk = $vm.StorageProfile.OSDisk
    if ($osDisk) {
        if ($osDisk.ManagedDisk) {
            $osDiskType = $osDisk.ManagedDisk.StorageAccountType
            if ($osDiskType -eq 'Standard_LRS') { $hasHdd = $true }
        }
        elseif ($osDisk.Vhd) {
            $hasUnmanaged = $true
            $osDiskType   = 'Unmanaged'
        }
    }

    foreach ($dd in $vm.StorageProfile.DataDisks) {
        if ($dd.ManagedDisk) {
            $dtype = $dd.ManagedDisk.StorageAccountType
            $dataTypes += $dtype
            if ($dtype -eq 'Standard_LRS') { $hasHdd = $true }
        }
        elseif ($dd.Vhd) {
            $hasUnmanaged = $true
            $dataTypes += 'Unmanaged'
        }
    }

    if ($hasHdd -or $hasUnmanaged) {
        $Results.Rows.VmDiskModern.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $rgName
            VMName           = $vmName
            Location         = $location
            HasHddDisk       = $hasHdd
            HasUnmanagedDisk = $hasUnmanaged
            OsDiskType       = $osDiskType
            DataDiskTypes    = ($dataTypes -join ', ')
            ResourceId       = $vm.Id
        })
    }

    # v1.0.6 - CPU high check (P95 over last 7 days)
    # Note: one metrics API call per VM -- can be slow in large estates.
    # A metric with no data is not a failure; only an exception is recorded.
    if ($vm.Id) {
        $naBefore = $Results.NotAssessed.Count
        $metric = Invoke-AhcRead -Results $Results -CheckIds @('CMP-005') -SubscriptionId $sid -Scope $vmName -ScriptBlock {
            Get-AzMetric `
                -ResourceId $vm.Id `
                -MetricName "Percentage CPU" `
                -StartTime $cpuStart `
                -EndTime $cpuEnd `
                -TimeGrain 01:00:00 `
                -AggregationType Average `
                -ErrorAction Stop `
                -WarningAction SilentlyContinue
        }

        # CMP-005 evaluates the VMs whose metric read did not throw (no data is not a failure).
        if ($Results.NotAssessed.Count -eq $naBefore) { Add-AhcEvaluated -Results $Results -CheckId 'CMP-005' -Count 1 }

        $avgVals = @()
        if ($metric -and $metric.Data) {
            $avgVals = @($metric.Data | Where-Object { $null -ne $_.Average } | ForEach-Object { [double]$_.Average })
        }

        if ($avgVals.Count -gt 0) {
            $p95 = Get-Percentile -Values $avgVals -Percent 95
            $avg = [math]::Round((($avgVals | Measure-Object -Average).Average), 2)
            $max = [math]::Round((($avgVals | Measure-Object -Maximum).Maximum), 2)

            if ($null -ne $p95 -and $p95 -ge [double]$CpuHighThresholdPercent) {

                $Results.Rows.VmCpuHigh.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $rgName
                    VMName           = $vmName
                    Location         = $location
                    CpuAvg7d         = $avg
                    CpuP95_7d        = [math]::Round($p95, 2)
                    CpuMaxSample7d   = $max
                    Threshold        = $CpuHighThresholdPercent
                    IsRisk           = $true
                    ResourceId       = $vm.Id
                })
            }
        }
    }
}

# If you want to strictly cap output to top-N per subscription, trim at the end:
if ($CpuTopNPerSubscription -gt 0) {
    $subCpuRows = @($Results.Rows.VmCpuHigh | Where-Object { $_.SubscriptionId -eq $sid })
    if ($subCpuRows.Count -gt $CpuTopNPerSubscription) {
        # Keep highest P95 only
        $keep = @($subCpuRows | Sort-Object CpuP95_7d -Descending | Select-Object -First $CpuTopNPerSubscription)

        # Remove existing rows for this sub and re-add kept rows (preserve other subs)
        $otherRows = @($Results.Rows.VmCpuHigh | Where-Object { $_.SubscriptionId -ne $sid })
        $Results.Rows.VmCpuHigh.Clear()
        $Results.Rows.VmCpuHigh.AddRange([object[]]($otherRows + @($keep)))
    }
}

#-------------------------
# Compute - Unattached disks
#-------------------------
$disks = @(Invoke-AhcRead -Results $Results -CheckIds @('CMP-001') -SubscriptionId $sid -Scope 'disks' -ScriptBlock {
    Get-AzDisk -ErrorAction Stop
})
if ($disks.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'CMP-001' -Count $disks.Count }
foreach ($disk in $disks) {
    if (-not $disk.ManagedBy) {
        $Results.Rows.Disk.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = Resolve-AhcResourceGroupName -Names $rgNames -Name $disk.ResourceGroupName
            DiskName         = $disk.Name
            Location         = $disk.Location
            SkuName          = $disk.Sku.Name
            DiskSizeGB       = $disk.DiskSizeGB
            ResourceId       = $disk.Id
        })
    }
}

#-------------------------
# Compute - Unattached Public IPs
#-------------------------
$pips = @(Invoke-AhcRead -Results $Results -CheckIds @('CMP-002') -SubscriptionId $sid -Scope 'publicIPAddresses' -ScriptBlock {
    Get-AzPublicIpAddress -ErrorAction Stop
})
# A public IP used by a NAT gateway has no IpConfiguration; only the NAT gateway refers to it. If the
# NAT gateways cannot be read, CMP-002 is not assessed for this subscription and no address is listed.
$natPipIds = @{}
if ($pips.Count -gt 0) {
    $naBefore = $Results.NotAssessed.Count
    $natGateways = @(Invoke-AhcRead -Results $Results -CheckIds @('CMP-002') -SubscriptionId $sid -Scope 'natGateways' -ScriptBlock {
        Get-AzNatGateway -ErrorAction Stop
    })
    if ($Results.NotAssessed.Count -ne $naBefore) { $pips = @() }
    foreach ($natGw in $natGateways) {
        foreach ($ref in (@($natGw.PublicIpAddresses) + @($natGw.PublicIpAddressesV6))) {
            if ($ref -and $ref.Id) { $natPipIds[([string]$ref.Id).ToLowerInvariant()] = $true }
        }
    }
}
if ($pips.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'CMP-002' -Count $pips.Count }
foreach ($pip in $pips) {
    $usedByNat = $pip.Id -and $natPipIds.ContainsKey(([string]$pip.Id).ToLowerInvariant())
    if (-not $pip.IpConfiguration -and -not $usedByNat) {
        $Results.Rows.Pip.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $pip.ResourceGroupName
            PublicIpName     = $pip.Name
            Location         = $pip.Location
            AllocationMethod = $pip.PublicIpAllocationMethod
            SkuName          = $pip.Sku.Name
            IpAddress        = $pip.IpAddress
            ResourceId       = $pip.Id
        })
    }
}

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Vm = [int]$vmTotalSub
}
