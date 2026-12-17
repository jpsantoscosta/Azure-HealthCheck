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

$vmList     = @(Get-AzVM -Status -ErrorAction SilentlyContinue)
$vmTotalSub = $vmList.Count

$protectedVmNames = [System.Collections.Generic.HashSet[string]]::new()

$vaults = Get-AzRecoveryServicesVault -ErrorAction SilentlyContinue
foreach ($vault in $vaults) {
    try {
        $items = Get-AzRecoveryServicesBackupItem `
            -VaultId $vault.ID `
            -BackupManagementType AzureVM `
            -WorkloadType AzureVM `
            -ErrorAction SilentlyContinue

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
    } catch { }
}

# CPU window
$cpuEnd   = Get-Date
$cpuStart = $cpuEnd.AddDays(-7)

Write-Info ("Fetching CPU metrics for {0} VM(s) (one API call per VM -- may take a moment)..." -f $vmList.Count)
foreach ($vm in $vmList) {
    $vmName   = $vm.Name
    $rgName   = $vm.ResourceGroupName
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
        })
    }

    # v1.1.0 - Tagging gap check for this VM
    $missingVmTags = @()
    if ($RequiredTags.Count -gt 0) {
        foreach ($tagName in $RequiredTags) {
            if (-not $vm.Tags -or -not $vm.Tags.ContainsKey($tagName)) {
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
        })
    }

    if (-not $isProtected) {
        $Results.Rows.Vm.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $rgName
            VMName           = $vmName
            Location         = $location
            BackupProtected  = $false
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
        })
    }

    # v1.0.6 - CPU high check (P95 over last 7 days)
    # Note: one metrics API call per VM -- can be slow in large estates.
    try {
        if ($vm.Id) {
            $metric = Get-AzMetric `
                -ResourceId $vm.Id `
                -MetricName "Percentage CPU" `
                -StartTime $cpuStart `
                -EndTime $cpuEnd `
                -TimeGrain 01:00:00 `
                -AggregationType Average `
                -ErrorAction SilentlyContinue `
                -WarningAction SilentlyContinue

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
                    })
                }
            }
        }
    } catch {
        Write-Info "WARNING: Could not read CPU metrics for '$vmName' ($rgName) -- $_"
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
$disks = Get-AzDisk -ErrorAction SilentlyContinue
foreach ($disk in $disks) {
    if (-not $disk.ManagedBy) {
        $Results.Rows.Disk.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $disk.ResourceGroupName
            DiskName         = $disk.Name
            Location         = $disk.Location
            SkuName          = $disk.Sku.Name
            DiskSizeGB       = $disk.DiskSizeGB
        })
    }
}

#-------------------------
# Compute - Unattached Public IPs
#-------------------------
$pips = Get-AzPublicIpAddress -ErrorAction SilentlyContinue
foreach ($pip in $pips) {
    if (-not $pip.IpConfiguration) {
        $Results.Rows.Pip.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $pip.ResourceGroupName
            PublicIpName     = $pip.Name
            Location         = $pip.Location
            AllocationMethod = $pip.PublicIpAllocationMethod
            SkuName          = $pip.Sku.Name
            IpAddress        = $pip.IpAddress
        })
    }
}

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Vm = [int]$vmTotalSub
}
