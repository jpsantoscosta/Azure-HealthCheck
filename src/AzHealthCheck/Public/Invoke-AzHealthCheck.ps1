function Invoke-AzHealthCheck {
<#
.SYNOPSIS
    Generates an Azure Health Check HTML report across all subscriptions in the current context.

.DESCRIPTION
    Scans every Azure subscription available in the current login context and produces a single
    self-contained HTML dashboard. Returns an object with the HtmlPath of the written report.

.PARAMETER OpenAfterExport
    Automatically opens the generated HTML report in the default browser after export.

.PARAMETER CpuHighThresholdPercent
    P95 CPU utilisation threshold (%) above which a VM is flagged as high-CPU. Default: 80.

.PARAMETER CpuTopNPerSubscription
    Maximum number of high-CPU VMs reported per subscription. Default: 20.

.PARAMETER RequiredTags
    List of required tag names to check on resource groups and VMs. If empty, resources with no
    tags at all are reported.

.PARAMETER OutputPath
    Folder the HTML report is written to; created if missing. Default: C:\TEMP\Health Check script
    on Windows, otherwise AzHealthCheck under the home folder.

.EXAMPLE
    Invoke-AzHealthCheck -RequiredTags 'Environment','Owner' -CpuHighThresholdPercent 90
#>
[CmdletBinding()]
param(
    [switch]$OpenAfterExport,
    [int]$CpuHighThresholdPercent = 80,
    [int]$CpuTopNPerSubscription  = 20,
    [string[]]$RequiredTags = @(),
    [string]$OutputPath = $(if ($env:OS -eq 'Windows_NT') { 'C:\TEMP\Health Check script' } else { Join-Path $HOME 'AzHealthCheck' })
)

#=============================
# Connect to Azure (no custom grid)
#=============================
$ctx = Get-AzContext -ErrorAction SilentlyContinue
if (-not $ctx) {
    Connect-AzAccount -ErrorAction Stop | Out-Null
    $ctx = Get-AzContext -ErrorAction Stop
}

# Az.Network wraps Microsoft.Azure.PowerShell.Cmdlets.Network, which contains cmdlets
# with non-standard verb names. Pre-loading it with -DisableNameChecking (the documented
# PowerShell mechanism for acknowledging known non-standard verbs) prevents the warning
# from appearing when the sub-module is auto-loaded the first time a network cmdlet runs.
$_netCmdletsModule = Get-Module -ListAvailable -Name 'Microsoft.Azure.PowerShell.Cmdlets.Network*' |
    Sort-Object Version -Descending | Select-Object -First 1
if ($_netCmdletsModule) {
    Import-Module $_netCmdletsModule.Name -DisableNameChecking -ErrorAction SilentlyContinue
}
Remove-Variable _netCmdletsModule -ErrorAction SilentlyContinue
Import-Module Az.Network -DisableNameChecking -ErrorAction SilentlyContinue

# Get all subs scoped to the authenticated tenant -- prevents token errors for other tenants
$tenantId = $ctx.Tenant.Id
$subscriptions = @(Get-AzSubscription -TenantId $tenantId -WarningAction SilentlyContinue |
    Where-Object { $_.State -in @('Enabled', 'Warned') } |
    Sort-Object Name)

if (-not $subscriptions) {
    throw "No subscriptions found for the current login."
}

$runTime    = (Get-Date).ToUniversalTime()
$userName   = $ctx.Account.Id

Write-Info ("Processing {0} subscription(s) under tenant {1}" -f $subscriptions.Count, $tenantId)

#=============================
# Data collections
#=============================
$results = New-AhcResults -TenantId $tenantId -UserName $userName -RunTime $runTime -Subscriptions $subscriptions -Settings @{
    RequiredTags            = $RequiredTags
    CpuHighThresholdPercent = $CpuHighThresholdPercent
    CpuTopNPerSubscription  = $CpuTopNPerSubscription
    Production              = $null
}

#=============================
# Per-subscription processing
#=============================
foreach ($sub in $subscriptions) {

    $sid   = $sub.Id
    $sname = $sub.Name

    Write-Info ("[{0:D2}/{1}] Starting '{2}' ({3})" -f
        ($subscriptions.IndexOf($sub) + 1),
        $subscriptions.Count,
        $sname, $sid
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    Set-AzContext -SubscriptionId $sid -ErrorAction Stop | Out-Null

    # ---- local counters (avoid O(n^2)) ----
    [int]$sqlInstancesSub      = 0
    [int]$policyAssignSub      = 0
    [int]$activityLogNoDiagSub = 0
    [int]$vmHighCpuSub         = 0
    [int]$defenderFreeSub      = 0
    [int]$vmStoppedSub         = 0
    [int]$taggingGapsSub       = 0
    [int]$publicFacingSub      = 0
    [int]$privIdentitySub      = 0

    #-------------------------
    # Governance - RGs without locks
    #-------------------------
    $rgList     = @(Get-AzResourceGroup)
    $rgTotalSub = $rgList.Count

    $allLocks = @()
    try { $allLocks = Get-AzResourceLock -AtSubscriptionLevel -ErrorAction SilentlyContinue } catch { }

    foreach ($rg in $rgList) {
        $locksForRg = $allLocks | Where-Object { $_.ResourceGroupName -eq $rg.ResourceGroupName }

        $lockLevels = $locksForRg |
            Where-Object { $_ -and ($_.PSObject.Properties.Name -contains 'Level') } |
            Select-Object -ExpandProperty Level -Unique -ErrorAction SilentlyContinue

        $lockCount = ($lockLevels | Measure-Object).Count
        if (-not $lockLevels) { $lockLevels = 'None' }

        if ($lockCount -eq 0) {
            $results.Rows.Gov.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $rg.ResourceGroupName
                Location         = $rg.Location
                LockLevels       = $lockLevels -join ', '
                LockCount        = $lockCount
            })
        }

        # v1.1.0 - Tagging gap check for this RG
        $missingRgTags = @()
        if ($RequiredTags.Count -gt 0) {
            foreach ($tagName in $RequiredTags) {
                if (-not $rg.Tags -or -not $rg.Tags.ContainsKey($tagName)) {
                    $missingRgTags += $tagName
                }
            }
        } else {
            if (-not $rg.Tags -or $rg.Tags.Count -eq 0) {
                $missingRgTags += '(no tags)'
            }
        }
        if ($missingRgTags.Count -gt 0) {
            $taggingGapsSub++
            $results.Rows.TaggingGap.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceType     = 'ResourceGroup'
                ResourceGroup    = $rg.ResourceGroupName
                ResourceName     = $rg.ResourceGroupName
                Location         = $rg.Location
                MissingTags      = ($missingRgTags -join ', ')
            })
        }
    }

    #-------------------------
    # Compute - VMs (backup + legacy disks + v1.0.6 CPU p95)
    #-------------------------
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
            $vmStoppedSub++
            $results.Rows.VmStopped.Add([pscustomobject]@{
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
            $taggingGapsSub++
            $results.Rows.TaggingGap.Add([pscustomobject]@{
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
            $results.Rows.Vm.Add([pscustomobject]@{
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
            $results.Rows.VmDiskModern.Add([pscustomobject]@{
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
                        $vmHighCpuSub++

                        $results.Rows.VmCpuHigh.Add([pscustomobject]@{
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
        $subCpuRows = @($results.Rows.VmCpuHigh | Where-Object { $_.SubscriptionId -eq $sid })
        if ($subCpuRows.Count -gt $CpuTopNPerSubscription) {
            # Keep highest P95 only
            $keep = @($subCpuRows | Sort-Object CpuP95_7d -Descending | Select-Object -First $CpuTopNPerSubscription)

            # Remove existing rows for this sub and re-add kept rows (preserve other subs)
            $otherRows = @($results.Rows.VmCpuHigh | Where-Object { $_.SubscriptionId -ne $sid })
            $results.Rows.VmCpuHigh.Clear()
            $results.Rows.VmCpuHigh.AddRange([object[]]($otherRows + @($keep)))

            $vmHighCpuSub = $keep.Count
        }
    }

    #-------------------------
    # Compute - Unattached disks
    #-------------------------
    $disks = Get-AzDisk -ErrorAction SilentlyContinue
    foreach ($disk in $disks) {
        if (-not $disk.ManagedBy) {
            $results.Rows.Disk.Add([pscustomobject]@{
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
            $results.Rows.Pip.Add([pscustomobject]@{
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

    #-------------------------
    # Storage accounts - TLS, public access, soft delete, replication
    #-------------------------
    $storageAccounts = @(Get-AzStorageAccount -ErrorAction SilentlyContinue)
    $storageTotalSub = $storageAccounts.Count

    foreach ($st in $storageAccounts) {

        $rawTls = $st.MinimumTlsVersion
        $friendlyTls = switch ($rawTls) {
            'TLS1_0' { '1.0' }
            'TLS1_1' { '1.1' }
            'TLS1_2' { '1.2' }
            default  { '' }
        }

        $allowBlobPublic   = $false
        $publicNetwork     = ''
        $softDeleteState   = 'Unknown'
        $riskCategory      = 'None'

        try { $publicNetwork = $st.NetworkRuleSet.DefaultAction } catch { }
        try { $allowBlobPublic = $st.AllowBlobPublicAccess } catch { }

        try {
            $blobProps = Get-AzStorageBlobServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
            if ($blobProps -and $blobProps.DeleteRetentionPolicy) {
                $softDeleteState = if ($blobProps.DeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
            }
        } catch { }

        try {
            $fileProps = Get-AzStorageFileServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
            if ($fileProps -and $fileProps.ShareDeleteRetentionPolicy) {
                $softDeleteState = if ($fileProps.ShareDeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
            }
        } catch { }

        if ($rawTls -in @('TLS1_0','TLS1_1')) { $riskCategory = 'TLS < 1.2' }
        if ($allowBlobPublic -eq $true) {
            if ($riskCategory -eq 'None') { $riskCategory = 'Blob public access' }
            else { $riskCategory = $riskCategory + '; Blob public access' }
        }

        $replication = $st.Sku.Name

        $results.Rows.Storage.Add([pscustomobject]@{
            SubscriptionId        = $sid
            SubscriptionName      = $sname
            ResourceGroup         = $st.ResourceGroupName
            StorageAccountName    = $st.StorageAccountName
            Location              = $st.Location
            Kind                  = $st.Kind
            Replication           = $replication
            MinimumTlsVersion     = $friendlyTls
            AllowBlobPublicAccess = $allowBlobPublic
            SoftDeleteEnabled     = $softDeleteState
            PublicNetworkAccess   = $publicNetwork
            RiskCategory          = $riskCategory
            RawTls                = $rawTls
        })
    }

    #-------------------------
    # Key Vault - config & expiring objects
    #-------------------------
    $kvList = Get-AzKeyVault -ErrorAction SilentlyContinue
    $now    = Get-Date
    $limit  = $now.AddDays(90)

    foreach ($kv in $kvList) {
        $softDelete = $false
        $purgeProt  = $false

        if ($kv.PSObject.Properties.Name -contains 'EnableSoftDelete') {
            $softDelete = [bool]$kv.EnableSoftDelete
        } elseif ($kv.PSObject.Properties.Name -contains 'SoftDeleteEnabled') {
            $softDelete = [bool]$kv.SoftDeleteEnabled
        }

        if ($kv.PSObject.Properties.Name -contains 'EnablePurgeProtection') {
            $purgeProt = [bool]$kv.EnablePurgeProtection
        } elseif ($kv.PSObject.Properties.Name -contains 'PurgeProtectionEnabled') {
            $purgeProt = [bool]$kv.PurgeProtectionEnabled
        }

        $results.Rows.Kv.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $kv.ResourceGroupName
            VaultName        = $kv.VaultName
            Location         = $kv.Location
            SoftDelete       = $softDelete
            PurgeProtection  = $purgeProt
        })

        try { $secrets = Get-AzKeyVaultSecret -VaultName $kv.VaultName -ErrorAction Stop } catch { $secrets = @() }
        foreach ($sec in $secrets) {
            $exp = $sec.Attributes.Expires
            if ($exp -and $exp -gt $now -and $exp -le $limit) {
                $days = [math]::Round(($exp - $now).TotalDays)
                $results.Rows.KvExpiry.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $kv.ResourceGroupName
                    VaultName        = $kv.VaultName
                    ObjectType       = 'Secret'
                    Name             = $sec.Name
                    ExpiresOn        = $exp.ToString('u')
                    DaysToExpiry     = $days
                })
            }
        }

        try { $certs = Get-AzKeyVaultCertificate -VaultName $kv.VaultName -ErrorAction Stop } catch { $certs = @() }
        foreach ($cert in $certs) {
            $exp = $cert.Attributes.Expires
            if ($exp -and $exp -gt $now -and $exp -le $limit) {
                $days = [math]::Round(($exp - $now).TotalDays)
                $results.Rows.KvExpiry.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $kv.ResourceGroupName
                    VaultName        = $kv.VaultName
                    ObjectType       = 'Certificate'
                    Name             = $cert.Name
                    ExpiresOn        = $exp.ToString('u')
                    DaysToExpiry     = $days
                })
            }
        }

        try { $keys = Get-AzKeyVaultKey -VaultName $kv.VaultName -ErrorAction Stop } catch { $keys = @() }
        foreach ($key in $keys) {
            $exp = $key.Attributes.Expires
            if ($exp -and $exp -gt $now -and $exp -le $limit) {
                $days = [math]::Round(($exp - $now).TotalDays)
                $results.Rows.KvExpiry.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $kv.ResourceGroupName
                    VaultName        = $kv.VaultName
                    ObjectType       = 'Key'
                    Name             = $key.Name
                    ExpiresOn        = $exp.ToString('u')
                    DaysToExpiry     = $days
                })
            }
        }
    }

    #-------------------------
    # Network - NSG coverage & exposed ports
    #-------------------------
    $vNets = Get-AzVirtualNetwork -ErrorAction SilentlyContinue
    foreach ($vnet in $vNets) {
        foreach ($subnet in $vnet.Subnets) {
            if (-not $subnet.NetworkSecurityGroup) {
                $results.Rows.NsgSubnetsMissing.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $vnet.ResourceGroupName
                    VNetName         = $vnet.Name
                    SubnetName       = $subnet.Name
                })
            }
        }
    }

    $nics = Get-AzNetworkInterface -ErrorAction SilentlyContinue
    foreach ($nic in $nics) {
        if (-not $nic.NetworkSecurityGroup) {
            $results.Rows.NsgNicsMissing.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $nic.ResourceGroupName
                NicName          = $nic.Name
                Location         = $nic.Location
            })
        }
    }

    $nsgs = Get-AzNetworkSecurityGroup -ErrorAction SilentlyContinue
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
                $results.Rows.NsgOpenMgmtRules.Add([pscustomobject]@{
                    SubscriptionId   = $sid
                    SubscriptionName = $sname
                    ResourceGroup    = $nsg.ResourceGroupName
                    NsgName          = $nsg.Name
                    RuleName         = $rule.Name
                    Source           = ($srcPrefixes -join ',')
                    DestinationPorts = ($destPorts -join ',')
                    Priority         = $rule.Priority
                })
            }
        }
    }

    #-------------------------
    # v1.0.5 - Activity Log diagnostic settings (any destination)
    #-------------------------
    $subResourceId   = "/subscriptions/$sid"
    $diagConfigured  = $false
    $diagDestinations = @()

    try {
        $diagSettings = Get-AzDiagnosticSetting -ResourceId $subResourceId -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
        if ($diagSettings) {
            $diagConfigured = $true
            foreach ($d in @($diagSettings)) {
                if ($d.WorkspaceId)                 { $diagDestinations += "Log Analytics" }
                if ($d.StorageAccountId)            { $diagDestinations += "Storage" }
                if ($d.EventHubAuthorizationRuleId) { $diagDestinations += "Event Hub" }
                if ($d.MarketplacePartnerId)        { $diagDestinations += "Partner" }
            }
        }
    } catch { }

    $diagDestinations = ($diagDestinations | Select-Object -Unique)

    if (-not $diagConfigured) { $activityLogNoDiagSub = 1 } else { $activityLogNoDiagSub = 0 }

    $results.Rows.ActivityLogDiag.Add([pscustomobject]@{
        SubscriptionId         = $sid
        SubscriptionName       = $sname
        DiagnosticConfigured   = $diagConfigured
        Destinations           = ($diagDestinations -join ', ')
        IsRisk                 = (-not $diagConfigured)
    })

    #-------------------------
    # v1.0.5 - SQL instances inventory (Azure SQL / MI / SQL on VM)
    #-------------------------
    $sqlTypes = @(
        "Microsoft.Sql/servers",
        "Microsoft.Sql/managedInstances",
        "Microsoft.SqlVirtualMachine/sqlVirtualMachines"
    )

    foreach ($t in $sqlTypes) {
        $sqlRes = @()
        try { $sqlRes = Get-AzResource -ResourceType $t -ErrorAction SilentlyContinue } catch { $sqlRes = @() }

        foreach ($r in @($sqlRes)) {
            $sqlInstancesSub++
            $results.Rows.SqlInstance.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $r.ResourceGroupName
                ResourceType     = $t
                Name             = $r.Name
                Location         = $r.Location
            })
        }
    }

    #-------------------------
    # v1.0.5 / v1.0.6 - Azure Policy assignments inventory (subscription scope)
    #  - v1.0.6: forward-compatible parsing + suppress breaking-change warning noise
    #-------------------------
    $policyAssignments = @()
    try {
        $policyAssignments = Get-AzPolicyAssignment -Scope $subResourceId -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    } catch { $policyAssignments = @() }

    foreach ($pa in @($policyAssignments)) {
        $policyAssignSub++

        # Forward-compatible: prefer top-level props if present, else fallback to .Properties
        $displayName = $null
        $scope       = $null
        $defId       = $null

        if ($pa.PSObject.Properties.Name -contains 'DisplayName' -and $pa.DisplayName) {
            $displayName = $pa.DisplayName
        } elseif ($pa.PSObject.Properties.Name -contains 'Properties' -and $pa.Properties -and
                  $pa.Properties.PSObject.Properties.Name -contains 'DisplayName') {
            $displayName = $pa.Properties.DisplayName
        }

        if ($pa.PSObject.Properties.Name -contains 'Scope' -and $pa.Scope) {
            $scope = $pa.Scope
        } elseif ($pa.PSObject.Properties.Name -contains 'Properties' -and $pa.Properties -and
                  $pa.Properties.PSObject.Properties.Name -contains 'Scope') {
            $scope = $pa.Properties.Scope
        }

        if ($pa.PSObject.Properties.Name -contains 'PolicyDefinitionId' -and $pa.PolicyDefinitionId) {
            $defId = $pa.PolicyDefinitionId
        } elseif ($pa.PSObject.Properties.Name -contains 'Properties' -and $pa.Properties -and
                  $pa.Properties.PSObject.Properties.Name -contains 'PolicyDefinitionId') {
            $defId = $pa.Properties.PolicyDefinitionId
        }

        $results.Rows.PolicyAssignment.Add([pscustomobject]@{
            SubscriptionId      = $sid
            SubscriptionName    = $sname
            Name                = $pa.Name
            DisplayName         = $displayName
            Scope               = $scope
            PolicyDefinitionId  = $defId
        })
    }

    #-------------------------
    # v1.1.0 - Defender for Cloud plan coverage
    #-------------------------
    $defenderPlans = @()
    try {
        $defenderPlans = Get-AzSecurityPricing -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    } catch { $defenderPlans = @() }

    foreach ($plan in @($defenderPlans)) {
        $tier = $null
        if ($plan.PSObject.Properties.Name -contains 'PricingTier') { $tier = $plan.PricingTier }
        elseif ($plan.PSObject.Properties.Name -contains 'Properties' -and $plan.Properties) { $tier = $plan.Properties.PricingTier }

        $isRisk = ($tier -eq 'Free')
        if ($isRisk) { $defenderFreeSub++ }

        $results.Rows.Defender.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            PlanName         = $plan.Name
            Tier             = $tier
            IsRisk           = $isRisk
        })
    }

    #-------------------------
    # v1.2.0 - Public-facing App Services
    #-------------------------
    $webApps = @()
    try { $webApps = Get-AzWebApp -ErrorAction SilentlyContinue } catch { $webApps = @() }

    foreach ($app in @($webApps)) {
        $pna = $null
        try { $pna = $app.PublicNetworkAccess } catch { }

        # Flag if NOT explicitly disabled (default = publicly accessible)
        if ($pna -ne 'Disabled') {
            $publicFacingSub++
            $results.Rows.PublicAppService.Add([pscustomobject]@{
                SubscriptionId       = $sid
                SubscriptionName     = $sname
                ResourceGroup        = $app.ResourceGroup
                AppServiceName       = $app.Name
                Location             = $app.Location
                Kind                 = $app.Kind
                PublicNetworkAccess  = if ($pna) { $pna } else { 'Enabled (default)' }
                IsRisk               = $true
            })
        }
    }

    #-------------------------
    # v1.2.0 - Public-facing SQL (logical servers + Managed Instances)
    #-------------------------
    $sqlPublicTypes = @(
        @{ Type = 'Microsoft.Sql/servers';           PropName = 'publicNetworkAccess';      IsEnabled = { param($v) $v -ne 'Disabled' } }
        @{ Type = 'Microsoft.Sql/managedInstances';  PropName = 'publicDataEndpointEnabled'; IsEnabled = { param($v) $v -eq $true -or $v -eq 'true' } }
    )

    foreach ($entry in $sqlPublicTypes) {
        $sqlRes = @()
        try { $sqlRes = Get-AzResource -ResourceType $entry.Type -ExpandProperties -ErrorAction SilentlyContinue } catch { $sqlRes = @() }

        foreach ($r in @($sqlRes)) {
            $propVal = $null
            try {
                if ($r.Properties -and $r.Properties.PSObject.Properties.Name -contains $entry.PropName) {
                    $propVal = $r.Properties.($entry.PropName)
                }
            } catch { }

            if (& $entry.IsEnabled $propVal) {
                $publicFacingSub++
                $results.Rows.PublicSql.Add([pscustomobject]@{
                    SubscriptionId      = $sid
                    SubscriptionName    = $sname
                    ResourceGroup       = $r.ResourceGroupName
                    ResourceType        = $entry.Type
                    Name                = $r.Name
                    Location            = $r.Location
                    PublicNetworkAccess = if ($null -ne $propVal) { [string]$propVal } else { 'Enabled (default)' }
                    IsRisk              = $true
                })
            }
        }
    }

    #-------------------------
    # v1.2.0 - Privileged Identity: permanent Owner/Contributor for users/groups (should use PIM)
    #-------------------------
    $roleAssignments = @()
    try {
        $roleAssignments = Get-AzRoleAssignment -Scope $subResourceId -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    } catch { $roleAssignments = @() }

    foreach ($ra in @($roleAssignments)) {
        $roleDefName = $null
        $objectType  = $null
        $principalId = $null
        $principalName = $null
        $scopeVal    = $null

        try { $roleDefName  = $ra.RoleDefinitionName } catch { }
        try { $objectType   = $ra.ObjectType }         catch { }
        try { $principalId  = $ra.ObjectId }           catch { }
        try { $principalName = $ra.DisplayName }       catch { }
        try { $scopeVal     = $ra.Scope }              catch { }

        if ($roleDefName -notin @('Owner', 'Contributor')) { continue }
        if ($objectType -notin @('User', 'Group'))          { continue }

        $privIdentitySub++
        $results.Rows.PrivIdentity.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            PrincipalName    = $principalName
            PrincipalType    = $objectType
            PrincipalId      = $principalId
            Role             = $roleDefName
            Scope            = $scopeVal
            IsRisk           = $true
        })
    }

    #-------------------------
    # Aggregate per-subscription stats
    #-------------------------
    $rgWithoutLocks   = ($results.Rows.Gov     | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $vmWithoutBackup  = ($results.Rows.Vm      | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $unattachedDisks  = ($results.Rows.Disk    | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $freePips         = ($results.Rows.Pip     | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $storageRisksSub  = ($results.Rows.Storage | Where-Object { $_.SubscriptionId -eq $sid -and $_.RiskCategory -ne 'None' } | Measure-Object).Count

    $vmHddSub         = ($results.Rows.VmDiskModern | Where-Object { $_.SubscriptionId -eq $sid -and $_.HasHddDisk }        | Measure-Object).Count
    $vmUnmanagedSub   = ($results.Rows.VmDiskModern | Where-Object { $_.SubscriptionId -eq $sid -and $_.HasUnmanagedDisk } | Measure-Object).Count

    $subnetsNoNsgSub  = ($results.Rows.NsgSubnetsMissing | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $nicsNoNsgSub     = ($results.Rows.NsgNicsMissing    | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
    $openMgmtRulesSub = ($results.Rows.NsgOpenMgmtRules  | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count

    $kvWithoutPurgeSub = ($results.Rows.Kv       | Where-Object { $_.SubscriptionId -eq $sid -and -not $_.PurgeProtection } | Measure-Object).Count
    $kvExpiring60Sub   = ($results.Rows.KvExpiry | Where-Object { $_.SubscriptionId -eq $sid -and $_.DaysToExpiry -le 60 -and $_.DaysToExpiry -ge 0 } | Measure-Object).Count

    $hasIssue = (
        $rgWithoutLocks + $vmWithoutBackup + $unattachedDisks + $freePips + $storageRisksSub +
        $vmHddSub + $vmUnmanagedSub +
        $subnetsNoNsgSub + $nicsNoNsgSub + $openMgmtRulesSub +
        $kvWithoutPurgeSub + $kvExpiring60Sub +
        $activityLogNoDiagSub +
        $vmHighCpuSub +
        $defenderFreeSub + $vmStoppedSub + $taggingGapsSub +
        $publicFacingSub + $privIdentitySub
    ) -gt 0

    $score = Get-SubScore `
        -RgBad $rgWithoutLocks -VmBad $vmWithoutBackup -StorageBad $storageRisksSub `
        -UnattachedDisks $unattachedDisks -FreePips $freePips `
        -VmHdd $vmHddSub -VmUnmanaged $vmUnmanagedSub -VmHighCpu $vmHighCpuSub `
        -SubnetsNoNsg $subnetsNoNsgSub -NicsNoNsg $nicsNoNsgSub -NsgOpenMgmtRules $openMgmtRulesSub `
        -KeyVaultsNoPurge $kvWithoutPurgeSub -KvSecretsExpiring60 $kvExpiring60Sub `
        -ActivityLogNoDiag $activityLogNoDiagSub `
        -DefenderFreePlans $defenderFreeSub -VmStopped $vmStoppedSub -TaggingGaps $taggingGapsSub `
        -PublicFacingCount $publicFacingSub -PrivIdentityCount $privIdentitySub

    $results.SubStats.Add([pscustomobject]@{
        Id                   = $sid
        Name                 = $sname
        HasIssue             = $hasIssue
        Score                = $score
        RgBad                = $rgWithoutLocks
        RgTotal              = $rgTotalSub
        VmBad                = $vmWithoutBackup
        VmTotal              = $vmTotalSub
        StorageBad           = $storageRisksSub
        StorageTotal         = $storageTotalSub
        UnattachedDisks      = $unattachedDisks
        FreePips             = $freePips
        VmHdd                = $vmHddSub
        VmUnmanaged          = $vmUnmanagedSub
        VmHighCpu            = $vmHighCpuSub
        SubnetsNoNsg         = $subnetsNoNsgSub
        NicsNoNsg            = $nicsNoNsgSub
        NsgOpenMgmtRules     = $openMgmtRulesSub
        KeyVaultsNoPurge     = $kvWithoutPurgeSub
        KvSecretsExpiring60  = $kvExpiring60Sub
        ActivityLogNoDiag    = $activityLogNoDiagSub
        SqlInstances         = $sqlInstancesSub
        PolicyAssignments    = $policyAssignSub
        DefenderFree         = $defenderFreeSub
        VmStopped            = $vmStoppedSub
        TaggingGaps          = $taggingGapsSub
        PublicFacing         = $publicFacingSub
        PrivIdentity         = $privIdentitySub
    })

    $results.Totals[$sid] = @{ Rg = [int]$rgTotalSub; Vm = [int]$vmTotalSub; Storage = [int]$storageTotalSub }

    $sw.Stop()
    Write-Info ("[{0:D2}/{1}] Finished '{2}' ({3}) in {4}" -f
        ($subscriptions.IndexOf($sub) + 1),
        $subscriptions.Count,
        $sname, $sid,
        $sw.Elapsed.ToString()
    )
}

$html = ConvertTo-AhcHtml -Results $results

#=============================
# Write file
#=============================
$basePath = $OutputPath
if (-not (Test-Path $basePath)) {
    New-Item -Path $basePath -ItemType Directory -Force | Out-Null
}

$multiSuffix = "MULTI"
$fileName = "Azure-HealthCheck_{0}_{1}_{2}.html" -f $tenantId, $multiSuffix, (Get-Date -Format "yyyyMMdd-HHmmss")
$fullPath = Join-Path $basePath $fileName

$html | Out-File -FilePath $fullPath -Encoding UTF8

Write-Info "Report written to: $fullPath"

if ($OpenAfterExport) {
    Start-Process $fullPath
}

[pscustomobject]@{ HtmlPath = $fullPath; EvidencePath = $null }
}
