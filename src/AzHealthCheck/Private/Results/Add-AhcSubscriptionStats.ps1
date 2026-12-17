function Add-AhcSubscriptionStats {
<#
.SYNOPSIS
    Derives the per-subscription counters from the collected rows, scores them and appends the stats object.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription
)

$sid   = $Subscription.Id
$sname = $Subscription.Name
$rows  = $Results.Rows

$rgWithoutLocks   = ($rows.Gov     | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$vmWithoutBackup  = ($rows.Vm      | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$unattachedDisks  = ($rows.Disk    | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$freePips         = ($rows.Pip     | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$storageRisksSub  = ($rows.Storage | Where-Object { $_.SubscriptionId -eq $sid -and $_.RiskCategory -ne 'None' } | Measure-Object).Count

$vmHddSub         = ($rows.VmDiskModern | Where-Object { $_.SubscriptionId -eq $sid -and $_.HasHddDisk }        | Measure-Object).Count
$vmUnmanagedSub   = ($rows.VmDiskModern | Where-Object { $_.SubscriptionId -eq $sid -and $_.HasUnmanagedDisk } | Measure-Object).Count

$subnetsNoNsgSub  = ($rows.NsgSubnetsMissing | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$nicsNoNsgSub     = ($rows.NsgNicsMissing    | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$openMgmtRulesSub = ($rows.NsgOpenMgmtRules  | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count

$kvWithoutPurgeSub = ($rows.Kv       | Where-Object { $_.SubscriptionId -eq $sid -and -not $_.PurgeProtection } | Measure-Object).Count
$kvExpiring60Sub   = ($rows.KvExpiry | Where-Object { $_.SubscriptionId -eq $sid -and $_.DaysToExpiry -le 60 -and $_.DaysToExpiry -ge 0 } | Measure-Object).Count

# Counters the legacy loop kept as locals; each equals the number of rows recorded for this subscription.
$activityLogNoDiagSub = ($rows.ActivityLogDiag    | Where-Object { $_.SubscriptionId -eq $sid -and $_.IsRisk } | Measure-Object).Count
$sqlInstancesSub      = ($rows.SqlInstance        | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$policyAssignSub      = ($rows.PolicyAssignment   | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$vmHighCpuSub         = ($rows.VmCpuHigh          | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$defenderFreeSub      = ($rows.Defender           | Where-Object { $_.SubscriptionId -eq $sid -and $_.IsRisk } | Measure-Object).Count
$vmStoppedSub         = ($rows.VmStopped          | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$taggingGapsSub       = ($rows.TaggingGap         | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$publicFacingSub      = ($rows.PublicAppService   | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count +
                        ($rows.PublicSql          | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count
$privIdentitySub      = ($rows.PrivIdentity       | Where-Object { $_.SubscriptionId -eq $sid } | Measure-Object).Count

$totals = $Results.Totals[$sid]
$rgTotalSub      = if ($totals) { $totals.Rg } else { 0 }
$vmTotalSub      = if ($totals) { $totals.Vm } else { 0 }
$storageTotalSub = if ($totals) { $totals.Storage } else { 0 }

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

$Results.SubStats.Add([pscustomobject]@{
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
}
