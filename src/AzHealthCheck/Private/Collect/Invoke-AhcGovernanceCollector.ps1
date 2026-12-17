function Invoke-AhcGovernanceCollector {
<#
.SYNOPSIS
    Collects resource group locks and resource group tagging gaps for one subscription.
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

$rgList   = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-002', 'GOV-003') -SubscriptionId $sid -Scope 'resourceGroups' -ScriptBlock {
    Get-AzResourceGroup -ErrorAction Stop
})
$rgTotalSub   = $rgList.Count

$naBefore = $Results.NotAssessed.Count
$allLocks = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-002') -SubscriptionId $sid -Scope 'locks' -ScriptBlock {
    Get-AzResourceLock -AtSubscriptionLevel -ErrorAction Stop
})
$lockReadFailed = $Results.NotAssessed.Count -gt $naBefore

foreach ($rg in $rgList) {
    $locksForRg = $allLocks | Where-Object { $_.ResourceGroupName -eq $rg.ResourceGroupName }

    $lockLevels = $locksForRg |
        Where-Object { $_ -and ($_.PSObject.Properties.Name -contains 'Level') } |
        Select-Object -ExpandProperty Level -Unique -ErrorAction SilentlyContinue

    $lockCount = ($lockLevels | Measure-Object).Count
    if (-not $lockLevels) { $lockLevels = 'None' }

    # A failed lock read says nothing about locks, so no RG is listed as unlocked.
    if ($lockCount -eq 0 -and -not $lockReadFailed) {
        $Results.Rows.Gov.Add([pscustomobject]@{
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
        $Results.Rows.TaggingGap.Add([pscustomobject]@{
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

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Rg = [int]$rgTotalSub
}
