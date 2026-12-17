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

$naBeforeRg = $Results.NotAssessed.Count
$rgList   = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-002', 'GOV-003') -SubscriptionId $sid -Scope 'resourceGroups' -ScriptBlock {
    Get-AzResourceGroup -ErrorAction Stop
})
$rgReadFailed = $Results.NotAssessed.Count -gt $naBeforeRg
# GOV-002 and Totals.Rg cover the production groups only; tagging (GOV-003) covers every group.
$prodList     = @($rgList | Where-Object { Test-AhcProductionResourceGroup -ResourceGroup $_ -Subscription $Subscription -Production $Settings.Production })
$rgTotalSub   = $rgList.Count
$rgProdSub    = $prodList.Count

$naBefore = $Results.NotAssessed.Count
$allLocks = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-002') -SubscriptionId $sid -Scope 'locks' -ScriptBlock {
    Get-AzResourceLock -ErrorAction Stop
})
$lockReadFailed = $Results.NotAssessed.Count -gt $naBefore

# GOV-002 evaluates the groups only when both the group read and the lock read worked.
if (-not $rgReadFailed -and -not $lockReadFailed) { Add-AhcEvaluated -Results $Results -CheckId 'GOV-002' -Count $rgProdSub }
# GOV-003 evaluates the groups here and the VMs in the compute collector.
if (-not $rgReadFailed) { Add-AhcEvaluated -Results $Results -CheckId 'GOV-003' -Count $rgTotalSub }

foreach ($rg in $rgList) {
    # Kept for the criteria file check after the run (Write-AhcProductionScopeWarning).
    $Results.ResourceGroups.Add($rg)

    # A lock covers the group when it sits on the group itself or at subscription scope.
    # A lock on a single resource inside the group does not count. The scope comes from the lock ID.
    $rgPattern = '^/subscriptions/[^/]+/resourceGroups/' + [regex]::Escape($rg.ResourceGroupName) + '/providers/Microsoft\.Authorization/locks/'
    $locksForRg = @($allLocks | Where-Object {
        $lockScopeId = $null
        if ($_.PSObject.Properties.Name -contains 'LockId' -and $_.LockId) { $lockScopeId = [string]$_.LockId }
        elseif ($_.PSObject.Properties.Name -contains 'ResourceId' -and $_.ResourceId) { $lockScopeId = [string]$_.ResourceId }
        $lockScopeId -and (
            ($lockScopeId -match '^/subscriptions/[^/]+/providers/Microsoft\.Authorization/locks/') -or
            ($lockScopeId -match $rgPattern))
    })

    # The level is under Properties.level on real lock objects.
    $lockLevels = @($locksForRg | ForEach-Object {
        if ($_.PSObject.Properties.Name -contains 'Properties' -and $_.Properties -and
            $_.Properties.PSObject.Properties.Name -contains 'level' -and $_.Properties.level) { [string]$_.Properties.level }
        elseif ($_.PSObject.Properties.Name -contains 'Level' -and $_.Level) { [string]$_.Level }
    } | Select-Object -Unique)

    # Every covering lock counts, including one whose level cannot be read.
    $lockCount = $locksForRg.Count
    if ($lockLevels.Count -eq 0) { $lockLevels = 'None' }

    # A failed lock read says nothing about locks, so no RG is listed as unlocked.
    $inScope = $prodList -contains $rg
    if ($inScope -and $lockCount -eq 0 -and -not $lockReadFailed) {
        $Results.Rows.Gov.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $rg.ResourceGroupName
            Location         = $rg.Location
            LockLevels       = $lockLevels -join ', '
            LockCount        = $lockCount
            ResourceId       = $rg.ResourceId
        })
    }

    # v1.1.0 - Tagging gap check for this RG
    $missingRgTags = @()
    if ($RequiredTags.Count -gt 0) {
        foreach ($tagName in $RequiredTags) {
            if (-not (Test-AhcTagName -Tags $rg.Tags -Name $tagName)) {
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
            ResourceId       = $rg.ResourceId
        })
    }
}

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Rg = [int]$rgProdSub
}
