function Invoke-AhcInventoryCollector {
<#
.SYNOPSIS
    Collects the SQL instance inventory and subscription-scope policy assignments for one subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name
$subResourceId = "/subscriptions/$sid"

$sqlTypes = @(
    "Microsoft.Sql/servers",
    "Microsoft.Sql/managedInstances",
    "Microsoft.SqlVirtualMachine/sqlVirtualMachines"
)

foreach ($t in $sqlTypes) {
    $sqlRes = @(Invoke-AhcRead -Results $Results -CheckIds @('CMP-006') -SubscriptionId $sid -Scope $t -ScriptBlock {
        Get-AzResource -ResourceType $t -ErrorAction Stop
    })

    foreach ($r in @($sqlRes)) {
        $Results.Rows.SqlInstance.Add([pscustomobject]@{
            SubscriptionId   = $sid
            SubscriptionName = $sname
            ResourceGroup    = $r.ResourceGroupName
            ResourceType     = $t
            Name             = $r.Name
            Location         = $r.Location
            ResourceId       = $r.ResourceId
        })
    }
}

#-------------------------
# v1.0.5 / v1.0.6 - Azure Policy assignments inventory (subscription scope)
#  - v1.0.6: forward-compatible parsing + suppress breaking-change warning noise
#-------------------------
$policyAssignments = @(Invoke-AhcRead -Results $Results -CheckIds @('GOV-004') -SubscriptionId $sid -Scope 'policyAssignments' -ScriptBlock {
    Get-AzPolicyAssignment -Scope $subResourceId -ErrorAction Stop -WarningAction SilentlyContinue
})

foreach ($pa in @($policyAssignments)) {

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

    $paResourceId = $null
    if ($pa.PSObject.Properties.Name -contains 'ResourceId' -and $pa.ResourceId) { $paResourceId = [string]$pa.ResourceId }
    elseif ($pa.PSObject.Properties.Name -contains 'Id' -and $pa.Id) { $paResourceId = [string]$pa.Id }

    $Results.Rows.PolicyAssignment.Add([pscustomobject]@{
        SubscriptionId      = $sid
        SubscriptionName    = $sname
        Name                = $pa.Name
        DisplayName         = $displayName
        Scope               = $scope
        PolicyDefinitionId  = $defId
        ResourceId          = $paResourceId
    })
}
}
