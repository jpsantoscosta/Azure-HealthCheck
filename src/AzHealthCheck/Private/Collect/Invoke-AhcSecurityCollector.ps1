function Invoke-AhcSecurityCollector {
<#
.SYNOPSIS
    Collects Defender plans, public App Services, public SQL and permanent Owner/Contributor assignments for one subscription.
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

$defenderPlans = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-003') -SubscriptionId $sid -Scope 'pricings' -ScriptBlock {
    Get-AzSecurityPricing -ErrorAction Stop -WarningAction SilentlyContinue
})

if ($defenderPlans.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-003' -Count $defenderPlans.Count }
foreach ($plan in @($defenderPlans)) {
    $tier = $null
    if ($plan.PSObject.Properties.Name -contains 'PricingTier') { $tier = $plan.PricingTier }
    elseif ($plan.PSObject.Properties.Name -contains 'Properties' -and $plan.Properties) { $tier = $plan.Properties.PricingTier }

    $isRisk = ($tier -eq 'Free')

    $Results.Rows.Defender.Add([pscustomobject]@{
        SubscriptionId   = $sid
        SubscriptionName = $sname
        PlanName         = $plan.Name
        Tier             = $tier
        IsRisk           = $isRisk
        ResourceId       = $plan.Id
    })
}

#-------------------------
# v1.2.0 - Public-facing App Services
#-------------------------
$webApps = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-004') -SubscriptionId $sid -Scope 'sites' -ScriptBlock {
    Get-AzWebApp -ErrorAction Stop
})

if ($webApps.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-004' -Count $webApps.Count }
foreach ($app in @($webApps)) {
    $pna = $null
    try { $pna = $app.PublicNetworkAccess } catch { }

    # Flag if NOT explicitly disabled (default = publicly accessible)
    if ($pna -ne 'Disabled') {
        $Results.Rows.PublicAppService.Add([pscustomobject]@{
            SubscriptionId       = $sid
            SubscriptionName     = $sname
            ResourceGroup        = $app.ResourceGroup
            AppServiceName       = $app.Name
            Location             = $app.Location
            Kind                 = $app.Kind
            PublicNetworkAccess  = if ($pna) { $pna } else { 'Enabled (default)' }
            IsRisk               = $true
            ResourceId           = $app.Id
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
    $sqlRes = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-005') -SubscriptionId $sid -Scope $entry.Type -ScriptBlock {
        Get-AzResource -ResourceType $entry.Type -ExpandProperties -ErrorAction Stop
    })

    if ($sqlRes.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-005' -Count $sqlRes.Count }
    foreach ($r in @($sqlRes)) {
        $propVal = $null
        try {
            if ($r.Properties -and $r.Properties.PSObject.Properties.Name -contains $entry.PropName) {
                $propVal = $r.Properties.($entry.PropName)
            }
        } catch { }

        if (& $entry.IsEnabled $propVal) {
            $Results.Rows.PublicSql.Add([pscustomobject]@{
                SubscriptionId      = $sid
                SubscriptionName    = $sname
                ResourceGroup       = $r.ResourceGroupName
                ResourceType        = $entry.Type
                Name                = $r.Name
                Location            = $r.Location
                PublicNetworkAccess = if ($null -ne $propVal) { [string]$propVal } else { 'Enabled (default)' }
                IsRisk              = $true
                ResourceId          = $r.ResourceId
            })
        }
    }
}

#-------------------------
# v1.2.0 - Privileged Identity: permanent Owner/Contributor for users/groups (should use PIM)
#-------------------------
$roleAssignments = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-006') -SubscriptionId $sid -Scope 'roleAssignments' -ScriptBlock {
    Get-AzRoleAssignment -Scope $subResourceId -ErrorAction Stop -WarningAction SilentlyContinue
})

if ($roleAssignments.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-006' -Count $roleAssignments.Count }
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

    $raResourceId = $null
    try { $raResourceId = $ra.RoleAssignmentId } catch { }

    $Results.Rows.PrivIdentity.Add([pscustomobject]@{
        SubscriptionId   = $sid
        SubscriptionName = $sname
        PrincipalName    = $principalName
        PrincipalType    = $objectType
        PrincipalId      = $principalId
        Role             = $roleDefName
        Scope            = $scopeVal
        IsRisk           = $true
        ResourceId       = $raResourceId
    })
}
}
