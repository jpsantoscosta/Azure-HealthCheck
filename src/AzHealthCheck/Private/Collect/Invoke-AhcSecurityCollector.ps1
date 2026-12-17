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

$defenderPlans = @()
try {
    $defenderPlans = Get-AzSecurityPricing -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
} catch { $defenderPlans = @() }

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
        $Results.Rows.PublicAppService.Add([pscustomobject]@{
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
            $Results.Rows.PublicSql.Add([pscustomobject]@{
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

    $Results.Rows.PrivIdentity.Add([pscustomobject]@{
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
}
