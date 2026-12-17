function Invoke-AhcCollection {
<#
.SYNOPSIS
    Connects if needed, walks every enabled subscription and returns the filled results container.
#>
[CmdletBinding()]
[OutputType([hashtable])]
param(
    [Parameter(Mandatory)][hashtable]$Settings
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
$results = New-AhcResults -TenantId $tenantId -UserName $userName -RunTime $runTime -Subscriptions $subscriptions -Settings $Settings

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

    Invoke-AhcGovernanceCollector -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcComputeCollector    -Results $results -Subscription $sub -Settings $results.Context.Settings
    Invoke-AhcStorageCollector    -Results $results -Subscription $sub -Settings $results.Context.Settings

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

    Add-AhcSubscriptionStats -Results $results -Subscription $sub

    $sw.Stop()
    Write-Info ("[{0:D2}/{1}] Finished '{2}' ({3}) in {4}" -f
        ($subscriptions.IndexOf($sub) + 1),
        $subscriptions.Count,
        $sname, $sid,
        $sw.Elapsed.ToString()
    )
}

$results
}
