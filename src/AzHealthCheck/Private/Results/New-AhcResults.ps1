function New-AhcResults {
<#
.SYNOPSIS
    Creates the empty results container the collector fills and the renderer reads.
#>
[CmdletBinding()]
[OutputType([hashtable])]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$UserName,
    [Parameter(Mandatory)][datetime]$RunTime,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Subscriptions,
    [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Settings
)

$rowNames = @(
    'Gov', 'Vm', 'Disk', 'Pip', 'Storage', 'VmDiskModern', 'Kv', 'KvExpiry',
    'NsgSubnetsMissing', 'NsgNicsMissing', 'NsgOpenMgmtRules', 'ActivityLogDiag',
    'SqlInstance', 'PolicyAssignment', 'VmCpuHigh', 'Defender', 'VmStopped',
    'TaggingGap', 'PublicAppService', 'PublicSql', 'PrivIdentity'
)
$rows = @{}
foreach ($name in $rowNames) {
    $rows[$name] = New-Object 'System.Collections.Generic.List[object]'
}

# Settings defaults; callers override any of these through -Settings.
$effective = @{
    RequiredTags            = @()
    CpuHighThresholdPercent = 80
    CpuTopNPerSubscription  = 20
    Production              = $null
    Criteria                = $null
}
foreach ($key in @($Settings.Keys)) { $effective[$key] = $Settings[$key] }

@{
    Context     = @{
        TenantId      = $TenantId
        UserName      = $UserName
        RunTime       = $RunTime
        Subscriptions = $Subscriptions
        Settings      = $effective
    }
    Rows        = $rows
    Totals      = @{}
    SubStats    = New-Object 'System.Collections.Generic.List[object]'
    NotAssessed = New-Object 'System.Collections.Generic.List[object]'
    Evaluated   = @{}
    # Every resource group read, for the production scope warnings.
    ResourceGroups = New-Object 'System.Collections.Generic.List[object]'
}
}
