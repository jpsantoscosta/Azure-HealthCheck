function Resolve-AhcSettings {
<#
.SYNOPSIS
    Builds the collection Settings: an explicit parameter wins over the criteria file, the file over the defaults.
    Production comes from the file only. Criteria holds the parsed file (or null) for the evidence.
#>
[CmdletBinding()]
[OutputType([hashtable])]
param(
    [Parameter(Mandatory)][hashtable]$BoundParameters,
    [AllowNull()][object]$Criteria
)

$settings = @{
    RequiredTags            = @()
    CpuHighThresholdPercent = 80
    CpuTopNPerSubscription  = 20
    Production              = $null
    Criteria                = $Criteria
}
$map = @(
    @{ Setting = 'RequiredTags';            Parameter = 'RequiredTags';            Property = 'requiredTags' }
    @{ Setting = 'CpuHighThresholdPercent'; Parameter = 'CpuHighThresholdPercent'; Property = 'cpuHighThresholdPercent' }
    @{ Setting = 'CpuTopNPerSubscription';  Parameter = 'CpuTopNPerSubscription';  Property = 'cpuTopNPerSubscription' }
)
foreach ($m in $map) {
    if ($BoundParameters.ContainsKey($m.Parameter)) {
        $settings[$m.Setting] = $BoundParameters[$m.Parameter]
    }
    elseif ($Criteria -and $Criteria.PSObject.Properties.Name -contains $m.Property) {
        $settings[$m.Setting] = $Criteria.($m.Property)
    }
}
if ($Criteria -and $Criteria.PSObject.Properties.Name -contains 'production') {
    $settings.Production = $Criteria.production
}
$settings
}
