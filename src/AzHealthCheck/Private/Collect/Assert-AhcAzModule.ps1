function Get-AhcRequiredAzCommand {
<#
.SYNOPSIS
    Names every Az cmdlet the module calls. A test keeps this list equal to the calls in the source.
#>
[CmdletBinding()]
[OutputType([string[]])]
param()

@(
    'Connect-AzAccount'
    'Get-AzContext'
    'Get-AzDiagnosticSetting'
    'Get-AzDisk'
    'Get-AzKeyVault'
    'Get-AzKeyVaultCertificate'
    'Get-AzKeyVaultKey'
    'Get-AzKeyVaultSecret'
    'Get-AzMetric'
    'Get-AzNatGateway'
    'Get-AzNetworkInterface'
    'Get-AzNetworkSecurityGroup'
    'Get-AzPolicyAssignment'
    'Get-AzPublicIpAddress'
    'Get-AzRecoveryServicesBackupItem'
    'Get-AzRecoveryServicesVault'
    'Get-AzResource'
    'Get-AzResourceGroup'
    'Get-AzResourceLock'
    'Get-AzRoleAssignment'
    'Get-AzSecurityPricing'
    'Get-AzStorageAccount'
    'Get-AzStorageBlobServiceProperty'
    'Get-AzStorageFileServiceProperty'
    'Get-AzSubscription'
    'Get-AzVirtualNetwork'
    'Get-AzVM'
    'Get-AzWebApp'
    'Set-AzContext'
)
}

function Assert-AhcAzModule {
<#
.SYNOPSIS
    Throws before any Azure read when an Az cmdlet the module needs cannot be found.
.DESCRIPTION
    The manifest does not list the Az modules as RequiredModules, so without this check a run
    would fail part way with a "not recognized" error.
#>
[CmdletBinding()]
param(
    [string[]]$CommandName = (Get-AhcRequiredAzCommand)
)

$missing = @($CommandName | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
if ($missing.Count -gt 0) {
    throw ("AzHealthCheck needs the Az PowerShell modules, and these cmdlets were not found: {0}. Install the modules with: Install-Module Az -Scope CurrentUser" -f ($missing -join ', '))
}
}
