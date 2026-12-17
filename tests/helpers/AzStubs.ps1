# Global stubs for every Az cmdlet the legacy script calls, so tests run where Az is not installed.
# Each stub declares the parameters the script passes. Pester mocks supply the behaviour.
# Common parameters (-ErrorAction, -WarningAction) come from CmdletBinding.

function global:Get-AzContext { [CmdletBinding()] param() throw 'Get-AzContext stub called without a mock' }
function global:Connect-AzAccount { [CmdletBinding()] param() throw 'Connect-AzAccount stub called without a mock' }
function global:Get-AzSubscription { [CmdletBinding()] param($TenantId) throw 'Get-AzSubscription stub called without a mock' }
function global:Set-AzContext { [CmdletBinding()] param($SubscriptionId) throw 'Set-AzContext stub called without a mock' }
function global:Get-AzResourceGroup { [CmdletBinding()] param() throw 'Get-AzResourceGroup stub called without a mock' }
# The real Az.Resources parameters. -AtSubscriptionLevel is not one of them: it exists here only so the
# legacy characterisation test can run the unchanged legacy script. The module must never pass it
# (tests/AzParameters.Tests.ps1 enforces this).
function global:Get-AzResourceLock {
    [CmdletBinding()]
    param(
        [string]$LockName, [string]$ResourceGroupName, [string]$ResourceName, [string]$ResourceType,
        [string]$Scope, [string]$LockId, [switch]$AtScope, [string]$ApiVersion, [switch]$Pre,
        [switch]$AtSubscriptionLevel
    )
    throw 'Get-AzResourceLock stub called without a mock'
}
function global:Get-AzVM { [CmdletBinding()] param([switch]$Status) throw 'Get-AzVM stub called without a mock' }
function global:Get-AzRecoveryServicesVault { [CmdletBinding()] param() throw 'Get-AzRecoveryServicesVault stub called without a mock' }
function global:Get-AzRecoveryServicesBackupItem { [CmdletBinding()] param($VaultId, $BackupManagementType, $WorkloadType) throw 'Get-AzRecoveryServicesBackupItem stub called without a mock' }
function global:Get-AzMetric { [CmdletBinding()] param($ResourceId, $MetricName, $StartTime, $EndTime, $TimeGrain, $AggregationType) throw 'Get-AzMetric stub called without a mock' }
function global:Get-AzDisk { [CmdletBinding()] param() throw 'Get-AzDisk stub called without a mock' }
function global:Get-AzPublicIpAddress { [CmdletBinding()] param() throw 'Get-AzPublicIpAddress stub called without a mock' }
function global:Get-AzStorageAccount { [CmdletBinding()] param() throw 'Get-AzStorageAccount stub called without a mock' }
function global:Get-AzStorageBlobServiceProperty { [CmdletBinding()] param($ResourceGroupName, $AccountName) throw 'Get-AzStorageBlobServiceProperty stub called without a mock' }
function global:Get-AzStorageFileServiceProperty { [CmdletBinding()] param($ResourceGroupName, $AccountName) throw 'Get-AzStorageFileServiceProperty stub called without a mock' }
function global:Get-AzKeyVault { [CmdletBinding()] param([string]$VaultName, [string]$ResourceGroupName) throw 'Get-AzKeyVault stub called without a mock' }
function global:Get-AzKeyVaultSecret { [CmdletBinding()] param($VaultName) throw 'Get-AzKeyVaultSecret stub called without a mock' }
function global:Get-AzKeyVaultCertificate { [CmdletBinding()] param($VaultName) throw 'Get-AzKeyVaultCertificate stub called without a mock' }
function global:Get-AzKeyVaultKey { [CmdletBinding()] param($VaultName) throw 'Get-AzKeyVaultKey stub called without a mock' }
function global:Get-AzVirtualNetwork { [CmdletBinding()] param() throw 'Get-AzVirtualNetwork stub called without a mock' }
function global:Get-AzNetworkInterface { [CmdletBinding()] param() throw 'Get-AzNetworkInterface stub called without a mock' }
function global:Get-AzNetworkSecurityGroup { [CmdletBinding()] param() throw 'Get-AzNetworkSecurityGroup stub called without a mock' }
function global:Get-AzDiagnosticSetting { [CmdletBinding()] param($ResourceId) throw 'Get-AzDiagnosticSetting stub called without a mock' }
function global:Get-AzResource { [CmdletBinding()] param($ResourceType, [switch]$ExpandProperties) throw 'Get-AzResource stub called without a mock' }
function global:Get-AzPolicyAssignment { [CmdletBinding()] param($Scope) throw 'Get-AzPolicyAssignment stub called without a mock' }
function global:Get-AzSecurityPricing { [CmdletBinding()] param() throw 'Get-AzSecurityPricing stub called without a mock' }
function global:Get-AzNatGateway { [CmdletBinding()] param([string]$ResourceGroupName, [string]$Name) throw 'Get-AzNatGateway stub called without a mock' }
function global:Get-AzWebApp { [CmdletBinding()] param() throw 'Get-AzWebApp stub called without a mock' }
function global:Get-AzRoleAssignment { [CmdletBinding()] param($Scope) throw 'Get-AzRoleAssignment stub called without a mock' }
