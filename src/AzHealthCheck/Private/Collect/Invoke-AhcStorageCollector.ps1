function Invoke-AhcStorageCollector {
<#
.SYNOPSIS
    Collects storage account TLS, public access, soft delete and replication for one subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name

$storageAccounts = @(Invoke-AhcRead -Results $Results -CheckIds @('STG-001', 'STG-002', 'STG-003', 'STG-004', 'STG-005') -SubscriptionId $sid -Scope 'storageAccounts' -ScriptBlock {
    Get-AzStorageAccount -ErrorAction Stop
})
$storageTotalSub = $storageAccounts.Count

# STG-001, 002, 003 and 005 evaluate every account read. STG-004 counts accounts whose soft delete state is known.
if ($storageTotalSub -gt 0) {
    foreach ($ahcStgCheck in @('STG-001', 'STG-002', 'STG-003', 'STG-005')) {
        Add-AhcEvaluated -Results $Results -CheckId $ahcStgCheck -Count $storageTotalSub
    }
}

foreach ($st in $storageAccounts) {

    $rawTls = $st.MinimumTlsVersion
    $friendlyTls = switch ($rawTls) {
        'TLS1_0' { '1.0' }
        'TLS1_1' { '1.1' }
        'TLS1_2' { '1.2' }
        default  { '' }
    }

    $allowBlobPublic   = $false
    $publicNetwork     = $null
    $defaultAction     = ''
    $softDeleteState   = 'Unknown'
    $riskCategory      = 'None'

    # Public network access and the firewall default action are separate settings. An unset
    # public network access means Enabled.
    try { $publicNetwork = $st.PublicNetworkAccess } catch { }
    if (-not $publicNetwork) { $publicNetwork = 'Enabled (default)' }
    try { $defaultAction = [string]$st.NetworkRuleSet.DefaultAction } catch { }
    try { $allowBlobPublic = $st.AllowBlobPublicAccess } catch { }

    # A failed read is recorded and the account row is kept. If either read failed the state is
    # 'Unknown', whatever the other read said: a half-read account is not a pass.
    $naBefore = $Results.NotAssessed.Count
    # A read the account kind does not support is skipped: it is neither a failure nor not assessed.
    $blobProps = $null
    if ($st.Kind -ne 'FileStorage') {
        $blobProps = Invoke-AhcRead -Results $Results -CheckIds @('STG-004') -SubscriptionId $sid -Scope $st.StorageAccountName -ScriptBlock {
            Get-AzStorageBlobServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
        }
    }
    if ($blobProps -and $blobProps.DeleteRetentionPolicy) {
        $softDeleteState = if ($blobProps.DeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
    }

    $fileProps = $null
    if ($st.Kind -notin @('BlobStorage', 'BlockBlobStorage')) {
        $fileProps = Invoke-AhcRead -Results $Results -CheckIds @('STG-004') -SubscriptionId $sid -Scope $st.StorageAccountName -ScriptBlock {
            Get-AzStorageFileServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
        }
    }
    if ($fileProps -and $fileProps.ShareDeleteRetentionPolicy) {
        $softDeleteState = if ($fileProps.ShareDeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
    }
    if ($Results.NotAssessed.Count -gt $naBefore) { $softDeleteState = 'Unknown' }
    if ($softDeleteState -ne 'Unknown') { Add-AhcEvaluated -Results $Results -CheckId 'STG-004' -Count 1 }

    if ($rawTls -in @('TLS1_0','TLS1_1')) { $riskCategory = 'TLS < 1.2' }
    if ($allowBlobPublic -eq $true) {
        if ($riskCategory -eq 'None') { $riskCategory = 'Blob public access' }
        else { $riskCategory = $riskCategory + '; Blob public access' }
    }

    $replication = $st.Sku.Name

    $Results.Rows.Storage.Add([pscustomobject]@{
        SubscriptionId        = $sid
        SubscriptionName      = $sname
        ResourceGroup         = $st.ResourceGroupName
        StorageAccountName    = $st.StorageAccountName
        Location              = $st.Location
        Kind                  = $st.Kind
        Replication           = $replication
        MinimumTlsVersion     = $friendlyTls
        AllowBlobPublicAccess = $allowBlobPublic
        SoftDeleteEnabled     = $softDeleteState
        PublicNetworkAccess   = [string]$publicNetwork
        DefaultAction         = $defaultAction
        RiskCategory          = $riskCategory
        RawTls                = $rawTls
        ResourceId            = $st.Id
    })
}

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Storage = [int]$storageTotalSub
}
