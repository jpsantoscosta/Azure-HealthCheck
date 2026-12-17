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

$storageAccounts = @(Get-AzStorageAccount -ErrorAction SilentlyContinue)
$storageTotalSub = $storageAccounts.Count

foreach ($st in $storageAccounts) {

    $rawTls = $st.MinimumTlsVersion
    $friendlyTls = switch ($rawTls) {
        'TLS1_0' { '1.0' }
        'TLS1_1' { '1.1' }
        'TLS1_2' { '1.2' }
        default  { '' }
    }

    $allowBlobPublic   = $false
    $publicNetwork     = ''
    $softDeleteState   = 'Unknown'
    $riskCategory      = 'None'

    try { $publicNetwork = $st.NetworkRuleSet.DefaultAction } catch { }
    try { $allowBlobPublic = $st.AllowBlobPublicAccess } catch { }

    try {
        $blobProps = Get-AzStorageBlobServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
        if ($blobProps -and $blobProps.DeleteRetentionPolicy) {
            $softDeleteState = if ($blobProps.DeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
        }
    } catch { }

    try {
        $fileProps = Get-AzStorageFileServiceProperty -ResourceGroupName $st.ResourceGroupName -AccountName $st.StorageAccountName -ErrorAction Stop
        if ($fileProps -and $fileProps.ShareDeleteRetentionPolicy) {
            $softDeleteState = if ($fileProps.ShareDeleteRetentionPolicy.Enabled) { 'Enabled' } else { 'Disabled' }
        }
    } catch { }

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
        PublicNetworkAccess   = $publicNetwork
        RiskCategory          = $riskCategory
        RawTls                = $rawTls
    })
}

if (-not $Results.Totals.ContainsKey($sid)) { $Results.Totals[$sid] = @{ Rg = 0; Vm = 0; Storage = 0 } }
$Results.Totals[$sid].Storage = [int]$storageTotalSub
}
