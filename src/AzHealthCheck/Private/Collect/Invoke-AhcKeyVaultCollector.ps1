function Invoke-AhcKeyVaultCollector {
<#
.SYNOPSIS
    Collects Key Vault configuration and secrets, certificates and keys expiring within 90 days for one subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][object]$Subscription,
    [Parameter(Mandatory)][hashtable]$Settings
)

$sid   = $Subscription.Id
$sname = $Subscription.Name

$kvList = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-001', 'SEC-002') -SubscriptionId $sid -Scope 'vaults' -ScriptBlock {
    Get-AzKeyVault -ErrorAction Stop
})
# Compare in UTC: Key Vault dates are UTC, and Get-Date is local.
$now    = (Get-Date).ToUniversalTime()
$limit  = $now.AddDays(90)

foreach ($kv in $kvList) {
    # The vault list returns identity items without the protection flags, so read each vault.
    # A vault whose read fails shows the flags as Unknown and is not evaluated for SEC-001.
    $kvDetail = Invoke-AhcRead -Results $Results -CheckIds @('SEC-001') -SubscriptionId $sid -Scope ([string]$kv.VaultName) -ScriptBlock {
        $ahcVault = Get-AzKeyVault -VaultName $kv.VaultName -ResourceGroupName $kv.ResourceGroupName -ErrorAction Stop
        if (-not $ahcVault) { throw "Get-AzKeyVault returned nothing for vault '$($kv.VaultName)'." }
        $ahcVault
    }

    $softDelete = 'Unknown'
    $purgeProt  = 'Unknown'

    if ($kvDetail) {
        Add-AhcEvaluated -Results $Results -CheckId 'SEC-001' -Count 1
        $softDelete = $false
        $purgeProt  = $false

        if ($kvDetail.PSObject.Properties.Name -contains 'EnableSoftDelete') {
            $softDelete = [bool]$kvDetail.EnableSoftDelete
        } elseif ($kvDetail.PSObject.Properties.Name -contains 'SoftDeleteEnabled') {
            $softDelete = [bool]$kvDetail.SoftDeleteEnabled
        }

        if ($kvDetail.PSObject.Properties.Name -contains 'EnablePurgeProtection') {
            $purgeProt = [bool]$kvDetail.EnablePurgeProtection
        } elseif ($kvDetail.PSObject.Properties.Name -contains 'PurgeProtectionEnabled') {
            $purgeProt = [bool]$kvDetail.PurgeProtectionEnabled
        }
    }

    $Results.Rows.Kv.Add([pscustomobject]@{
        SubscriptionId   = $sid
        SubscriptionName = $sname
        ResourceGroup    = $kv.ResourceGroupName
        VaultName        = $kv.VaultName
        Location         = $kv.Location
        SoftDelete       = $softDelete
        PurgeProtection  = $purgeProt
        ResourceId       = $kv.ResourceId
    })

    $naBeforeObjects = $Results.NotAssessed.Count
    $secrets = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/secrets" -ScriptBlock {
        Get-AzKeyVaultSecret -VaultName $kv.VaultName -ErrorAction Stop
    })
    foreach ($sec in $secrets) {
        $exp = Get-AhcExpiryUtc -Item $sec
        if ($exp -and $exp -gt $now -and $exp -le $limit) {
            $days = [math]::Round(($exp - $now).TotalDays)
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $kv.ResourceGroupName
                VaultName        = $kv.VaultName
                ObjectType       = 'Secret'
                Name             = $sec.Name
                ExpiresOn        = $exp.ToString('u')
                DaysToExpiry     = $days
                ResourceId       = $kv.ResourceId
            })
        }
    }

    $certs = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/certificates" -ScriptBlock {
        Get-AzKeyVaultCertificate -VaultName $kv.VaultName -ErrorAction Stop
    })
    foreach ($cert in $certs) {
        $exp = Get-AhcExpiryUtc -Item $cert
        if ($exp -and $exp -gt $now -and $exp -le $limit) {
            $days = [math]::Round(($exp - $now).TotalDays)
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $kv.ResourceGroupName
                VaultName        = $kv.VaultName
                ObjectType       = 'Certificate'
                Name             = $cert.Name
                ExpiresOn        = $exp.ToString('u')
                DaysToExpiry     = $days
                ResourceId       = $kv.ResourceId
            })
        }
    }

    $keys = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/keys" -ScriptBlock {
        Get-AzKeyVaultKey -VaultName $kv.VaultName -ErrorAction Stop
    })
    foreach ($key in $keys) {
        $exp = Get-AhcExpiryUtc -Item $key
        if ($exp -and $exp -gt $now -and $exp -le $limit) {
            $days = [math]::Round(($exp - $now).TotalDays)
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
                SubscriptionId   = $sid
                SubscriptionName = $sname
                ResourceGroup    = $kv.ResourceGroupName
                VaultName        = $kv.VaultName
                ObjectType       = 'Key'
                Name             = $key.Name
                ExpiresOn        = $exp.ToString('u')
                DaysToExpiry     = $days
                ResourceId       = $kv.ResourceId
            })
        }
    }

    # SEC-002 evaluates a vault only when its secrets, certificates and keys were all read.
    if ($Results.NotAssessed.Count -eq $naBeforeObjects) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-002' -Count 1 }
}
}
