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

    $Results.Rows.Kv.Add([pscustomobject]@{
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
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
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
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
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
            $Results.Rows.KvExpiry.Add([pscustomobject]@{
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
}
