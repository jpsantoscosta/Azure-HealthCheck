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
if ($kvList.Count -gt 0) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-001' -Count $kvList.Count }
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
        ResourceId       = $kv.ResourceId
    })

    $naBeforeObjects = $Results.NotAssessed.Count
    $secrets = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/secrets" -ScriptBlock {
        Get-AzKeyVaultSecret -VaultName $kv.VaultName -ErrorAction Stop
    })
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
                ResourceId       = $kv.ResourceId
            })
        }
    }

    $certs = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/certificates" -ScriptBlock {
        Get-AzKeyVaultCertificate -VaultName $kv.VaultName -ErrorAction Stop
    })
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
                ResourceId       = $kv.ResourceId
            })
        }
    }

    $keys = @(Invoke-AhcRead -Results $Results -CheckIds @('SEC-002') -SubscriptionId $sid -Scope "$($kv.VaultName)/keys" -ScriptBlock {
        Get-AzKeyVaultKey -VaultName $kv.VaultName -ErrorAction Stop
    })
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
                ResourceId       = $kv.ResourceId
            })
        }
    }

    # SEC-002 evaluates a vault only when its secrets, certificates and keys were all read.
    if ($Results.NotAssessed.Count -eq $naBeforeObjects) { Add-AhcEvaluated -Results $Results -CheckId 'SEC-002' -Count 1 }
}
}
