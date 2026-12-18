function Get-AhcCheckMap {
    <#
    .SYNOPSIS
    Maps each catalog check id to the collector rows that evidence it.
    .DESCRIPTION
    Returns an ordered hashtable: id to @{ Rows; Filter; Source }. Source is 'Rows' (Results.Rows[Rows])
    or 'Subscriptions' (Results.Context.Subscriptions, Rows is $null). Filter is a scriptblock that selects
    the failing rows, or $null when every row is evidence. Order follows the catalog.
    #>
    [CmdletBinding()]
    param()
    $map = [ordered]@{}
    $map['GOV-001'] = @{ Rows = $null;                Filter = $null; Source = 'Subscriptions' }
    $map['GOV-002'] = @{ Rows = 'Gov';                Filter = $null; Source = 'Rows' }
    $map['GOV-003'] = @{ Rows = 'TaggingGap';         Filter = $null; Source = 'Rows' }
    $map['GOV-004'] = @{ Rows = 'PolicyAssignment';   Filter = $null; Source = 'Rows' }
    $map['CMP-001'] = @{ Rows = 'Disk';               Filter = $null; Source = 'Rows' }
    $map['CMP-002'] = @{ Rows = 'Pip';                Filter = $null; Source = 'Rows' }
    $map['CMP-003'] = @{ Rows = 'VmStopped';          Filter = $null; Source = 'Rows' }
    $map['CMP-004'] = @{ Rows = 'VmDiskModern';       Filter = $null; Source = 'Rows' }
    $map['CMP-005'] = @{ Rows = 'VmCpuHigh';          Filter = $null; Source = 'Rows' }
    $map['CMP-006'] = @{ Rows = 'SqlInstance';        Filter = $null; Source = 'Rows' }
    $map['STG-001'] = @{ Rows = 'Storage';            Filter = $null; Source = 'Rows' }
    $map['STG-002'] = @{ Rows = 'Storage';            Filter = { $_.RawTls -in 'TLS1_0','TLS1_1' }; Source = 'Rows' }
    $map['STG-003'] = @{ Rows = 'Storage';            Filter = { $_.AllowBlobPublicAccess -eq $true }; Source = 'Rows' }
    $map['STG-004'] = @{ Rows = 'Storage';            Filter = { $_.SoftDeleteEnabled -eq 'Disabled' }; Source = 'Rows' }
    $map['STG-005'] = @{ Rows = 'Storage';            Filter = { $_.PublicNetworkAccess -ne 'Disabled' -and $_.DefaultAction -eq 'Allow' }; Source = 'Rows' }
    $map['NET-001'] = @{ Rows = 'NsgSubnetsMissing';  Filter = $null; Source = 'Rows' }
    $map['NET-002'] = @{ Rows = 'NsgNicsMissing';     Filter = $null; Source = 'Rows' }
    $map['NET-003'] = @{ Rows = 'NsgOpenMgmtRules';   Filter = $null; Source = 'Rows' }
    $map['BCR-001'] = @{ Rows = 'Vm';                 Filter = $null; Source = 'Rows' }
    $map['SEC-001'] = @{ Rows = 'Kv';                 Filter = { -not $_.PurgeProtection }; Source = 'Rows' }
    $map['SEC-002'] = @{ Rows = 'KvExpiry';           Filter = $null; Source = 'Rows' }
    $map['SEC-003'] = @{ Rows = 'Defender';           Filter = { $_.IsRisk }; Source = 'Rows' }
    $map['SEC-004'] = @{ Rows = 'PublicAppService';   Filter = $null; Source = 'Rows' }
    $map['SEC-005'] = @{ Rows = 'PublicSql';          Filter = $null; Source = 'Rows' }
    $map['SEC-006'] = @{ Rows = 'PrivIdentity';       Filter = $null; Source = 'Rows' }
    $map['SEC-007'] = @{ Rows = 'ActivityLogDiag';    Filter = { -not $_.DiagnosticConfigured }; Source = 'Rows' }
    $map
}
