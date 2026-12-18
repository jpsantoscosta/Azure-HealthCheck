# Compares the fictitious tenant objects with the real Az output types, by reflection.
# Runs in a child process with the real Az modules loaded (see tests/AzShapes.Tests.ps1), so the
# stubs never meet the real cmdlets. For each fixture object, every property name it carries must
# exist on the Az type the cmdlet returns (PowerShell property names are case-insensitive, so the
# comparison is too). Nested objects are checked only on the paths the collectors read.
# Output: one line per problem, then the summary line. Other output, such as an Az import
# warning that reaches stdout, carries neither form and is ignored by the test.
#   PROBLEM <spec>: <path> has property '<name>', which <type> does not have
#   PROBLEM <spec>: <path> is not a property of <type>
#   PROBLEM <spec>: type <type> not found
#   checked <n> objects
param([Parameter(Mandatory)][string]$FixturePath)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
foreach ($m in 'Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Storage', 'Az.KeyVault', 'Az.Network', 'Az.Websites', 'Az.Security') {
    Import-Module $m -DisableNameChecking -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
}

. $FixturePath
$data = New-AhcFixtureData -Variant @('Base', 'SubscriptionResourceLock')

$assemblies = [AppDomain]::CurrentDomain.GetAssemblies()
function Find-AzType([string]$Name) {
    foreach ($a in $assemblies) {
        $t = $null
        try { $t = $a.GetType($Name, $false, $true) } catch { $t = $null }
        if ($t) { return $t }
    }
    $null
}

# Get-AzResourceLock returns a PSObject built by Az.Resources, so there is no type to reflect on.
# Its property names are the string keys in ResourceExtensions.ToPsObject, plus LockId, which the
# lock cmdlet base adds. Both are read from the IL of the loaded assembly.
function Get-IlStrings([System.Reflection.MethodBase]$Method) {
    $body = $Method.GetMethodBody()
    if (-not $body) { return }
    $il = $body.GetILAsByteArray()
    for ($i = 0; $i -lt $il.Length - 4; $i++) {
        if ($il[$i] -eq 0x72) {
            $token = [BitConverter]::ToInt32($il, $i + 1)
            if (($token -band 0xFF000000) -eq 0x70000000) {
                try { $Method.Module.ResolveString($token) } catch { }
            }
        }
    }
}
function Get-LockPropertyNames {
    $cmd = Get-Command Get-AzResourceLock -ErrorAction SilentlyContinue
    if (-not $cmd) { return @() }
    $asm = $cmd.ImplementingType.Assembly
    $flags = [System.Reflection.BindingFlags]'Public,NonPublic,Static,Instance,DeclaredOnly'
    $names = New-Object System.Collections.Generic.List[string]
    $ext = $asm.GetType('Microsoft.Azure.Commands.ResourceManager.Cmdlets.Extensions.ResourceExtensions', $false)
    if ($ext) {
        foreach ($m in $ext.GetMethods($flags) | Where-Object Name -eq 'ToPsObject') {
            foreach ($s in @(Get-IlStrings $m)) { $names.Add($s) }
        }
    }
    foreach ($t in $asm.GetTypes() | Where-Object { $_.FullName -like '*ResourceLockManagementCmdletBase*' }) {
        foreach ($m in $t.GetMethods($flags)) {
            if (@(Get-IlStrings $m) -contains 'LockId') { $names.Add('LockId') }
        }
    }
    @($names | Select-Object -Unique)
}

function Get-ElementType([type]$Type) {
    if ($Type.IsArray) { return $Type.GetElementType() }
    if ($Type.IsGenericType) { return $Type.GetGenericArguments()[0] }
    foreach ($i in $Type.GetInterfaces()) {
        if ($i.IsGenericType -and $i.GetGenericTypeDefinition() -eq [System.Collections.Generic.IEnumerable`1]) { return $i.GetGenericArguments()[0] }
    }
    $null
}
function Get-TypePropertyNames([type]$Type) {
    @($Type.GetProperties() | ForEach-Object { $_.Name })
}

# Each spec: the cmdlet's output type, the fixture objects (per subscription data) and the nested
# paths the collectors read. A path segment ending in [] is a list; its element type is checked.
$specs = @(
    @{ Name = 'Get-AzResourceGroup';    Type = 'Microsoft.Azure.Commands.ResourceManager.Cmdlets.SdkModels.PSResourceGroup'; Items = { param($s) $s.ResourceGroups }; Paths = @() }
    @{ Name = 'Get-AzResourceLock';     Type = '(lock)'; Items = { param($s) $s.Locks }; Paths = @() }
    @{ Name = 'Get-AzVM -Status';       Type = 'Microsoft.Azure.Commands.Compute.Models.PSVirtualMachineListStatus'; Items = { param($s) $s.Vms }
       Paths = @('StorageProfile', 'StorageProfile.OsDisk', 'StorageProfile.OsDisk.ManagedDisk', 'StorageProfile.OsDisk.Vhd',
                 'StorageProfile.DataDisks[]', 'StorageProfile.DataDisks[].ManagedDisk', 'StorageProfile.DataDisks[].Vhd') }
    @{ Name = 'Get-AzDisk';             Type = 'Microsoft.Azure.Commands.Compute.Automation.Models.PSDisk'; Items = { param($s) $s.Disks }; Paths = @('Sku') }
    @{ Name = 'Get-AzPublicIpAddress';  Type = 'Microsoft.Azure.Commands.Network.Models.PSPublicIpAddress'; Items = { param($s) $s.PublicIps }; Paths = @('IpConfiguration', 'Sku') }
    @{ Name = 'Get-AzNatGateway';       Type = 'Microsoft.Azure.Commands.Network.Models.PSNatGateway'; Items = { param($s) $s.NatGateways }; Paths = @('PublicIpAddresses[]') }
    @{ Name = 'Get-AzStorageAccount';   Type = 'Microsoft.Azure.Commands.Management.Storage.Models.PSStorageAccount'; Items = { param($s) $s.StorageAccounts }; Paths = @('Sku', 'NetworkRuleSet') }
    @{ Name = 'Get-AzKeyVault (list)';  Type = 'Microsoft.Azure.Commands.KeyVault.Models.PSKeyVaultIdentityItem'; Items = { param($s) $s.KeyVaults }; Paths = @() }
    @{ Name = 'Get-AzKeyVault -VaultName'; Type = 'Microsoft.Azure.Commands.KeyVault.Models.PSKeyVault'; Items = { param($s) if ($s.KvDetails) { $s.KvDetails.Values } }; Paths = @() }
    @{ Name = 'Get-AzKeyVaultSecret';   Type = 'Microsoft.Azure.Commands.KeyVault.Models.PSKeyVaultSecretIdentityItem'; Items = { param($s) foreach ($v in $s.KvSecrets.Values) { $v } }; Paths = @() }
    @{ Name = 'Get-AzKeyVaultCertificate'; Type = 'Microsoft.Azure.Commands.KeyVault.Models.PSKeyVaultCertificateIdentityItem'; Items = { param($s) foreach ($v in $s.KvCerts.Values) { $v } }; Paths = @() }
    @{ Name = 'Get-AzKeyVaultKey';      Type = 'Microsoft.Azure.Commands.KeyVault.Models.PSKeyVaultKeyIdentityItem'; Items = { param($s) foreach ($v in $s.KvKeys.Values) { $v } }; Paths = @() }
    @{ Name = 'Get-AzVirtualNetwork';   Type = 'Microsoft.Azure.Commands.Network.Models.PSVirtualNetwork'; Items = { param($s) $s.VNets }; Paths = @('Subnets[]', 'Subnets[].NetworkSecurityGroup') }
    @{ Name = 'Get-AzNetworkInterface'; Type = 'Microsoft.Azure.Commands.Network.Models.PSNetworkInterface'; Items = { param($s) $s.Nics }
       Paths = @('NetworkSecurityGroup', 'PrivateEndpoint', 'IpConfigurations[]', 'IpConfigurations[].Subnet') }
    @{ Name = 'Get-AzNetworkSecurityGroup'; Type = 'Microsoft.Azure.Commands.Network.Models.PSNetworkSecurityGroup'; Items = { param($s) $s.Nsgs }; Paths = @('SecurityRules[]') }
    @{ Name = 'Get-AzResource';         Type = 'Microsoft.Azure.Commands.ResourceManager.Cmdlets.SdkModels.PSResource'; Items = { param($s) foreach ($v in $s.Resources.Values) { $v } }; Paths = @() }
    @{ Name = 'Get-AzSecurityPricing';  Type = 'Microsoft.Azure.Commands.Security.Models.Pricings.PSSecurityPricing'; Items = { param($s) $s.Defender }; Paths = @() }
    @{ Name = 'Get-AzWebApp';           Type = 'Microsoft.Azure.Commands.WebApps.Models.PSSite'; Items = { param($s) $s.WebApps }; Paths = @() }
    @{ Name = 'Get-AzRoleAssignment';   Type = 'Microsoft.Azure.Commands.Resources.Models.Authorization.PSRoleAssignment'; Items = { param($s) $s.RoleAssignments }; Paths = @() }
)

$problems = New-Object System.Collections.Generic.List[string]
$checked = 0
$lockNames = $null

foreach ($spec in $specs) {
    $objects = New-Object System.Collections.Generic.List[object]
    foreach ($sub in $data.BySub.Values) {
        foreach ($o in @(& $spec.Items $sub)) { if ($null -ne $o) { $objects.Add($o) } }
    }

    if ($spec.Type -eq '(lock)') {
        if ($null -eq $lockNames) { $lockNames = @(Get-LockPropertyNames) }
        if ($lockNames.Count -eq 0) { $problems.Add("$($spec.Name): lock property names not found in Az.Resources"); continue }
        foreach ($o in $objects) {
            $checked++
            foreach ($p in $o.PSObject.Properties.Name) {
                if ($lockNames -notcontains $p) { $problems.Add("$($spec.Name): (top) has property '$p', which the Az.Resources lock object does not have") }
            }
        }
        continue
    }

    $type = Find-AzType $spec.Type
    if (-not $type) { $problems.Add("$($spec.Name): type $($spec.Type) not found"); continue }

    # Top level, then each nested path.
    $levels = @('') + @($spec.Paths)
    foreach ($path in $levels) {
        $values = $objects.ToArray()
        $t = $type
        $ok = $true
        if ($path) {
            foreach ($segment in $path.Split('.')) {
                $isList = $segment.EndsWith('[]')
                $name = $segment.TrimEnd('[', ']')
                $prop = $t.GetProperty($name, [System.Reflection.BindingFlags]'Public,Instance,IgnoreCase')
                if (-not $prop) { $problems.Add("$($spec.Name): $path is not a property of $($t.FullName)"); $ok = $false; break }
                $t = $prop.PropertyType
                $nullable = [Nullable]::GetUnderlyingType($t)
                if ($nullable) { $t = $nullable }
                $next = New-Object System.Collections.Generic.List[object]
                foreach ($v in $values) {
                    if ($null -eq $v -or $v.PSObject.Properties.Name -notcontains $name) { continue }
                    $child = $v.$name
                    if ($null -eq $child) { continue }
                    if ($isList) { foreach ($c in @($child)) { if ($null -ne $c) { $next.Add($c) } } }
                    else { $next.Add($child) }
                }
                if ($isList) {
                    $t = Get-ElementType $t
                    if (-not $t) { $problems.Add("$($spec.Name): $path is not a list on the Az type"); $ok = $false; break }
                }
                $values = @($next.ToArray())
            }
        }
        if (-not $ok) { continue }

        $realNames = Get-TypePropertyNames $t
        foreach ($v in $values) {
            if ($v -isnot [System.Management.Automation.PSCustomObject]) { continue }
            $checked++
            foreach ($p in $v.PSObject.Properties.Name) {
                $match = @($realNames | Where-Object { $_ -eq $p })
                if ($match.Count -eq 0) {
                    $where = '(top)'
                    if ($path) { $where = $path }
                    $problems.Add("$($spec.Name): $where has property '$p', which $($t.FullName) does not have")
                }
            }
        }
    }
}

$problems | ForEach-Object { 'PROBLEM ' + $_ }
"checked $checked objects"
