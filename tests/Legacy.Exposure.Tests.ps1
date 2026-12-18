# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
# Legacy 1.3.0 reports the same network, storage and public IP findings as the module. These checks
# read the legacy HTML directly, so the legacy logic is tested on its own and not only through the golden.
Describe 'Legacy script exposure checks' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        function script:Invoke-Legacy {
            param([string[]]$Variant = @('Base'))
            Register-AhcFictitiousTenant -Variant $Variant
            Mock Write-Host { }
            Mock Write-Warning { }
            Mock Out-File { $global:AhcLegacyExposureHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
            Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
            # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
            Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
            & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
            $global:AhcLegacyExposureHtml
        }
        # The body of one subscription A table, found by its id prefix.
        function script:Get-Table {
            param([string]$Html, [string]$Prefix)
            ([regex]::Match($Html, "<table id='$Prefix-aaaaaaaa[^']*'>(.*?)</table>", 'Singleline')).Groups[1].Value
        }
        # The text after a table title up to the next table-wrap, for sections that may have no rows.
        function script:Get-Section {
            param([string]$Html, [string]$Title)
            $start = $Html.IndexOf("data-subscription-id='aaaaaaaa")
            $chunk = $Html.Substring($start)
            $i = $chunk.IndexOf("<div class='table-title'>" + $Title + '</div>')
            if ($i -lt 0) { return '' }
            $rest = $chunk.Substring($i)
            $j = $rest.IndexOf("<div class='table-wrap'>")
            if ($j -lt 0) { return $rest }
            $rest.Substring(0, $j)
        }
    }
    AfterAll { Remove-Variable -Name AhcLegacyExposureHtml -Scope Global -ErrorAction SilentlyContinue }

    Context 'Base tenant' {
        BeforeAll { $script:Html = Invoke-Legacy }
        It 'skips the subnets that do not support a network security group' {
            $t = Get-Table -Html $script:Html -Prefix 'nsgsub'
            $t | Should -Match '<td>snet-legacy</td>'
            $t | Should -Not -Match 'GatewaySubnet'
            $t | Should -Not -Match 'AzureFirewallSubnet'
        }
        It 'lists a NIC only when neither it nor its subnet has a network security group' {
            $t = Get-Table -Html $script:Html -Prefix 'nsgnic'
            $t | Should -Match '<td>nic-legacy01</td>'
            $t | Should -Not -Match 'nic-app02'
            $t | Should -Not -Match 'pe-kv-prod-app'
        }
        It 'counts a public IP address used by a NAT gateway as attached' {
            $t = Get-Table -Html $script:Html -Prefix 'pip'
            $t | Should -Match '<td>pip-orphan01</td>'
            $t | Should -Not -Match 'pip-natgw01'
        }
        It 'lists a storage account as open only when public access is on and the firewall allows all' {
            $t = Get-Table -Html $script:Html -Prefix 'pubstg'
            $t | Should -Match '<td>stlegacy01</td>'
            $t | Should -Not -Match 'stprivate01'
            $t | Should -Not -Match 'stprodapp01'
            $t | Should -Match '<th>PublicNetworkAccess</th>\s*<th>DefaultAction</th>'
            $t | Should -Match '<td>Enabled \(default\)</td>\s*<td>Allow</td>'
        }
        It 'shows the real public network access value and the default action for every account' {
            $t = Get-Table -Html $script:Html -Prefix 'stg'
            $t | Should -Match '(?s)<td>stprivate01</td>(?:(?!</tr>).)*<td>Disabled</td>\s*<td>Allow</td>'
            $t | Should -Match '(?s)<td>stprodapp01</td>(?:(?!</tr>).)*<td>Enabled</td>\s*<td>Deny</td>'
        }
    }

    Context 'NAT gateway read denied in Contoso Production' {
        BeforeAll { $script:Html = Invoke-Legacy -Variant Base, NatReadDenied }
        It 'lists no public IP address for that subscription' {
            Get-Section -Html $script:Html -Title 'Compute - Unattached Public IPs' | Should -Not -Match 'pip-'
        }
        It 'warns about the subscription' {
            Should -Invoke Write-Warning -Scope Context -Times 1 -Exactly -ParameterFilter { $Message -like "*NAT gateways*Contoso Production*AuthorizationFailed*" }
        }
    }

    Context 'Virtual network read denied in Contoso Production' {
        BeforeAll { $script:Html = Invoke-Legacy -Variant Base, VNetReadDenied }
        It 'lists no NIC whose subnet could not be read' {
            Get-Section -Html $script:Html -Title 'Network - NICs without NSG' | Should -Not -Match 'nic-'
        }
        It 'warns about the virtual networks' {
            Should -Invoke Write-Warning -Scope Context -Times 1 -Exactly -ParameterFilter { $Message -like "*virtual networks*Contoso Production*AuthorizationFailed*" }
        }
    }
}
