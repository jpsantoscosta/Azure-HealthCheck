# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
# The legacy script reads Key Vault flags per vault and App Service access from the site resource,
# and reports a failed read with a warning instead of a finding.
Describe 'Legacy script when a Key Vault cannot be read' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant -Variant 'Base', 'KvDetailDenied'
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Out-File { $global:AhcLegacyReadsHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
        Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    AfterAll { Remove-Variable -Name AhcLegacyReadsHtml -Scope Global -ErrorAction SilentlyContinue }
    It 'shows the flags of that vault as Unknown' {
        $global:AhcLegacyReadsHtml | Should -Match '<td>kv-legacy</td>\s*<td>uksouth</td>\s*<td>Unknown</td>\s*<td>Unknown</td>'
    }
    It 'does not count it as a vault without purge protection' {
        # The KeyVault count is vaults without purge protection plus objects expiring within 60 days (one secret).
        $global:AhcLegacyReadsHtml | Should -Match '"Category":"KeyVault","Count":1\b'
        $global:AhcLegacyReadsHtml | Should -Match '"Subscription":"Contoso Production"[^}]*"KeyVault":1\b'
    }
    It 'warns about the vault' {
        Should -Invoke Write-Warning -Scope Describe -Times 1 -Exactly -ParameterFilter { $Message -like "*Key Vault 'kv-legacy'*Forbidden*" }
    }
    It 'reads each vault with its name and resource group' {
        Should -Invoke Get-AzKeyVault -Scope Describe -Times 1 -Exactly -ParameterFilter { $VaultName -eq 'kv-prod-app' -and $ResourceGroupName -eq 'rg-prod-app' }
    }
}

Describe 'Legacy script when the App Service site resources cannot be read' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant -Variant 'Base', 'SiteAccessDenied'
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Out-File { $global:AhcLegacyReadsHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
        Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
    }
    AfterAll { Remove-Variable -Name AhcLegacyReadsHtml -Scope Global -ErrorAction SilentlyContinue }
    It 'lists no App Service for that subscription' {
        $global:AhcLegacyReadsHtml | Should -Not -Match 'app-prod-web'
    }
    It 'warns about the subscription' {
        Should -Invoke Write-Warning -Scope Describe -Times 1 -Exactly -ParameterFilter { $Message -like "*App Service*Contoso Production*AuthorizationFailed*" }
    }
}
