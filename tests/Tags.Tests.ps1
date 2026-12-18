# Azure treats tag names as case-insensitive, but the Az cmdlets return them in collections that
# compare keys with case. A required tag must match whatever case the resource uses.
Describe 'Required tags' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{ RequiredTags = @('environment', 'OWNER') } }
        $script:Gaps = $script:R.Rows.TaggingGap.ToArray()
    }
    It 'finds a resource group tag whatever its case' {
        @($script:Gaps | Where-Object ResourceName -eq 'rg-prod-app').Count | Should -Be 0
        @($script:Gaps | Where-Object ResourceName -eq 'rg-prod-data')[0].MissingTags | Should -Be 'OWNER'
    }
    It 'finds a VM tag whatever its case' {
        @($script:Gaps | Where-Object ResourceName -eq 'vm-app01').Count | Should -Be 0
        @($script:Gaps | Where-Object ResourceName -eq 'vm-legacy01')[0].MissingTags | Should -Be 'environment, OWNER'
    }
}

# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
Describe 'Legacy script required tags' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Register-AhcFictitiousTenant
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Out-File { $global:AhcLegacyTagsHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
        # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
        Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
        & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1" -RequiredTags 'environment', 'OWNER'
        $m = [regex]::Match($global:AhcLegacyTagsHtml, "<table id='tag-aaaaaaaa[^']*'>(.*?)</table>", 'Singleline')
        $script:TagTable = $m.Groups[1].Value
    }
    AfterAll { Remove-Variable -Name AhcLegacyTagsHtml -Scope Global -ErrorAction SilentlyContinue }
    It 'finds resource group and VM tags whatever their case' {
        $script:TagTable | Should -Not -Match '<td>rg-prod-app</td>\s*<td>uksouth</td>'
        $script:TagTable | Should -Not -Match '<td>vm-app01</td>'
        $script:TagTable | Should -Match '<td>rg-prod-data</td>\s*<td>rg-prod-data</td>\s*<td>uksouth</td>\s*<td>OWNER</td>'
    }
}
