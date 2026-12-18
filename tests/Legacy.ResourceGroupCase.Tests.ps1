# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
# The legacy script shows compute rows with the resource group name from Get-AzResourceGroup, like the
# module, although Get-AzVM and Get-AzDisk return it in upper case.
Describe 'Legacy script resource group name case' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1

        function script:Get-LegacyHtml {
            Mock Write-Host { }
            Mock Write-Warning { }
            Mock Out-File { $global:AhcLegacyCaseHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
            Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
            # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
            Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
            & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
            $global:AhcLegacyCaseHtml
        }
    }
    AfterAll {
        Remove-Variable -Name AhcLegacyCaseHtml -Scope Global -ErrorAction SilentlyContinue
    }

    It 'shows no group name in upper case when VMs and disks give it that way' {
        Register-AhcFictitiousTenant -Variant 'Base', 'UpperCaseComputeRg'
        $html = Get-LegacyHtml
        $html | Should -Match 'disk-orphan01'
        $html | Should -Not -MatchExactly 'RG-PROD-'
    }
    It 'keeps the name the VM gives when the group list is empty' {
        Register-AhcFictitiousTenant -Variant 'Base', 'UpperCaseComputeRg'
        Mock Get-AzResourceGroup { }
        $html = Get-LegacyHtml
        $html | Should -MatchExactly 'RG-PROD-DATA'
    }
}
