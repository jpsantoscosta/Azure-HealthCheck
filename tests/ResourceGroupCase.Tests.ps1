# Get-AzVM and Get-AzDisk return the resource group name in upper case, while Get-AzResourceGroup
# returns it as the group was created. Compute rows show the name from the resource group list, so a
# group reads the same in every table of the report.
Describe 'Resource group name case in compute rows' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck

        function script:Get-ComputeRowsA {
            param($R)
            foreach ($table in 'Vm', 'VmStopped', 'TaggingGap', 'VmDiskModern', 'VmCpuHigh', 'Disk') {
                @($R.Rows.$table | Where-Object SubscriptionId -like 'aaaaaaaa*')
            }
        }
    }

    Context 'VMs and disks give their group in upper case' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant 'Base', 'UpperCaseComputeRg'
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'shows the stopped VM in its group as the group list names it' {
            ($script:R.Rows.VmStopped | Where-Object VMName -eq 'vm-legacy01').ResourceGroup | Should -BeExactly 'rg-prod-data'
        }
        It 'shows the unattached disk in its group as the group list names it' {
            ($script:R.Rows.Disk | Where-Object DiskName -eq 'disk-orphan01').ResourceGroup | Should -BeExactly 'rg-prod-data'
        }
        It 'leaves no upper case group name in any compute row' {
            @(Get-ComputeRowsA $script:R | Where-Object { $_.ResourceGroup -cmatch '[A-Z]' }).ResourceGroup | Should -BeNullOrEmpty
        }
    }

    Context 'The resource group list cannot be read' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant 'Base', 'UpperCaseComputeRg'
            Mock Get-AzResourceGroup { throw 'AuthorizationFailed' } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'keeps the name the VM gives' {
            ($script:R.Rows.VmStopped | Where-Object VMName -eq 'vm-legacy01').ResourceGroup | Should -BeExactly 'RG-PROD-DATA'
        }
    }
}
