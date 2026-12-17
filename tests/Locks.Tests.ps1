Describe 'Resource lock reading' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'

        # Lock objects in the real Az shape only: the level is under Properties, with no top-level Level.
        function script:New-TestLock {
            param([string]$Id, [object]$Level = 'CanNotDelete')
            [pscustomobject]@{
                Name       = 'test-lock'
                LockId     = $Id
                ResourceId = $Id
                Properties = [pscustomobject]@{ level = $Level }
            }
        }
        function script:Get-GovA {
            param($R)
            @($R.Rows.Gov | Where-Object SubscriptionId -like 'aaaaaaaa*')
        }
    }
    AfterAll { Remove-Variable -Name AhcTestLocks -Scope Global -ErrorAction SilentlyContinue }

    Context 'Lock on rg-prod-app at resource group scope only' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $global:AhcTestLocks = @(New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Authorization/locks/lock-delete")
            Mock Get-AzResourceLock { $global:AhcTestLocks } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
            $script:Gov = Get-GovA $script:R
        }
        It 'does not list rg-prod-app' {
            $script:Gov.ResourceGroup | Should -Not -Contain 'rg-prod-app'
        }
        It 'lists the other groups with LockLevels None' {
            @($script:Gov).Count | Should -Be 2
            @($script:Gov | Where-Object LockLevels -ne 'None').Count | Should -Be 0
            $script:Gov.ResourceGroup | Should -Contain 'rg-prod-data'
            $script:Gov.ResourceGroup | Should -Contain 'rg-shared'
        }
        It 'calls Get-AzResourceLock without -AtSubscriptionLevel' {
            Should -Invoke Get-AzResourceLock -ModuleName AzHealthCheck -Scope Context -ParameterFilter { -not $AtSubscriptionLevel }
            Should -Invoke Get-AzResourceLock -ModuleName AzHealthCheck -Scope Context -Times 0 -Exactly -ParameterFilter { $AtSubscriptionLevel }
        }
    }

    Context 'Lock at subscription scope only' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $global:AhcTestLocks = @(New-TestLock "/subscriptions/$script:SubA/providers/Microsoft.Authorization/locks/sub-lock" 'ReadOnly')
            Mock Get-AzResourceLock { $global:AhcTestLocks } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'lists no group in subscription A' {
            @(Get-GovA $script:R).Count | Should -Be 0
        }
        It 'records nothing as not assessed' {
            @($script:R.NotAssessed | Where-Object { 'GOV-002' -in $_.CheckIds }).Count | Should -Be 0
        }
    }

    Context 'Lock on a single resource inside rg-prod-app only' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $global:AhcTestLocks = @(New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Compute/virtualMachines/vm-app01/providers/Microsoft.Authorization/locks/vm-lock")
            Mock Get-AzResourceLock { $global:AhcTestLocks } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
            $script:Gov = Get-GovA $script:R
        }
        It 'still lists rg-prod-app' {
            $script:Gov.ResourceGroup | Should -Contain 'rg-prod-app'
        }
        It 'lists all three groups' {
            @($script:Gov).Count | Should -Be 3
        }
    }

    Context 'Resource group scope lock plus subscription scope lock' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $global:AhcTestLocks = @(
                New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Authorization/locks/rg-lock" 'CanNotDelete'
                New-TestLock "/SUBSCRIPTIONS/$script:SubA/providers/Microsoft.Authorization/locks/sub-lock" 'ReadOnly'
            )
            Mock Get-AzResourceLock { $global:AhcTestLocks } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
        }
        It 'lists no group, since the subscription lock covers all of them' {
            @(Get-GovA $script:R).Count | Should -Be 0
        }
    }

    Context 'Lock on rg-prod-app whose level cannot be read' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck
            $global:AhcTestLocks = @(New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Authorization/locks/rg-lock" $null)
            Mock Get-AzResourceLock { $global:AhcTestLocks } -ModuleName AzHealthCheck
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
            $script:Gov = Get-GovA $script:R
        }
        It 'still counts the lock and does not list rg-prod-app' {
            $script:Gov.ResourceGroup | Should -Not -Contain 'rg-prod-app'
            @($script:Gov).Count | Should -Be 2
        }
    }

    Context 'Lock on a subscription-level resource, outside any resource group' {
        BeforeAll {
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant 'Base', 'SubscriptionResourceLock'
            $script:R = InModuleScope AzHealthCheck { Invoke-AhcCollection -Settings @{} }
            $script:Gov = Get-GovA $script:R
        }
        It 'lists the same groups as the Base fixture' {
            @($script:Gov).Count | Should -Be 2
            $script:Gov.ResourceGroup | Should -Contain 'rg-prod-data'
            $script:Gov.ResourceGroup | Should -Contain 'rg-shared'
        }
    }
}
