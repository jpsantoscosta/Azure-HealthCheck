# Core only, like Legacy.Golden: on 5.1 a [pscustomobject] has no .Count, which the legacy script relies on.
# The legacy script counts the same locks as the module: a lock on the resource group itself or at
# subscription scope covers the group, and a lock on a single resource inside the group does not.
Describe 'Legacy script lock counting' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        $script:SubA = 'aaaaaaaa-0000-0000-0000-000000000001'

        # Real Az lock shape: ResourceGroupName is set for any lock inside a group, the level is under Properties.
        function script:New-TestLock {
            param([string]$Id, [string]$ResourceGroupName, [object]$Level = 'CanNotDelete')
            [pscustomobject]@{
                Name              = 'test-lock'
                ResourceGroupName = $ResourceGroupName
                LockId            = $Id
                ResourceId        = $Id
                Properties        = [pscustomobject]@{ level = $Level }
            }
        }
        # Resource groups listed in the subscription A lock table of the legacy HTML.
        function script:Get-LegacyUnlockedGroups {
            param([object[]]$Locks)
            Register-AhcFictitiousTenant
            $global:AhcTestLocks = $Locks
            Mock Get-AzResourceLock { $global:AhcTestLocks }
            Mock Write-Host { }
            Mock Write-Warning { }
            Mock Out-File { $global:AhcLegacyLocksHtml = $InputObject } -ParameterFilter { $FilePath -like '*Health Check script*' }
            Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\TEMP\Health Check script' }
            # The script writes to C:\TEMP. Join-Path fails on a system with no C: drive, so build the path here.
            Mock Join-Path { '{0}\{1}' -f $Path[0], $ChildPath } -ParameterFilter { $Path -contains 'C:\TEMP\Health Check script' }
            & "$PSScriptRoot/../Invoke-AzHealthCheck.ps1"
            $m = [regex]::Match($global:AhcLegacyLocksHtml, "<table id='gov-aaaaaaaa[^']*'>(.*?)</table>", 'Singleline')
            if (-not $m.Success) { return @() }
            @([regex]::Matches($m.Groups[1].Value, "<tr[^>]*>\s*<td>[^<]*</td>\s*<td>[^<]*</td>\s*<td>([^<]*)</td>") | ForEach-Object { $_.Groups[1].Value })
        }
    }
    AfterAll {
        Remove-Variable -Name AhcTestLocks, AhcLegacyLocksHtml -Scope Global -ErrorAction SilentlyContinue
    }

    It 'lists the group when the only lock is on a single resource inside it' {
        $groups = Get-LegacyUnlockedGroups @(
            New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Compute/virtualMachines/vm-app01/providers/Microsoft.Authorization/locks/vm-lock" 'rg-prod-app'
        )
        $groups | Should -Contain 'rg-prod-app'
        $groups.Count | Should -Be 3
    }
    It 'does not list the group when the lock is on the group itself' {
        $groups = Get-LegacyUnlockedGroups @(
            New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Authorization/locks/rg-lock" 'rg-prod-app'
        )
        $groups | Should -Not -Contain 'rg-prod-app'
        $groups.Count | Should -Be 2
    }
    It 'does not list the group when its lock level cannot be read' {
        $groups = Get-LegacyUnlockedGroups @(
            New-TestLock "/subscriptions/$script:SubA/resourceGroups/rg-prod-app/providers/Microsoft.Authorization/locks/rg-lock" 'rg-prod-app' $null
        )
        $groups | Should -Not -Contain 'rg-prod-app'
        $groups.Count | Should -Be 2
    }
}
