# A section whose Azure read failed must not show the "no rows" tick, and a subscription with a
# failed read must not count as healthy. The HTML changes only when a read failed, so the Base
# tenant still matches the golden (Module.Golden.Tests.ps1).
Describe 'HTML for checks that were not assessed' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:Tick = '&#10003; No rows to display for this section.'

        function script:Get-Html {
            param([string[]]$Variant)
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant $Variant
            InModuleScope AzHealthCheck {
                $r = Invoke-AhcCollection -Settings @{}
                ConvertTo-AhcHtml -Results $r
            }
        }
        # The HTML of one table section (table-wrap div), found by its title inside one subscription.
        function script:Get-Section {
            param([string]$Html, [string]$Title, [string]$Sub = 'aaaaaaaa')
            $start = $Html.IndexOf("<div class='section sub-section' data-subscription-id='$Sub")
            if ($start -lt 0) { return '' }
            $end = $Html.IndexOf("<div class='section sub-section'", $start + 10)
            if ($end -lt 0) { $end = $Html.IndexOf("<div class='footer'>", $start) }
            $chunk = $Html.Substring($start, $end - $start)
            $titleTag = "<div class='table-title'>" + [System.Net.WebUtility]::HtmlEncode($Title) + '</div>'
            $found = @($chunk -split "<div class='table-wrap'>" | Where-Object { $_.Contains($titleTag) })
            if ($found.Count -eq 0) { return '' }
            $found[0]
        }
        # A number shown on a summary card, by span id; $null when the span is not there.
        function script:Get-Summary {
            param([string]$Html, [string]$Id)
            $m = [regex]::Match($Html, "<span id='$Id'>(\d+)</span>")
            if ($m.Success) { [int]$m.Groups[1].Value } else { $null }
        }
        # The subscription header line.
        function script:Get-SubHeader {
            param([string]$Html, [string]$SubName)
            ([regex]::Match($Html, "<div class='sub-header'><strong>Subscription:</strong> $([regex]::Escape($SubName))[^\n]*")).Value
        }
    }

    Context 'Base tenant, every read works' {
        BeforeAll { $script:Html = Get-Html -Variant Base }
        It 'shows no not-assessed text or marker' {
            $script:Html | Should -Not -Match 'Not assessed:'
            $script:Html | Should -Not -Match 'Not fully assessed'
            $script:Html | Should -Not -Match 'data-not-assessed'
        }
        It 'shows no not-assessed share on the cards and no recount for it in the page script' {
            $script:Html | Should -Not -Match 'summary-(subs|rg|vm)-na'
            $script:Html | Should -Not -Match 'data-(rg|vm)-unknown'
        }
    }

    Context 'Lock read denied in Contoso Production' {
        BeforeAll { $script:Html = Get-Html -Variant Base, LockReadDenied }
        It 'counts the groups whose locks could not be read as not assessed, not ok' {
            # Contoso Production has 3 groups and its lock read failed; Fabrikam has 1 group without a lock.
            $script:Html | Should -Match "data-subscription-id='aaaaaaaa-0000-0000-0000-000000000001'[^>]* data-rg-unknown='3'"
            Get-Summary -Html $script:Html -Id 'summary-rg-bad'  | Should -Be 25
            Get-Summary -Html $script:Html -Id 'summary-rg-na'   | Should -Be 75
            Get-Summary -Html $script:Html -Id 'summary-rg-good' | Should -Be 0
        }
        It 'recounts the not-assessed shares in the page script, which runs when the page loads' {
            $script:Html | Should -Match 'data-rg-unknown'
            $script:Html | Should -Match 'setText\("summary-rg-na", rgNaP\)'
            $script:Html | Should -Match 'setText\("summary-vm-na", vmNaP\)'
        }
        It 'replaces the tick in the lock section with the reason' {
            $sec = Get-Section -Html $script:Html -Title 'Governance - Resource group locks'
            $sec | Should -Not -BeNullOrEmpty
            $sec | Should -Match 'Not assessed: AuthorizationFailed'
            $sec | Should -Not -Match '&#10003;'
        }
        It 'leaves the lock section of the other subscription alone' {
            $sec = Get-Section -Html $script:Html -Title 'Governance - Resource group locks' -Sub 'bbbbbbbb'
            $sec | Should -Not -Match 'Not assessed'
        }
        It 'marks the Contoso Production header only' {
            Get-SubHeader -Html $script:Html -SubName 'Contoso Production' | Should -Match 'Not fully assessed'
            Get-SubHeader -Html $script:Html -SubName 'Contoso Development' | Should -Not -Match 'Not fully assessed'
            $script:Html | Should -Match "data-subscription-id='aaaaaaaa-0000-0000-0000-000000000001'[^>]*data-not-assessed='1'"
        }
    }

    Context 'Backup vault read denied in Contoso Production' {
        BeforeAll { $script:Html = Get-Html -Variant Base, VaultReadDenied }
        It 'counts the VMs whose backup could not be read as not assessed, not ok' {
            # Contoso Production has 2 VMs and no other subscription has any.
            $script:Html | Should -Match "data-subscription-id='aaaaaaaa-0000-0000-0000-000000000001'[^>]* data-vm-unknown='2'"
            Get-Summary -Html $script:Html -Id 'summary-vm-bad'  | Should -Be 0
            Get-Summary -Html $script:Html -Id 'summary-vm-na'   | Should -Be 100
            Get-Summary -Html $script:Html -Id 'summary-vm-good' | Should -Be 0
        }
        It 'leaves the resource group card without a not-assessed share' {
            Get-Summary -Html $script:Html -Id 'summary-rg-na' | Should -BeNullOrEmpty
        }
    }

    Context 'VM read denied in Contoso Production' {
        BeforeAll { $script:Html = Get-Html -Variant Base, VmReadDenied }
        It 'shows the reason in each VM section instead of the tick' {
            foreach ($title in 'Compute - Virtual machines without backup', 'Compute - VMs with legacy disk types (HDD / unmanaged)',
                               'Compute - VMs with high CPU (P95 over last 7 days)', 'Compute - VMs in stopped state (not deallocated)') {
                $sec = Get-Section -Html $script:Html -Title $title
                $sec | Should -Not -BeNullOrEmpty -Because "section $title"
                $sec | Should -Match 'Not assessed:' -Because "section $title"
                $sec | Should -Not -Match '&#10003;' -Because "section $title"
            }
        }
        It 'keeps the tagging rows and says the VM part was not read' {
            $sec = Get-Section -Html $script:Html -Title 'Tagging gaps - resource groups and VMs'
            $sec | Should -Match '<td>rg-'
            $sec | Should -Match 'Not fully assessed:'
        }
    }

    Context 'Secrets denied in one vault' {
        BeforeAll { $script:Html = Get-Html -Variant Base, SecretsDenied }
        It 'shows the reason and the vault scope in the expiry section' {
            $sec = Get-Section -Html $script:Html -Title 'Key Vault objects expiring in next 90 days'
            $sec | Should -Match 'Not assessed: Forbidden'
            $sec | Should -Match 'kv-prod-app/secrets'
            $sec | Should -Not -Match '&#10003;'
        }
        It 'leaves the vault configuration section as it was' {
            $sec = Get-Section -Html $script:Html -Title 'Key Vaults - configuration'
            $sec | Should -Match '<td>kv-prod-app</td>'
            $sec | Should -Not -Match 'Not'
        }
    }

    Context 'A subscription with no findings and a failed read' {
        BeforeAll {
            $script:Html = InModuleScope AzHealthCheck {
                $sub = [pscustomobject]@{ Id = 'cccccccc-0000-0000-0000-000000000003'; Name = 'Contoso Quiet'; State = 'Enabled'; TenantId = '11111111-1111-1111-1111-111111111111' }
                $r = New-AhcResults -TenantId '11111111-1111-1111-1111-111111111111' -UserName 'consultant@contoso.example' -RunTime ([datetime]'2026-12-17T09:00:00Z') -Subscriptions @($sub) -Settings @{}
                $r.Totals[$sub.Id] = @{ Rg = 0; Vm = 0; Storage = 0 }
                Add-AhcNotAssessed -Results $r -CheckIds @('SEC-003') -SubscriptionId $sub.Id -Scope 'pricings' -Reason 'Forbidden'
                Add-AhcSubscriptionStats -Results $r -Subscription $sub
                ConvertTo-AhcHtml -Results $r
            }
        }
        It 'does not count the subscription as healthy' {
            $script:Html | Should -Match "<span id='summary-subs-good'>0</span>% healthy"
            $script:Html | Should -Match "<span id='summary-subs-na'>100</span>% not fully assessed"
            $script:Html | Should -Match "<span id='summary-subs-bad'>0</span>% affected"
        }
        It 'keeps the subscription out of the healthy count when the page recounts' {
            $script:Html | Should -Match 'data-not-assessed'
            $script:Html | Should -Match 'var subsNa = 0;'
            $script:Html | Should -Match 'subsNa\+\+'
            $script:Html | Should -Match 'setText\("summary-subs-na"'
        }
    }

    Context 'A subscription with no findings and no failed read' {
        BeforeAll {
            $script:Html = InModuleScope AzHealthCheck {
                $sub = [pscustomobject]@{ Id = 'cccccccc-0000-0000-0000-000000000003'; Name = 'Contoso Quiet'; State = 'Enabled'; TenantId = '11111111-1111-1111-1111-111111111111' }
                $r = New-AhcResults -TenantId '11111111-1111-1111-1111-111111111111' -UserName 'consultant@contoso.example' -RunTime ([datetime]'2026-12-17T09:00:00Z') -Subscriptions @($sub) -Settings @{}
                $r.Totals[$sub.Id] = @{ Rg = 0; Vm = 0; Storage = 0 }
                Add-AhcSubscriptionStats -Results $r -Subscription $sub
                ConvertTo-AhcHtml -Results $r
            }
        }
        It 'counts it as healthy and shows no not-assessed share' {
            $script:Html | Should -Match "<span id='summary-subs-good'>100</span>% healthy"
            $script:Html | Should -Not -Match 'summary-subs-na'
            $script:Html | Should -Not -Match 'subsNa'
        }
    }
}
