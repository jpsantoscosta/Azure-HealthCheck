# A check id that is not in the catalog would drop a failed read or an evaluated count from the
# evidence without a trace. The evidence builder refuses such ids, and the source may only name
# catalog ids.
Describe 'Check ids' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        $script:CatalogIds = @(InModuleScope AzHealthCheck { (Get-AhcCatalog).checks | ForEach-Object { [string]$_.id } })

        function script:New-TestResults {
            InModuleScope AzHealthCheck {
                $sub = [pscustomobject]@{ Id = 'cccccccc-0000-0000-0000-000000000003'; Name = 'Contoso Quiet'; State = 'Enabled' }
                New-AhcResults -TenantId '11111111-1111-1111-1111-111111111111' -UserName 'consultant@contoso.example' -RunTime ([datetime]'2026-12-17T09:00:00Z') -Subscriptions @($sub) -Settings @{}
            }
        }
    }

    It 'builds evidence when every id is in the catalog' {
        $r = New-TestResults
        InModuleScope AzHealthCheck -Parameters @{ R = $r } {
            param($R)
            Add-AhcNotAssessed -Results $R -CheckIds @('SEC-003') -SubscriptionId 'cccccccc-0000-0000-0000-000000000003' -Scope 'pricings' -Reason 'Forbidden'
            Add-AhcEvaluated -Results $R -CheckId 'SEC-003' -Count 2
            { ConvertTo-AhcEvidence -Results $R -Catalog (Get-AhcCatalog) } | Should -Not -Throw
        }
    }
    It 'refuses a failed read that names an id the catalog does not have' {
        $r = New-TestResults
        InModuleScope AzHealthCheck -Parameters @{ R = $r } {
            param($R)
            Add-AhcNotAssessed -Results $R -CheckIds @('SEC-003', 'SEC-099') -SubscriptionId 'cccccccc-0000-0000-0000-000000000003' -Scope 'pricings' -Reason 'Forbidden'
            { ConvertTo-AhcEvidence -Results $R -Catalog (Get-AhcCatalog) } | Should -Throw '*SEC-099*'
        }
    }
    It 'refuses an evaluated count for an id the catalog does not have' {
        $r = New-TestResults
        InModuleScope AzHealthCheck -Parameters @{ R = $r } {
            param($R)
            Add-AhcEvaluated -Results $R -CheckId 'NET-099' -Count 1
            { ConvertTo-AhcEvidence -Results $R -Catalog (Get-AhcCatalog) } | Should -Throw '*NET-099*'
        }
    }
    It 'names only catalog ids in -CheckIds and -CheckId arguments in the source' {
        $src = Join-Path $PSScriptRoot '../src/AzHealthCheck'
        $found = New-Object System.Collections.Generic.List[object]
        foreach ($file in Get-ChildItem -Path $src -Recurse -Include *.ps1, *.psm1) {
            $text = [System.IO.File]::ReadAllText($file.FullName)
            # The argument is a single quoted id or an @( ... ) list of them.
            foreach ($m in [regex]::Matches($text, "-CheckIds?\s+(@\([^)]*\)|'[^']*')")) {
                foreach ($q in [regex]::Matches($m.Groups[1].Value, "'([^']*)'")) {
                    $found.Add([pscustomobject]@{ File = $file.Name; Id = $q.Groups[1].Value })
                }
            }
            # The HTML renderer names the checks behind each section through its $naFor block.
            foreach ($m in [regex]::Matches($text, "&\s*\`$naFor\s+([^)]*)\)")) {
                foreach ($q in [regex]::Matches($m.Groups[1].Value, "'([^']*)'")) {
                    $found.Add([pscustomobject]@{ File = $file.Name; Id = $q.Groups[1].Value })
                }
            }
        }
        $found.Count | Should -BeGreaterThan 40
        $unknown = @($found | Where-Object { $script:CatalogIds -notcontains $_.Id } | ForEach-Object { "$($_.File): $($_.Id)" })
        $unknown | Should -BeNullOrEmpty
    }
    It 'gives every catalog check at least one section in the HTML' {
        $html = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '../src/AzHealthCheck/Private/Html/ConvertTo-AhcHtml.ps1'))
        $ids = @([regex]::Matches($html, "&\s*\`$naFor\s+([^)]*)\)") | ForEach-Object { [regex]::Matches($_.Groups[1].Value, "'([^']*)'") | ForEach-Object { $_.Groups[1].Value } })
        # GOV-001 lists the subscriptions, which have no section of their own.
        $missing = @($script:CatalogIds | Where-Object { $_ -ne 'GOV-001' -and $ids -notcontains $_ })
        $missing | Should -BeNullOrEmpty
    }
}
