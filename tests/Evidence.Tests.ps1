Describe 'Get-AhcCheckStatus' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
    }
    It 'derives <Expected> for <Kind> with <Rows> rows, <Na> not assessed and <Ev> evaluated' -ForEach @(
        @{ Kind = 'check'; Rows = 2; Na = 1; Ev = 5; Expected = 'Fail' }
        @{ Kind = 'check'; Rows = 0; Na = 1; Ev = 5; Expected = 'NotAssessed' }
        @{ Kind = 'check'; Rows = 0; Na = 0; Ev = 0; Expected = 'NotApplicable' }
        @{ Kind = 'check'; Rows = 0; Na = 0; Ev = 5; Expected = 'Pass' }
        @{ Kind = 'inventory'; Rows = 0; Na = 1; Ev = $null; Expected = 'NotAssessed' }
        @{ Kind = 'inventory'; Rows = 0; Na = 0; Ev = $null; Expected = 'Info' }
        @{ Kind = 'inventory'; Rows = 3; Na = 1; Ev = $null; Expected = 'Info' }
    ) {
        InModuleScope AzHealthCheck -Parameters $_ {
            param($Kind, $Rows, $Na, $Ev, $Expected)
            Get-AhcCheckStatus -Kind $Kind -RowCount $Rows -NotAssessedCount $Na -Evaluated $Ev | Should -Be $Expected
        }
    }
}

Describe 'Evidence for the Base tenant' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        Mock Write-Host { } -ModuleName AzHealthCheck
        $script:Repo = Join-Path $PSScriptRoot '..'
        $script:Golden = Join-Path $PSScriptRoot 'golden/fictitious-tenant.html'
        $script:Catalog = InModuleScope AzHealthCheck { Get-AhcCatalog }
        $script:Result = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'ev out')
        $script:Raw = [System.IO.File]::ReadAllText($script:Result.EvidencePath, [System.Text.Encoding]::UTF8)
        $script:E = $script:Raw | ConvertFrom-Json
    }
    It 'validates against the schema' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
        $script:Raw | Test-Json -SchemaFile (Join-Path $script:Repo 'schemas/evidence.schema.json') | Should -BeTrue
    }
    It 'reports <Id> as <Status> with <Evaluated> evaluated and <Rows> rows' -ForEach @(
        @{ Id = 'GOV-001'; Status = 'Info'; Evaluated = 2; Rows = 2 }
        @{ Id = 'GOV-002'; Status = 'Fail'; Evaluated = 4; Rows = 3 }
        @{ Id = 'GOV-003'; Status = 'Fail'; Evaluated = 6; Rows = 2 }
        @{ Id = 'CMP-001'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'CMP-002'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'CMP-005'; Status = 'Fail'; Evaluated = 2; Rows = 1 }
        @{ Id = 'STG-001'; Status = 'Info'; Evaluated = 3; Rows = 3 }
        @{ Id = 'STG-004'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'STG-005'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'NET-001'; Status = 'Fail'; Evaluated = 2; Rows = 1 }
        @{ Id = 'NET-002'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'NET-003'; Status = 'Fail'; Evaluated = 1; Rows = 1 }
        @{ Id = 'BCR-001'; Status = 'Fail'; Evaluated = 2; Rows = 1 }
        @{ Id = 'SEC-002'; Status = 'Fail'; Evaluated = 2; Rows = 1 }
        @{ Id = 'SEC-003'; Status = 'Fail'; Evaluated = 3; Rows = 2 }
        @{ Id = 'SEC-006'; Status = 'Fail'; Evaluated = 3; Rows = 1 }
        @{ Id = 'SEC-007'; Status = 'Fail'; Evaluated = 2; Rows = 1 }
    ) {
        $c = $script:E.checks | Where-Object id -eq $Id
        $c.status | Should -Be $Status
        $c.counts.evaluated | Should -Be $Evaluated
        @($c.rows).Count | Should -Be $Rows
        $c.counts.rows | Should -Be $Rows
    }
    It 'leaves the evaluated count null for GOV-004 and CMP-006 only' {
        foreach ($c in $script:E.checks) {
            if ($c.id -in 'GOV-004', 'CMP-006') { $c.counts.evaluated | Should -BeNullOrEmpty }
            else { $c.counts.evaluated | Should -Not -BeNullOrEmpty }
        }
    }
    It 'lists every catalog check in catalog order' {
        @($script:E.checks.id) | Should -Be @($script:Catalog.checks.id)
    }
    It 'puts exactly the catalog columns in every row' {
        foreach ($c in $script:E.checks) {
            $cols = @(($script:Catalog.checks | Where-Object id -eq $c.id).evidenceColumns)
            foreach ($r in @($c.rows)) {
                @($r.values.PSObject.Properties.Name) | Should -Be $cols
            }
        }
    }
    It 'gives every row a subscription id and a resource id' {
        foreach ($c in $script:E.checks) {
            foreach ($r in @($c.rows)) {
                $r.subscriptionId | Should -Match '^[a-f0-9]{8}-0000-0000-0000-00000000000[12]$'
                $r.resourceId | Should -Match '^/subscriptions/'
            }
        }
    }
    It 'uses the subscription as the resource for GOV-001 and SEC-007, and the vault for SEC-002' {
        $gov = ($script:E.checks | Where-Object id -eq 'GOV-001').rows
        @($gov.resourceId) | Should -Contain '/subscriptions/aaaaaaaa-0000-0000-0000-000000000001'
        ($gov | Where-Object subscriptionId -like 'aaaaaaaa*').values.State | Should -Be 'Enabled'
        (($script:E.checks | Where-Object id -eq 'SEC-007').rows | Where-Object subscriptionId -like 'bbbbbbbb*').resourceId |
            Should -Be '/subscriptions/bbbbbbbb-0000-0000-0000-000000000002'
        (($script:E.checks | Where-Object id -eq 'SEC-002').rows).resourceId |
            Should -Be '/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-prod-app/providers/Microsoft.KeyVault/vaults/kv-prod-app'
    }
    It 'writes dates as ISO 8601 text, never as /Date(...)/' {
        $script:Raw | Should -Not -Match 'Date\('
        $script:Raw | Should -Match '"ExpiresOn":\s*"2027-01-16T00:00:00Z"'
    }
    It 'stamps tool, catalog and run' {
        $script:E.schemaVersion | Should -Be '1.0'
        $script:E.tool.name | Should -Be 'AzHealthCheck'
        $script:E.tool.version | Should -Be '2.0.0'
        $script:E.catalog.version | Should -Be '1.0.1'
        $script:Raw | Should -Match '"startedUtc":\s*"2026-12-17T09:00:00Z"'
        $script:E.run.tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
        $script:E.run.executedBy | Should -Be 'consultant@contoso.example'
        $script:E.run.pseudonymised | Should -BeFalse
        $script:E.run.criteria | Should -BeNullOrEmpty
        $script:E.run.parameters.cpuHighThresholdPercent | Should -Be 80
        $script:E.run.parameters.cpuTopNPerSubscription | Should -Be 20
        @($script:E.run.parameters.requiredTags).Count | Should -Be 0
        $script:Raw | Should -Match '"requiredTags":\s*\[\s*\]'
    }
    It 'names the file after the HTML report' {
        $script:Result.EvidencePath | Should -Be ($script:Result.HtmlPath -replace '\.html$', '.evidence.json')
    }
    It 'writes UTF-8 without a byte order mark' {
        $bytes = [System.IO.File]::ReadAllBytes($script:Result.EvidencePath)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
    }
    It 'still matches the golden HTML' {
        Assert-AhcGoldenHtml -Actual (Get-Content $script:Result.HtmlPath -Raw) -GoldenPath $script:Golden
    }
    It 'does not show ResourceId in the HTML tables' {
        (Get-Content $script:Result.HtmlPath -Raw) | Should -Not -Match '<th>ResourceId</th>'
    }
    It 'matches the committed sample evidence' {
        # Compares parsed content, because Windows PowerShell 5.1 and PowerShell 7 escape JSON text differently.
        $sample = Get-Content (Join-Path $script:Repo 'examples/sample-evidence.json') -Raw | ConvertFrom-Json
        ConvertTo-Json -Depth 20 -Compress -InputObject $script:E |
            Should -Be (ConvertTo-Json -Depth 20 -Compress -InputObject $sample)
    }
}

Describe 'Evidence edge cases' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/helpers/Golden.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
        function script:Get-Evidence {
            param([string[]]$Variant, [string]$Name)
            Register-AhcFictitiousTenant -ModuleName AzHealthCheck -Variant $Variant
            $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive $Name)
            $raw = [System.IO.File]::ReadAllText($r.EvidencePath, [System.Text.Encoding]::UTF8)
            [pscustomobject]@{ Raw = $raw; E = ($raw | ConvertFrom-Json); Result = $r }
        }
    }
    It 'keeps arrays for a single subscription and a single row' {
        $x = Get-Evidence -Variant Base, SingleSub -Name single
        $x.E.run.subscriptions -is [array] | Should -BeTrue
        @($x.E.run.subscriptions).Count | Should -Be 1
        $x.Raw | Should -Match '"subscriptions":\s*\['
        $x.Raw | Should -Match '"rows":\s*\['
        $gov1 = $x.E.checks | Where-Object id -eq 'GOV-001'
        $gov1.rows -is [array] | Should -BeTrue
    }
    It 'keeps a single required tag as an array' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'tag') -RequiredTags 'Owner' -OutputFormat Json
        (Get-Content $r.EvidencePath -Raw) | Should -Match '"requiredTags":\s*\[\s*"Owner"\s*\]'
    }
    It 'reports SEC-004 NotApplicable when there are no web apps' {
        $x = Get-Evidence -Variant Base, NoWebApps -Name noweb
        $c = $x.E.checks | Where-Object id -eq 'SEC-004'
        $c.status | Should -Be 'NotApplicable'
        $c.counts.evaluated | Should -Be 0
    }
    It 'reports SEC-002 NotAssessed with the vault scope when secrets are denied' {
        $x = Get-Evidence -Variant Base, SecretsDenied -Name secrets
        $c = $x.E.checks | Where-Object id -eq 'SEC-002'
        $c.status | Should -Be 'NotAssessed'
        $c.counts.evaluated | Should -Be 1
        $c.counts.notAssessed | Should -Be 1
        $c.notAssessed[0].scope | Should -Be 'kv-prod-app/secrets'
        $c.notAssessed[0].subscriptionId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
        $c.notAssessed[0].reason | Should -Match 'Forbidden'
    }
    It 'does not count a scope that was not read as evaluated' {
        $x = Get-Evidence -Variant Base, LockReadDenied -Name locks
        $c = $x.E.checks | Where-Object id -eq 'GOV-002'
        $c.counts.evaluated | Should -Be 1
        $c.counts.rows | Should -Be 1
    }
    It 'counts only the readable scopes for the VM-fed checks when the VM read is denied' {
        $x = Get-Evidence -Variant Base, VmReadDenied -Name vms
        foreach ($id in 'CMP-003', 'CMP-004', 'CMP-005', 'BCR-001') {
            ($x.E.checks | Where-Object id -eq $id).counts.evaluated | Should -Be 0
        }
        ($x.E.checks | Where-Object id -eq 'GOV-003').counts.evaluated | Should -Be 4
        ($x.E.checks | Where-Object id -eq 'BCR-001').status | Should -Be 'NotAssessed'
    }
    It 'round-trips special characters and encodes them in HTML' {
        $x = Get-Evidence -Variant Base, SpecialChars -Name special
        (($x.E.checks | Where-Object id -eq 'GOV-002').rows).values.ResourceGroup | Should -Contain ('rg-caf' + [char]0xE9 + '-</script>')
        Get-Content $x.Result.HtmlPath -Raw | Should -Not -Match 'rg-caf.-</script>'
    }
    It 'writes only JSON when asked' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'jsononly') -OutputFormat Json
        $r.HtmlPath | Should -BeNullOrEmpty
        Test-Path $r.EvidencePath | Should -BeTrue
        @(Get-ChildItem (Join-Path $TestDrive 'jsononly') -Filter *.html).Count | Should -Be 0
    }
    It 'writes only HTML when asked' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $r = Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'htmlonly') -OutputFormat Html
        $r.EvidencePath | Should -BeNullOrEmpty
        Test-Path $r.HtmlPath | Should -BeTrue
        @(Get-ChildItem (Join-Path $TestDrive 'htmlonly') -Filter *.json).Count | Should -Be 0
    }
}
