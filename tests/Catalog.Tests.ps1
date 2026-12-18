Describe 'Check catalog' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        $script:repo = (Resolve-Path "$PSScriptRoot/..").Path
        $script:catalogPath = Join-Path $script:repo 'src/AzHealthCheck/catalog/checks.json'
        $script:c = InModuleScope AzHealthCheck { Get-AhcCatalog }
    }
    It 'validates against its schema' -Skip:($PSVersionTable.PSEdition -eq 'Desktop') {
        Get-Content $script:catalogPath -Raw | Test-Json -SchemaFile "$script:repo/schemas/catalog.schema.json" | Should -BeTrue
    }
    It 'has the 26 v1 checks with unique ids in table order' {
        @($script:c.checks.id) | Should -Be @('GOV-001','GOV-002','GOV-003','GOV-004','CMP-001','CMP-002','CMP-003','CMP-004','CMP-005','CMP-006','STG-001','STG-002','STG-003','STG-004','STG-005','NET-001','NET-002','NET-003','BCR-001','SEC-001','SEC-002','SEC-003','SEC-004','SEC-005','SEC-006','SEC-007')
    }
    It 'puts every check in one of the catalog sections' {
        foreach ($k in $script:c.checks) { @($script:c.sections) | Should -Contain $k.section }
    }
    It 'lists the sections in report order' {
        @($script:c.sections) | Should -Be @('Subscription and Governance','Compute','Storage','Networking','Business Continuity','IAM, Security and Monitoring')
        $script:c.version | Should -Be '1.0.1'
    }
    It 'gives every check an NCSC reference unless it is marked not applicable' {
        @($script:c.checks | Where-Object { $_.kind -eq 'check' -and -not $_.ncscNotApplicable -and @($_.ncsc).Count -eq 0 }) | Should -BeNullOrEmpty
    }
    It 'has no default RAG and no NCSC reference on inventory entries' {
        $inv = @($script:c.checks | Where-Object kind -eq 'inventory')
        $inv.id | Should -Be @('GOV-001','GOV-004','CMP-006','STG-001')
        foreach ($i in $inv) { $i.defaultRag | Should -BeNullOrEmpty; @($i.ncsc).Count | Should -Be 0; $i.ncscNotApplicable | Should -BeFalse }
    }
    It 'marks exactly the cost and performance checks as not applicable' {
        @($script:c.checks | Where-Object ncscNotApplicable).id | Should -Be @('CMP-001','CMP-002','CMP-003','CMP-005')
    }
    It 'fills every text field, evidence column list and reference list' {
        foreach ($k in $script:c.checks) {
            foreach ($f in 'criterion','justification','recommendation','title','subsection') { $k.$f | Should -Not -BeNullOrEmpty }
            @($k.evidenceColumns).Count | Should -BeGreaterThan 0
            @($k.references).Count | Should -BeGreaterThan 0
            @($k.references).Count | Should -BeLessOrEqual 3
            foreach ($r in @($k.references)) { $r | Should -Match '^https://(learn\.microsoft\.com|www\.ncsc\.gov\.uk)/' }
        }
    }
    It 'is ASCII only' {
        [System.IO.File]::ReadAllBytes($script:catalogPath) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
    }
    It 'maps exactly the catalog ids, and only to Rows keys that exist' {
        $map = InModuleScope AzHealthCheck { Get-AhcCheckMap }
        @($map.Keys) | Should -Be @($script:c.checks.id)
        $rowKeys = (InModuleScope AzHealthCheck { New-AhcResults -TenantId t -UserName u -RunTime ([datetime]::UtcNow) -Subscriptions @() -Settings @{} }).Rows.Keys
        $map.Values | Where-Object Source -eq 'Rows' | ForEach-Object { $_.Rows | Should -BeIn $rowKeys }
        $map['GOV-001'].Source | Should -Be 'Subscriptions'
        $map['GOV-001'].Rows | Should -BeNullOrEmpty
    }
    It 'carries the row filters from the table' {
        $map = InModuleScope AzHealthCheck { Get-AhcCheckMap }
        $withFilter = @($map.Keys | Where-Object { $null -ne $map[$_].Filter })
        $withFilter | Should -Be @('STG-002','STG-003','STG-004','STG-005','SEC-001','SEC-003','SEC-007')
        $tls = [pscustomobject]@{ RawTls = 'TLS1_1' }
        (@($tls) | Where-Object $map['STG-002'].Filter) | Should -Not -BeNullOrEmpty
        $ok = [pscustomobject]@{ RawTls = 'TLS1_2' }
        (@($ok) | Where-Object $map['STG-002'].Filter) | Should -BeNullOrEmpty
        $kv = [pscustomobject]@{ PurgeProtection = $false }
        (@($kv) | Where-Object $map['SEC-001'].Filter) | Should -Not -BeNullOrEmpty
    }
}
