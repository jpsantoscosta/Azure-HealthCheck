Describe 'Compare-AhcHtml' {
    BeforeAll {
        $repo = (Resolve-Path "$PSScriptRoot/..").Path
        $script:Tool = "$repo/tools/Compare-AhcHtml.ps1"
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $exe = 'powershell.exe' } else { $exe = 'pwsh' }
        $script:Exe = Join-Path $PSHOME $exe
        function script:Write-Utf8 {
            param([string]$Path, [string]$Text, [bool]$Bom = $false)
            [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $Bom))
        }
    }
    It 'ignores run timestamps' {
        $a = "<div>Run (UTC): 2026-01-01 10:00:00 |</div>`n<td>rg-a</td>"; $b = "<div>Run (UTC): 2026-12-17 09:00:00 |</div>`n<td>rg-a</td>"
        Set-Content "$TestDrive/a.html" $a; Set-Content "$TestDrive/b.html" $b
        & $script:Tool -Baseline "$TestDrive/a.html" -Candidate "$TestDrive/b.html" | Should -BeNullOrEmpty
    }
    It 'ignores the report generated footer' {
        Write-Utf8 "$TestDrive/f1.html" "<td>x</td>`n<div class='footer'>Report generated at 2026-01-01 10:00:00 (UTC)</div>"
        Write-Utf8 "$TestDrive/f2.html" "<td>x</td>`n<div class='footer'>Report generated at 2026-12-17 09:00:00 (UTC)</div>"
        & $script:Tool -Baseline "$TestDrive/f1.html" -Candidate "$TestDrive/f2.html" | Should -BeNullOrEmpty
    }
    It 'reports a changed row' {
        Set-Content "$TestDrive/c.html" "<td>rg-b</td>"; Set-Content "$TestDrive/d.html" "<td>rg-c</td>"
        (& $script:Tool -Baseline "$TestDrive/c.html" -Candidate "$TestDrive/d.html").Count | Should -Be 2
    }
    It 'exits 1 when lines differ and 0 when they do not' {
        Write-Utf8 "$TestDrive/e1.html" "<td>one</td>"
        Write-Utf8 "$TestDrive/e2.html" "<td>two</td>"
        Write-Utf8 "$TestDrive/e3.html" "<td>one</td>"
        $null = & $script:Exe -NoProfile -File $script:Tool -Baseline "$TestDrive/e1.html" -Candidate "$TestDrive/e2.html"
        $LASTEXITCODE | Should -Be 1
        $null = & $script:Exe -NoProfile -File $script:Tool -Baseline "$TestDrive/e1.html" -Candidate "$TestDrive/e3.html"
        $LASTEXITCODE | Should -Be 0
    }
    It 'treats a BOM on one side only, and CRLF against LF, as no difference' {
        Write-Utf8 "$TestDrive/g1.html" "<td>one</td>`r`n<td>two</td>`r`n" $true
        Write-Utf8 "$TestDrive/g2.html" "<td>one</td>`n<td>two</td>`n" $false
        & $script:Tool -Baseline "$TestDrive/g1.html" -Candidate "$TestDrive/g2.html" | Should -BeNullOrEmpty
        $null = & $script:Exe -NoProfile -File $script:Tool -Baseline "$TestDrive/g1.html" -Candidate "$TestDrive/g2.html"
        $LASTEXITCODE | Should -Be 0
    }
    It 'throws and names the path when an input file is missing' {
        Write-Utf8 "$TestDrive/h1.html" "<td>one</td>"
        { & $script:Tool -Baseline "$TestDrive/h1.html" -Candidate "$TestDrive/nope.html" } | Should -Throw -ExpectedMessage '*nope.html*'
    }
}
