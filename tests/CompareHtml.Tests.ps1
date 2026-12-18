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
        function script:Invoke-ToolChild {
            # Runs the tool in a child process with a timeout so a hang fails the test instead of hanging the suite.
            param([string]$Base, [string]$Cand, [int]$TimeoutSeconds = 30)
            $outFile = Join-Path $TestDrive ([guid]::NewGuid().ToString() + '.out')
            $argList = @('-NoProfile', '-File', ('"{0}"' -f $script:Tool), '-Baseline', ('"{0}"' -f $Base), '-Candidate', ('"{0}"' -f $Cand))
            $p = Start-Process -FilePath $script:Exe -ArgumentList $argList -PassThru -NoNewWindow -RedirectStandardOutput $outFile
            $null = $p.Handle
            if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
                try { $p.Kill() } catch { $null = $_ }
                return [pscustomobject]@{ TimedOut = $true; ExitCode = $null; Output = '' }
            }
            $p.WaitForExit()
            [pscustomobject]@{ TimedOut = $false; ExitCode = $p.ExitCode; Output = (Get-Content -LiteralPath $outFile -Raw) }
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
    It 'reports a value that moved to another row, as whole rows' {
        Write-Utf8 "$TestDrive/r1.html" "<table>`n<tr>`n<td>vm1</td>`n<td>uksouth</td>`n</tr>`n<tr>`n<td>vm2</td>`n<td>ukwest</td>`n</tr>`n</table>"
        Write-Utf8 "$TestDrive/r2.html" "<table>`n<tr>`n<td>vm1</td>`n<td>ukwest</td>`n</tr>`n<tr>`n<td>vm2</td>`n<td>uksouth</td>`n</tr>`n</table>"
        $d = @(& $script:Tool -Baseline "$TestDrive/r1.html" -Candidate "$TestDrive/r2.html")
        $d.Count | Should -Be 4
        @($d | Where-Object SideIndicator -eq '<=' | ForEach-Object InputObject) | Should -Contain '<tr><td>vm1</td><td>uksouth</td></tr>'
        @($d | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject) | Should -Contain '<tr><td>vm1</td><td>ukwest</td></tr>'
    }
    It 'ignores rows that only changed order' {
        Write-Utf8 "$TestDrive/o1.html" "<table>`n<tr>`n<td>vm1</td>`n</tr>`n<tr>`n<td>vm2</td>`n</tr>`n</table>"
        Write-Utf8 "$TestDrive/o2.html" "<table>`n<tr>`n<td>vm2</td>`n</tr>`n<tr>`n<td>vm1</td>`n</tr>`n</table>"
        & $script:Tool -Baseline "$TestDrive/o1.html" -Candidate "$TestDrive/o2.html" | Should -BeNullOrEmpty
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
    It 'exits 1 and reports the real line for a blank-only file against a one-line file, without hanging' {
        Write-Utf8 "$TestDrive/k1.html" "`n"
        Write-Utf8 "$TestDrive/k2.html" "<td>real</td>"
        $r = Invoke-ToolChild "$TestDrive/k1.html" "$TestDrive/k2.html"
        $r.TimedOut | Should -BeFalse -Because 'the tool must not loop'
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match 'real'
    }
    It 'exits 0 for two blank-only files, without hanging' {
        Write-Utf8 "$TestDrive/m1.html" "`n"
        Write-Utf8 "$TestDrive/m2.html" "`r`n`r`n"
        $r = Invoke-ToolChild "$TestDrive/m1.html" "$TestDrive/m2.html"
        $r.TimedOut | Should -BeFalse -Because 'the tool must not loop'
        $r.ExitCode | Should -Be 0
    }
    It 'gives two results for two different one-line files' {
        Write-Utf8 "$TestDrive/n1.html" "<td>aaa</td>"
        Write-Utf8 "$TestDrive/n2.html" "<td>bbb</td>"
        $out = @(& $script:Tool -Baseline "$TestDrive/n1.html" -Candidate "$TestDrive/n2.html")
        $out.Count | Should -Be 2
        @($out | ForEach-Object { $_.SideIndicator }) | Should -Contain '<='; @($out | ForEach-Object { $_.SideIndicator }) | Should -Contain '=>'
    }
}
