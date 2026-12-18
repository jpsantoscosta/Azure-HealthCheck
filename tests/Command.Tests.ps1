# Invoke-AzHealthCheck checks what it can before it reads Azure, so a long run does not end in
# an error it could have reported at the start.
Describe 'Invoke-AzHealthCheck before it reads Azure' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        . $PSScriptRoot/fixtures/FictitiousTenant.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
    }
    AfterAll {
        Remove-Variable -Name AhcEarlyDir, AhcFolderSeen -Scope Global -ErrorAction SilentlyContinue
    }

    It 'creates the output folder before the first Azure read' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $global:AhcEarlyDir = Join-Path $TestDrive 'made early'
        $global:AhcFolderSeen = $null
        Mock Get-AzContext { $global:AhcFolderSeen = Test-Path -LiteralPath $global:AhcEarlyDir -PathType Container; throw 'stop after the first read' } -ModuleName AzHealthCheck
        { Invoke-AzHealthCheck -OutputPath $global:AhcEarlyDir } | Should -Throw '*stop after the first read*'
        $global:AhcFolderSeen | Should -BeTrue
    }
    It 'writes HTML and evidence into a relative output folder under the current location' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $rel = 'rel-out-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        Push-Location -LiteralPath $TestDrive
        try { $r = Invoke-AzHealthCheck -OutputPath $rel } finally { Pop-Location }
        $expected = Join-Path $TestDrive $rel
        [System.IO.Path]::IsPathRooted($r.EvidencePath) | Should -BeTrue
        Split-Path -Parent $r.EvidencePath | Should -Be $expected
        Split-Path -Parent $r.HtmlPath | Should -Be $expected
        Test-Path -LiteralPath $r.EvidencePath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $r.HtmlPath -PathType Leaf | Should -BeTrue
    }

    It 'stops before any Azure read when the output path is a file' {
        Register-AhcFictitiousTenant -ModuleName AzHealthCheck
        $file = Join-Path $TestDrive 'not-a-folder.txt'
        Set-Content -LiteralPath $file -Value 'x'
        { Invoke-AzHealthCheck -OutputPath $file } | Should -Throw '*not a folder*'
        Should -Invoke Get-AzContext -ModuleName AzHealthCheck -Times 0 -Exactly
        Should -Invoke Get-AzSubscription -ModuleName AzHealthCheck -Times 0 -Exactly
    }
}

Describe 'Az module check' {
    BeforeAll {
        . $PSScriptRoot/helpers/AzStubs.ps1
        Import-Module "$PSScriptRoot/../src/AzHealthCheck/AzHealthCheck.psd1" -Force
        Mock Write-Host { } -ModuleName AzHealthCheck
    }

    It 'names the missing cmdlets and Install-Module Az' {
        InModuleScope AzHealthCheck {
            { Assert-AhcAzModule -CommandName 'Get-AzResourceGroup', 'Get-AzNoSuchThing', 'Get-AzNoSuchOther' } |
                Should -Throw '*Get-AzNoSuchThing, Get-AzNoSuchOther*Install-Module Az*'
        }
    }
    It 'passes when every cmdlet is there' {
        InModuleScope AzHealthCheck { { Assert-AhcAzModule } | Should -Not -Throw }
    }
    It 'lists every Az cmdlet the module calls' {
        $listed = @(InModuleScope AzHealthCheck { Get-AhcRequiredAzCommand }) | Sort-Object -Unique
        $used = New-Object System.Collections.Generic.List[string]
        foreach ($file in Get-ChildItem -Path "$PSScriptRoot/../src/AzHealthCheck" -Recurse -Include *.ps1, *.psm1) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $cmd.GetCommandName()
                if ($name -match '^[A-Za-z]+-Az[A-Za-z]+$') { $used.Add($name) }
            }
        }
        $used = @($used | Sort-Object -Unique)
        $used.Count | Should -BeGreaterThan 20
        $listed | Should -Be $used
    }
    It 'stops Invoke-AzHealthCheck before any Azure read when an Az cmdlet is missing' {
        # A name no Az module has, so the test holds whether or not Az is installed.
        Mock Get-AhcRequiredAzCommand { 'Get-AzResourceGroup', 'Get-AzNoSuchThing' } -ModuleName AzHealthCheck
        Mock Get-AzContext { throw 'Get-AzContext must not be called' } -ModuleName AzHealthCheck
        { Invoke-AzHealthCheck -OutputPath (Join-Path $TestDrive 'noaz') } | Should -Throw '*Get-AzNoSuchThing*Install-Module Az*'
        Should -Invoke Get-AzContext -ModuleName AzHealthCheck -Times 0 -Exactly
    }
}
