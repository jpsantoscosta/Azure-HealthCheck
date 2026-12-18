# Reports named parameters that an Az command in a script does not have.
# Output: one line per problem, nothing else.
#   <file>:<line> <command> -<param>
#   <command> not installed
#   checked <n> commands   (last line: how many installed commands were checked)
param([Parameter(Mandatory)][string]$Path)

$ErrorActionPreference = 'Stop'
$common = @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable',
    'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm')
$cache = @{}
$notInstalled = @{}
$lines = New-Object System.Collections.Generic.List[string]

foreach ($file in Get-ChildItem -LiteralPath $Path -Filter *.ps1 -Recurse) {
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errs)
    $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cmd in $cmds) {
        $name = $cmd.GetCommandName()
        if (-not $name -or $name -notmatch '^[A-Za-z]+-Az[A-Za-z]+$') { continue }
        if (-not $cache.ContainsKey($name)) {
            $found = @(Get-Command -Name $name -CommandType Cmdlet, Function -ErrorAction SilentlyContinue |
                Where-Object { $_.ModuleName -like 'Az.*' })
            if ($found.Count -gt 0) { $cache[$name] = $found[0] } else { $cache[$name] = $null }
        }
        $info = $cache[$name]
        if (-not $info) {
            if (-not $notInstalled.ContainsKey($name)) {
                $notInstalled[$name] = $true
                $lines.Add("$name not installed")
            }
            continue
        }
        $known = New-Object System.Collections.Generic.List[string]
        foreach ($p in $info.Parameters.Values) {
            $known.Add($p.Name)
            foreach ($a in $p.Aliases) { $known.Add($a) }
        }
        foreach ($c in $common) { $known.Add($c) }
        foreach ($el in $cmd.CommandElements) {
            if ($el -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
            $pn = $el.ParameterName
            $exact = @($known | Where-Object { $_ -eq $pn })
            if ($exact.Count -gt 0) { continue }
            $prefix = @($known | Where-Object { $_ -like "$pn*" })
            if ($prefix.Count -eq 1) { continue }
            $lines.Add(('{0}:{1} {2} -{3}' -f $file.FullName, $el.Extent.StartLineNumber, $name, $pn))
        }
    }
}
$checked = @($cache.Values | Where-Object { $_ }).Count
$lines.Add("checked $checked commands")
$lines | ForEach-Object { $_ }
