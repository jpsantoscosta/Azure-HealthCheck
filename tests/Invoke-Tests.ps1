# Runs the Pester suite. Installs Pester 5.6 or later when it is missing.
$minimum = [version]'5.6.0'
if (-not (Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -ge $minimum })) {
    Install-Module -Name Pester -MinimumVersion $minimum -Scope CurrentUser -Force -SkipPublisherCheck
}
Import-Module -Name Pester -MinimumVersion $minimum
Invoke-Pester -Path $PSScriptRoot -Output Detailed -CI
