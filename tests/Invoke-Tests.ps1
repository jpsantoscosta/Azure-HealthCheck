# Runs the Pester suite. Uses an already-imported Pester 6 or later, otherwise imports one,
# and installs one only when none is available.
# Pester 5 mocks drop the conversion that lets Out-File -Encoding take a name such as UTF8,
# so the legacy script tests fail under it on PowerShell 7.
$minimum = [version]'6.0.0'
$loaded = Get-Module -Name Pester | Where-Object { $_.Version -ge $minimum }
if (-not $loaded) {
    if (-not (Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -ge $minimum })) {
        Install-Module -Name Pester -MinimumVersion $minimum -Scope CurrentUser -Force -SkipPublisherCheck
    }
    Import-Module -Name Pester -MinimumVersion $minimum
}
Invoke-Pester -Path $PSScriptRoot -Output Detailed -CI
