@{
    RootModule            = 'AzHealthCheck.psm1'
    ModuleVersion         = '2.0.0'
    GUID                  = '1410ec9a-fff1-4950-800f-bea30ea7d022'
    Author                = 'Joao Paulo Costa'
    CompanyName           = 'getpractical.co.uk'
    Description           = 'Read-only Azure health check collector and HTML report generator.'
    PowerShellVersion     = '5.1'
    CompatiblePSEditions  = @('Desktop', 'Core')
    FunctionsToExport     = @('Invoke-AzHealthCheck')
    CmdletsToExport       = @()
    VariablesToExport     = @()
    AliasesToExport       = @()
    PrivateData           = @{
        PSData = @{
            Tags         = @('getpractical', 'Azure', 'HealthCheck', 'Governance', 'Security', 'NCSC')
            LicenseUri   = 'https://github.com/jpsantoscosta/Azure-HealthCheck/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/jpsantoscosta/Azure-HealthCheck'
            Prerelease   = ''
            ReleaseNotes = '2.0.0 - Module release: evidence JSON keyed by a check catalog, not-assessed reporting, criteria file. HTML report unchanged.'
        }
    }
}
