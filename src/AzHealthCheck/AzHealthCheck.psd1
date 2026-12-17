@{
    RootModule            = 'AzHealthCheck.psm1'
    ModuleVersion         = '2.0.0'
    GUID                  = '1410ec9a-fff1-4950-800f-bea30ea7d022'
    Author                = 'Joao Paulo Costa'
    CompanyName           = 'getpractical.co.uk'
    Description           = 'Read-only Azure health check collector and HTML report generator.'
    PowerShellVersion     = '7.2'
    CompatiblePSEditions  = @('Core')
    FunctionsToExport     = @('Invoke-AzHealthCheck')
    CmdletsToExport       = @()
    VariablesToExport     = @()
    AliasesToExport       = @()
}
