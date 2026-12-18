function Write-AhcProductionScopeWarning {
<#
.SYNOPSIS
    Warns about each production entry of the criteria file that matched nothing in the run.
.DESCRIPTION
    A misspelt subscription name, pattern or tag silently narrows the management lock check, so
    each subscription, resource group pattern and tag that matched nothing is named in a warning.
    Matching follows Test-AhcProductionResourceGroup: names, IDs, patterns and tags ignore case.
#>
[CmdletBinding()]
param(
    [AllowNull()][object]$Production,
    [AllowEmptyCollection()][object[]]$Subscriptions = @(),
    [AllowEmptyCollection()][object[]]$ResourceGroups = @()
)

if ($null -eq $Production) { return }
$names = @($Production.PSObject.Properties.Name)

if ($names -contains 'subscriptions') {
    foreach ($s in @($Production.subscriptions)) {
        $hit = @($Subscriptions | Where-Object { [string]$s -ieq [string]$_.Id -or [string]$s -ieq [string]$_.Name })
        if ($hit.Count -eq 0) {
            Write-Warning "Criteria file: production subscription '$s' matched no subscription that was checked."
        }
    }
}
if ($names -contains 'resourceGroupPatterns') {
    foreach ($p in @($Production.resourceGroupPatterns)) {
        $hit = @($ResourceGroups | Where-Object { [string]$_.ResourceGroupName -like [string]$p })
        if ($hit.Count -eq 0) {
            Write-Warning "Criteria file: production resource group pattern '$p' matched no resource group that was read."
        }
    }
}
if ($names -contains 'tag' -and $Production.tag) {
    $tagName  = [string]$Production.tag.name
    $tagValue = [string]$Production.tag.value
    $hit = @($ResourceGroups | Where-Object {
        $rgTags = $_.Tags
        $found = $false
        if ($rgTags) {
            foreach ($key in @($rgTags.Keys)) {
                if ([string]$key -ieq $tagName -and [string]$rgTags[$key] -ieq $tagValue) { $found = $true }
            }
        }
        $found
    })
    if ($hit.Count -eq 0) {
        Write-Warning "Criteria file: no resource group that was read carries the production tag '$tagName' = '$tagValue'."
    }
}
}
