function Invoke-AhcRead {
<#
.SYNOPSIS
    Runs one Azure read and records it as not assessed when it throws.
.DESCRIPTION
    The script block should hold the Az call only (with -ErrorAction Stop), so a bug in the code
    that builds rows is never recorded as a read failure. On an exception an entry with CheckIds,
    SubscriptionId, Scope and Reason (first line of the message with text, at most 300 characters) is added
    to Results.NotAssessed and $null is returned. A read that returns nothing is not a failure.
    The output is held until the read finishes, so a paged read that fails after its first page
    returns nothing instead of a partial list.
.OUTPUTS
    The output of the script block, or $null when it threw.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Results,
    [Parameter(Mandatory)][string[]]$CheckIds,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$Scope,
    [Parameter(Mandatory)][scriptblock]$ScriptBlock
)

# The script block sees the caller's variables, so keep local names unlikely to clash.
try {
    $ahcOutput = @(& $ScriptBlock)
}
catch {
    $ahcMessage = [string]$_.Exception.Message
    # Az messages can start with a blank line, so take the first line that has text.
    $ahcFirst   = (($ahcMessage -split "\r?\n") | Where-Object { $_.Trim() } | Select-Object -First 1)
    if ($null -eq $ahcFirst) { $ahcFirst = '' }
    $ahcFirst = $ahcFirst.Trim()
    if ($ahcFirst.Length -gt 300) { $ahcFirst = $ahcFirst.Substring(0, 300) }

    Add-AhcNotAssessed -Results $Results -CheckIds $CheckIds -SubscriptionId $SubscriptionId -Scope $Scope -Reason $ahcFirst
    # Emit nothing: the caller sees $null, and @() around the call gives an empty array.
    return
}
$ahcOutput
}
