#=============================
# Helper: logging
#=============================
function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message"
}

#=============================
# Helper: safe HTML encoding (XSS mitigation)
#=============================
function ConvertTo-PlainString {
    param([object]$Value)
    if ($null -eq $Value) { return "" }
    try {
        if ($Value -is [datetime]) { return $Value.ToString("u") }
        return [string]$Value
    } catch {
        return ""
    }
}

function HtmlEncode {
    param([object]$Value)
    $s = ConvertTo-PlainString -Value $Value
    return [System.Net.WebUtility]::HtmlEncode($s)
}

function SafeHtmlId {
    param([string]$Id)
    if (-not $Id) { return "" }
    # Replace anything not safe for an id with "_"
    $safe = ($Id -replace '[^a-zA-Z0-9\-_]', '_')
    # Avoid empty / weird ids
    if (-not $safe) { $safe = "id_" + ([guid]::NewGuid().ToString("N")) }
    return $safe
}

#=============================
# Helper: small note block (metrics disclaimer)
#=============================
function New-NoteHtml {
    param([string]$Text)
    if (-not $Text) { return "" }
    return "<div class='empty' style='margin-top:4px;'>$(HtmlEncode $Text)</div>"
}

#=============================
# Helper: percentile for CPU metrics
#=============================
function Get-Percentile {
    param(
        [Parameter(Mandatory)]
        [double[]]$Values,
        [ValidateRange(0,100)]
        [double]$Percent
    )

    if (-not $Values -or $Values.Count -eq 0) { return $null }

    $sorted = $Values | Sort-Object
    $n = $sorted.Count
    if ($n -eq 1) { return [double]$sorted[0] }

    # Nearest-rank method
    $rank = [math]::Ceiling(($Percent / 100.0) * $n)
    if ($rank -lt 1) { $rank = 1 }
    if ($rank -gt $n) { $rank = $n }

    return [double]$sorted[$rank - 1]
}

#=============================
# Helper: HTML table builder
#  - Always shows section title
#  - Shows "No rows..." when empty
#  - Highlights risk rows
#  - Adds "Export CSV" button for non-empty tables
#  - v1.0.6: HTML-encodes values (XSS mitigation)
#=============================
function New-TableHtml {
    param(
        [Parameter()]
        [object]$Data,
        [string]$Id,
        [string]$Title,
        # Failed reads ({ Scope; Reason }) behind this section. With no rows, they replace the tick;
        # with rows, they are listed under the table. Without them the output is unchanged.
        [object[]]$NotAssessed = @()
    )

    $rows = @()
    if ($Data) { $rows = @($Data) }

    $hasRows = $rows.Count -gt 0

    # One line per distinct reason, naming the scopes it hit.
    $naLines = @()
    $naEntries = @($NotAssessed | Where-Object { $_ })
    if ($naEntries.Count -gt 0) {
        $naLines = @($naEntries | Group-Object -Property { [string]$_.Reason } | ForEach-Object {
            $scopes = @($_.Group | ForEach-Object { [string]$_.Scope } | Where-Object { $_ } | Select-Object -Unique)
            $line = [string]$_.Name
            if ($scopes.Count -gt 0) { $line = $line + ' (scope: ' + ($scopes -join ', ') + ')' }
            HtmlEncode -Value $line
        })
    }
    $naStyle = "style='color:#b45309'"

    $safeId = SafeHtmlId -Id $Id

    $sb = New-Object -TypeName System.Text.StringBuilder
    [void]$sb.AppendLine("<div class='table-wrap'>")

    $titleEnc = HtmlEncode -Value $Title
    if ($Title) {
        if ($safeId -and $hasRows) {
            [void]$sb.AppendLine("<div class='table-header'><div class='table-title'>$titleEnc</div><button type='button' class='export-btn' data-table-id='$([System.Net.WebUtility]::HtmlEncode($safeId))'>Export CSV</button></div>")
        } else {
            [void]$sb.AppendLine("<div class='table-title'>$titleEnc</div>")
        }
    }

    if (-not $hasRows) {
        if ($naLines.Count -gt 0) {
            # The read failed, so an empty table proves nothing: no tick.
            foreach ($l in $naLines) { [void]$sb.AppendLine("<div class='empty' $naStyle>Not assessed: $l</div>") }
        } else {
            [void]$sb.AppendLine("<div class='empty'>&#10003; No rows to display for this section.</div>")
        }
        [void]$sb.AppendLine("</div>")
        return $sb.ToString()
    }

    $first = $rows[0]
    # ResourceId feeds the evidence JSON only; the HTML tables never show it.
    $props = @($first.PSObject.Properties.Name | Where-Object { $_ -ne 'ResourceId' })
    if (-not $props -or $props.Count -eq 0) {
        [void]$sb.AppendLine("<div class='empty'>&#10003; No rows to display for this section.</div>")
        [void]$sb.AppendLine("</div>")
        return $sb.ToString()
    }

    [void]$sb.AppendLine("<div class='table-scroll'><table id='$([System.Net.WebUtility]::HtmlEncode($safeId))'>")

    # Header
    [void]$sb.AppendLine("<thead><tr>")
    foreach ($p in $props) {
        [void]$sb.AppendLine("<th>$(HtmlEncode -Value $p)</th>")
    }
    [void]$sb.AppendLine("</tr></thead>")

    # Body
    [void]$sb.AppendLine("<tbody>")
    foreach ($row in $rows) {
        $trClass = ""

        if ($row.PSObject.Properties.Name -contains 'BackupProtected') {
            if (-not $row.BackupProtected) { $trClass = " class='row-risk'" }
        }
        elseif ($row.PSObject.Properties.Name -contains 'RiskCategory') {
            if ($row.RiskCategory -and $row.RiskCategory -ne 'None') { $trClass = " class='row-risk'" }
        }
        elseif ($row.PSObject.Properties.Name -contains 'IsRisk') {
            if ($row.IsRisk) { $trClass = " class='row-risk'" }
        }

        [void]$sb.AppendLine("<tr$trClass>")
        foreach ($p in $props) {
            $val = $row.$p
            if ($null -eq $val) { $val = "" }

            $enc = HtmlEncode -Value $val

            # Optional readability: preserve new lines safely
            $enc = $enc -replace "(\r\n|\n|\r)", "<br/>"

            [void]$sb.AppendLine("<td>$enc</td>")
        }
        [void]$sb.AppendLine("</tr>")
    }
    if ($naLines.Count -eq 0) {
        [void]$sb.AppendLine("</tbody></table></div></div>")
    } else {
        # Rows were found, but part of the section could not be read, so there may be more.
        [void]$sb.AppendLine("</tbody></table></div>")
        foreach ($l in $naLines) { [void]$sb.AppendLine("<div class='empty' style='margin-top:4px;color:#b45309'>Not fully assessed: $l</div>") }
        [void]$sb.AppendLine("</div>")
    }

    $sb.ToString()
}

#=============================
# Subscription score helper
#=============================
function Get-SubScore {
    param(
        [int]$RgBad,
        [int]$VmBad,
        [int]$StorageBad,
        [int]$UnattachedDisks,
        [int]$FreePips,
        [int]$VmHdd,
        [int]$VmUnmanaged,
        [int]$VmHighCpu,
        [int]$SubnetsNoNsg,
        [int]$NicsNoNsg,
        [int]$NsgOpenMgmtRules,
        [int]$KeyVaultsNoPurge,
        [int]$KvSecretsExpiring60,
        [int]$ActivityLogNoDiag,
        [int]$DefenderFreePlans,
        [int]$VmStopped,
        [int]$TaggingGaps,
        [int]$PublicFacingCount,
        [int]$PrivIdentityCount
    )

    $score = 100

    $score -= [math]::Min(40, $VmBad * 2)
    $score -= [math]::Min(20, $RgBad)
    $score -= [math]::Min(20, $StorageBad * 2)
    $score -= [math]::Min(10, ($UnattachedDisks + $FreePips))
    $score -= [math]::Min(10, ($VmHdd + $VmUnmanaged))
    $score -= [math]::Min(10, $VmHighCpu)
    $score -= [math]::Min(10, ($SubnetsNoNsg + $NicsNoNsg))
    $score -= [math]::Min(10, ($NsgOpenMgmtRules + $KeyVaultsNoPurge + [int]([math]::Ceiling($KvSecretsExpiring60 / 5.0))))

    # Missing Activity Log diagnostics (any destination) -> small penalty (0 or 10)
    $score -= [math]::Min(10, $ActivityLogNoDiag * 10)

    $score -= [math]::Min(15, $DefenderFreePlans * 2)
    $score -= [math]::Min(10, $VmStopped * 2)
    $score -= [math]::Min(5,  [int]([math]::Ceiling($TaggingGaps / 10.0)))

    # v1.2.0
    $score -= [math]::Min(15, $PublicFacingCount * 2)
    $score -= [math]::Min(20, $PrivIdentityCount * 5)

    if ($score -lt 0)   { $score = 0 }
    if ($score -gt 100) { $score = 100 }
    return [int]$score
}

#=============================
# Percent pair helper
#=============================
function Get-PercentPair {
    param([int]$Bad, [int]$Total)
    if ($Total -le 0) { return ,(0, 0) }
    $badP  = [math]::Round(($Bad * 100.0) / $Total)
    $goodP = 100 - $badP
    return ,($badP, $goodP)
}
