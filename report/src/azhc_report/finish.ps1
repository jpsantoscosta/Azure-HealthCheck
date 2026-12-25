<#
Has Microsoft Word fill in the contents list and page numbers of one file, and save a PDF of it on request.
finish.py runs this script on a temporary copy of the report. Windows PowerShell 5.1 and PowerShell 7.

  -Docx <file> -State <file> [-Pdf <file>]   the work itself
  -Stop -State <file>                        after a time limit: stops the Word that the work started

Exit codes: 0 done, 3 Word is open, 4 Word is not installed, 5 failed, 6 a Word process may be left.
For 5 and 6 the output is the reason, in one line.
#>
param([string]$Docx, [string]$Pdf, [Parameter(Mandatory)][string]$State, [switch]$Stop)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false

function Test-WordRunning { [bool](Get-Process -Name WINWORD -ErrorAction SilentlyContinue) }

function Get-OurWord {
    # No Word was running just before ours was started, so every Word process is newer. Windows starts ours
    # with -Embedding, and one that a person opens without it. State holds the time and then the ID of ours,
    # or ? when several started at once.
    $since, $id = [IO.File]::ReadAllText($State).Split(' ')
    foreach ($process in Get-Process -Name WINWORD -ErrorAction SilentlyContinue) {
        $started = $process.StartTime
        if (-not $started -or $started.ToUniversalTime().Ticks -lt [long]$since) { continue }
        if ($id -and "$($process.Id)" -ne $id) { continue }
        if ((Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)").CommandLine -match '-Embedding') { $process }
    }
}

function Test-DocumentWindow([int]$Id) {
    # A document that a person opens can land in our Word. Its window is then visible. Ours never is.
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class AzhcWindows {
    delegate bool Each(IntPtr window, IntPtr extra);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr extra);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    public static bool HasDocument(int wanted) {
        bool found = false;
        EnumWindows((window, extra) => {
            uint id; GetWindowThreadProcessId(window, out id);
            if (id == wanted && IsWindowVisible(window)) {
                var name = new StringBuilder(64); GetClassName(window, name, 64);
                found = found || name.ToString() == "OpusApp";
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@
    [AzhcWindows]::HasDocument($Id)
}

function Stop-OurWord {
    if (-not (Test-Path -LiteralPath $State)) { return }  # Word was never started
    $id = [IO.File]::ReadAllText($State).Split(' ')[1]
    if ($id -eq '?') { throw 'it is not certain which Word process this step started, so none was stopped' }
    $until = (Get-Date).AddSeconds(5)
    do {  # a Word that is still starting can show up a moment later
        $ours = @(Get-OurWord)
        if ($ours.Count -or $id) { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $until)
    if ($ours.Count -gt 1) { throw 'more than one Word process started, so none was stopped' }
    if ($ours.Count -eq 1) {
        if (Test-DocumentWindow $ours[0].Id) { throw 'a document is open in the Word process of this step, so it was not stopped' }
        $ours[0].Kill()
        if (-not $ours[0].WaitForExit(5000)) { throw "the Word process $($ours[0].Id) did not stop" }
    }
}

function Show-Failure($Record) { ($Record.Exception.Message -replace '\s+', ' ').Trim() }

if ($Stop) {
    try { Stop-OurWord } catch { Show-Failure $_; exit 6 }
    exit 0
}

if (Test-WordRunning) { exit 3 }
if (-not [Type]::GetTypeFromProgID('Word.Application')) { exit 4 }

$word = $documents = $document = $null
$failure = ''
$left = $false
try {
    if (Test-WordRunning) { exit 3 }  # again, as late as possible
    [IO.File]::WriteAllText($State, "$([DateTime]::UtcNow.Ticks)")
    $word = New-Object -ComObject Word.Application
    $ours = @(Get-OurWord)
    [IO.File]::AppendAllText($State, $(if ($ours.Count -eq 1) { " $($ours[0].Id)" } else { ' ?' }))

    $security = $word.AutomationSecurity
    $word.AutomationSecurity = 3  # no macros
    $word.DisplayAlerts = 0
    $documents = $word.Documents
    # File, no question about converting, not read only, not in the recent files
    $document = $documents.Open($Docx, $false, $false, $false)

    foreach ($story in $document.StoryRanges) {
        while ($story) {
            [void]$story.Fields.Update()
            $story = $story.NextStoryRange
        }
        # The text comes first. With the contents list in it, the number of pages for the footers is right.
        $document.Repaginate()
    }
    # The contents list can take more pages now than when its page numbers were worked out.
    foreach ($contents in $document.TablesOfContents) { $contents.UpdatePageNumbers() }
    $document.Save()
    if ($Pdf) {
        # PDF, do not open it, print quality, whole document, no markup, with the author, no rights management,
        # bookmarks from the headings, tags for screen readers
        $document.ExportAsFixedFormat($Pdf, 17, $false, 0, 0, 1, 1, 0, $true, $false, 1, $true)
    }
} catch {
    $failure = Show-Failure $_
} finally {
    if ($document) {
        try { $document.Close(0) } catch { if (-not $failure) { $failure = Show-Failure $_ } }
    }
    $used = $closed = $false
    if ($word) {
        try {
            $used = $word.Visible -or $documents.Count -gt 0
            if ($used) {  # a person opened a document in it meanwhile: it is theirs now
                $word.DisplayAlerts = -1
                $word.AutomationSecurity = $security
                $word.Visible = $true
            } else {
                $word.Quit([ref]0)
                $closed = $true
            }
        } catch { if (-not $failure) { $failure = Show-Failure $_ } }
        foreach ($object in $document, $documents, $word) {
            if ($object) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($object) }
        }
        $story = $contents = $document = $documents = $word = $null
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    if (-not $used) {
        try {
            if ($ours.Count -eq 1) { [void]$ours[0].WaitForExit(10000) }
            if ($ours.Count -eq 1 -or -not $closed) { Stop-OurWord }
        } catch {
            $left = $true
            $failure = (@($failure, (Show-Failure $_)) -ne '') -join '; '
        }
    }
}
if ($failure) { $failure }
if ($left) { exit 6 }
if ($failure) { exit 5 }
exit 0
