<#
Has Microsoft Word finish one file. finish.py runs this script on a copy of the report, once for the
contents list and once for the PDF. Windows PowerShell 5.1 and PowerShell 7.

  -Docx <file> -State <file>               fill in the contents list and page numbers, and save the file
  -Docx <file> -State <file> -Pdf <file>   save a PDF of the file, which stays as it is
  -Stop -State <file>                      after a time limit: stop the Word that this script started

Exit codes: 0 done, 3 Word is open, 4 Word is not installed, 5 failed, 6 a Word process may be left.
For 5 and 6 the output is the reason, in one line. For 0 it is empty or something to tell the user.
When Word stays because someone uses it, the output says so, whatever the code.

A Word process is stopped only when everything says that it is ours: its ID and start time, stored when it
started, the way Windows starts a Word for a script, and no document of a person in it.
#>
param([string]$Docx, [string]$Pdf, [Parameter(Mandatory)][string]$State, [switch]$Stop)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

function Test-WordRunning { [bool](Get-Process -Name WINWORD -ErrorAction SilentlyContinue) }

function Get-StartTick($Process) {
    try { $Process.StartTime.ToUniversalTime().Ticks } catch { throw "the start time of the Word process $($Process.Id) cannot be read" }
}

function Test-StartedByScript($Process) {
    $line = $null
    try { $line = (Get-CimInstance Win32_Process -Filter "ProcessId=$($Process.Id)").CommandLine } catch { $line = $null }
    if (-not $line) { throw "how the Word process $($Process.Id) was started cannot be read" }
    $line -match '/Automation -Embedding'
}

function Find-NewWord {
    # No Word was running just before ours was started. One that a person opens is started in another way. When
    # another program starts a Word at the same moment, or one of them cannot be read, ours is not certain.
    $found = @(Get-Process -Name WINWORD -ErrorAction SilentlyContinue | Where-Object { Test-StartedByScript $_ })
    if ($found.Count -eq 1) { $found[0] }
}

function Import-Window {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class AzhcWindows {
    delegate bool Each(IntPtr window, IntPtr extra);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr extra);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr extra);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    public static int IdOf(long window) { uint id; GetWindowThreadProcessId(new IntPtr(window), out id); return (int)id; }
    public static bool HasDocument(int wanted) {
        int visible = 0, frames = 0, inside = 0;
        EnumWindows((window, extra) => {
            if (IdOf(window.ToInt64()) != wanted) {
                EnumChildWindows(window, (child, more) => {
                    if (IdOf(child.ToInt64()) == wanted) inside++;
                    return true;
                }, IntPtr.Zero);
                return true;
            }
            var name = new StringBuilder(64); GetClassName(window, name, 64);
            if (name.ToString() == "OpusApp") { frames++; if (IsWindowVisible(window)) visible++; }
            return true;
        }, IntPtr.Zero);
        return visible > 0 || inside > 0 || frames > 2;
    }
}
'@
}

function Test-PersonDocument([int]$Id) {
    # A document that a person opens can land in our Word, and so can a Word object in an Excel or PowerPoint
    # file. The first has a visible window and the second has windows inside the other program. A Word with
    # only our copy has two hidden frames, so a third one belongs to another document.
    Import-Window
    [AzhcWindows]::HasDocument($Id)
}

function Stop-OurWord {
    if (-not (Test-Path -LiteralPath $State)) { return }  # Word was never started
    if ([IO.File]::ReadAllText($State) -notmatch '^(\d+) (\d+) end$') {
        throw 'no Word process is known for certain to be the one of this step, so none was stopped'
    }
    $id, $ticks = [int]$Matches[1], [long]$Matches[2]
    $process = Get-Process -Id $id -ErrorAction SilentlyContinue
    if (-not $process) { return }
    [void]$process.Handle  # from here on Windows cannot give the ID to another process
    if ((Get-StartTick $process) -ne $ticks) { return }  # ours is gone, and its ID was used again
    if (-not (Test-StartedByScript $process)) { throw "the Word process $id was not started by a script, so it was not stopped" }
    if (Test-PersonDocument $id) { throw "a document is open in the Word process $id, so it was not stopped" }
    $process.Kill()
    if (-not $process.WaitForExit(5000)) { throw "the Word process $id did not stop" }
}

function Show-Failure($Record) { ($Record.Exception.Message -replace '\s+', ' ').Trim() }

if ($Stop) {
    try { Stop-OurWord } catch { Show-Failure $_; exit 6 }
    exit 0
}

if (Test-WordRunning) { exit 3 }
if (-not [Type]::GetTypeFromProgID('Word.Application')) { exit 4 }

$word = $documents = $document = $ours = $null
$path = $note = ''
$problems = @()  # what stopped the work
$left = @()  # why a Word process may still be there
try {
    if (Test-WordRunning) { exit 3 }  # again, as late as possible
    [IO.File]::WriteAllText($State, '')
    $word = New-Object -ComObject Word.Application
    try {
        $ours = Find-NewWord
        if ($ours) { [IO.File]::WriteAllText($State, "$($ours.Id) $(Get-StartTick $ours) end") }
    } catch { $ours = $null }

    $security = $word.AutomationSecurity
    $word.AutomationSecurity = 3  # no macros
    $word.DisplayAlerts = 0
    $documents = $word.Documents
    # File, no question about converting, read only for the PDF, not in the recent files
    $document = $documents.Open($Docx, $false, [bool]$Pdf, $false)
    $path = $document.FullName
    if ($ours) {  # the window of our own document says for certain which process is ours
        $owner = 0
        try { Import-Window; $owner = [AzhcWindows]::IdOf($document.ActiveWindow.Hwnd) } catch { $owner = 0 }
        if ($owner -ne $ours.Id) {
            $ours = $null
            [IO.File]::WriteAllText($State, '')
        }
    }

    if ($Pdf) {
        # PDF, do not open it, print quality, whole document, no markup, with the author, no rights management,
        # bookmarks from the headings, tags for screen readers
        $document.ExportAsFixedFormat($Pdf, 17, $false, 0, 0, 1, 1, 0, $true, $false, 1, $true)
    } else {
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
    }
} catch {
    $problems += Show-Failure $_
} finally {
    $quit = $used = $copy = $false
    if ($document) {
        try { $document.Saved = $true; $document.Close(0) } catch { $copy = $true }
    }
    if ($word) {
        try {
            $others = @(if ($documents) { for ($n = 1; $n -le $documents.Count; $n++) { $documents.Item($n).FullName } }) -ne $path
            # From here on Word asks before it drops anything, also for a document opened at this very moment.
            $word.DisplayAlerts = -1
            $visible = $word.Visible
            $used = $visible -or $others.Count -gt 0
            if ($used) {
                $word.AutomationSecurity = $security  # a person works in it: it is theirs now
            } else {
                $word.NormalTemplate.Saved = $true
                $word.Quit([ref]-2)  # ask to save changes
                $quit = $true
            }
        } catch { $problems += Show-Failure $_ }
        foreach ($object in $document, $documents, $word) {
            if ($object -and [Runtime.InteropServices.Marshal]::IsComObject($object)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($object)
            }
        }
        $story = $contents = $document = $documents = $word = $null
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    if ($used) {
        $which = if ($ours) { "Word of this step (process $($ours.Id))" } else { 'Word of this step' }
        $note = if ($visible) {
            "A document was opened in the $which, so it was left running. It ends when you close its window."
        } else {  # a Word object in a file of another program. This Word does not end by itself
            "Another program uses the hidden $which, so it was left running. " +
                'Close that program, and if this Word is still in Task Manager, end it there.'
        }
        if ($copy) { $left += 'the copy of the report is still open in Word' }
    } else {
        try {
            if ($ours) { [void]$ours.WaitForExit(10000) }
            # Without a known ID there is nothing to wait for or to stop. A Word that ended well is gone by now.
            $until = (Get-Date).AddSeconds(10)
            while ($quit -and -not $ours -and (Test-WordRunning) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 500 }
            if ($ours -or -not $quit -or (Test-WordRunning)) { Stop-OurWord }
        } catch { $left += Show-Failure $_ }
    }
}
$why = @($problems) + @($left) -join '; '
if ($why -and $note) { "$($why.TrimEnd('.')). $note" } else { "$why$note" }
if ($left) { exit 6 }
if ($problems) { exit 5 }
exit 0
