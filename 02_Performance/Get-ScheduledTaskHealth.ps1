<#
.SYNOPSIS
    Get-ScheduledTaskHealth.ps1 - Checks the health of the scheduled tasks
    on this PC: which ones keep failing (with what their error codes mean),
    which point to a program or script that no longer exists, which run
    every few minutes or at every logon, which hit their time limit or miss
    runs, and how long each one takes, with plain-English findings.
    Read-only.

.DESCRIPTION
    Answers "what is all this stuff running in the background?", "why does a
    window flash up every few minutes?" and "is that backup task actually
    working?". Apps add scheduled tasks for updaters, backups, sync and
    telemetry, and many keep running (or failing) long after the app is
    gone.

    It reads:

      Summary       How many tasks there are, from apps vs. Windows, how
                    many are enabled, disabled, running right now, failing,
                    broken or run very often, and whether task history is on
      Failing       Tasks whose last run in the last -Days days ended with an
                    error, with the result code and what it means (file not
                    found, access denied, wrong password, the program's own
                    exit code and more)
      Broken        Tasks whose program, or the script they hand to
                    PowerShell, cmd, wscript or rundll32, no longer exists
                    (usually left behind by an uninstalled app), and tasks
                    with a bad working folder
      Frequent      Tasks that repeat every hour or more often, plus tasks
                    that start at every logon, at boot or when the PC goes
                    idle
      History       If the Task Scheduler history log is on: runs, failures,
                    time-limit stops and average/longest run time per task
                    over the last -Days days
      Findings      Numbered, worst first, with fixes you apply yourself

    Tasks under \Microsoft\ are counted, and their failures are summarised,
    but only listed one by one with -IncludeMicrosoft (many Windows tasks
    "fail" harmlessly).

    Sources (all local): Get-ScheduledTask, Get-ScheduledTaskInfo,
    Test-Path and the Microsoft-Windows-TaskScheduler/Operational log.

    Safety level : READ-ONLY. Changes no tasks or settings, makes no network
                   calls and writes nothing unless you pass -CsvPath. Fixes
                   are printed as suggestions only.
    Admin        : Optional. Without admin some tasks owned by SYSTEM or
                   other users may be hidden, and the history log usually
                   can't be read. Run as administrator for the full picture.

.PARAMETER Days
    How far back to look for failed runs and history, 1-90 (default 30).

.PARAMETER IncludeMicrosoft
    Also list Windows' own tasks (under \Microsoft\) one by one.

.PARAMETER ShowAll
    Show every row in each list instead of the first 25.

.PARAMETER CsvPath
    Save one row per task (state, last run and result, program, triggers,
    run as, history and issues) to a CSV.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-ScheduledTaskHealth.ps1
    Health check of app-installed scheduled tasks over the last 30 days.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-ScheduledTaskHealth.ps1 -IncludeMicrosoft -Days 7 -CsvPath "$env:USERPROFILE\Desktop\tasks.csv"
    Include Windows' own tasks, last 7 days, and save everything to a CSV.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)][int]$Days = 30,
    [switch]$IncludeMicrosoft,
    [switch]$ShowAll,
    [string]$CsvPath
)

$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddDays(-$Days)
$limit = 25
if ($ShowAll) { $limit = [int]::MaxValue }
$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

function Write-Section([string]$t) { Write-Host ''; Write-Host "== $t ==" -ForegroundColor Cyan }

# --- Result codes -----------------------------------------------------------
$okCodes = @(0, 0x41300, 0x41301, 0x41302, 0x41303, 0x41304, 0x41325)
$codeText = @{
    0          = 'Completed successfully'
    0x41300    = 'Ready to run'
    0x41301    = 'Running right now'
    0x41302    = 'Disabled'
    0x41303    = 'Has not run yet'
    0x41304    = 'No more runs scheduled'
    0x41305    = 'Some task settings are missing'
    0x41306    = 'Stopped by a user or by its time limit'
    0x41307    = 'Has no valid triggers, so it never runs'
    0x41325    = 'Queued, waiting to run'
    0x8004130F = 'Saved account password is missing or out of date (re-enter it in the task)'
    0x80041315 = 'Task Scheduler service is not running'
    0x8004131F = 'An earlier run was still going, so this run was skipped'
    0x80041323 = 'Task Scheduler was too busy to start it'
    0x80041326 = 'Task is disabled'
    0x80070002 = 'File not found (the program or script is missing)'
    0x80070003 = 'Path not found (a folder in the path is missing)'
    0x80070005 = 'Access denied'
    0x8007010B = 'Working folder is invalid or missing'
    0x800704DD = 'The account was not signed in to the network'
    0x800710E0 = 'Refused to start (account not signed in, or a condition such as battery/idle was not met)'
    0x40010004 = 'Program was ended by the system (often its time limit)'
    0xC000013A = 'Program was closed (Ctrl+C or window closed)'
    0xC0000005 = 'Program crashed (access violation)'
    0xC0000142 = 'Program failed to start (DLL initialisation failed)'
    0xFFFFFFFF = 'Program reported a general failure (-1)'
}
# Hex literals above 0x7FFFFFFF are negative in PowerShell, so key the table by the unsigned value
$codeMap = @{}
foreach ($k in $codeText.Keys) { $codeMap[[long]([long]$k -band 0xFFFFFFFFL)] = $codeText[$k] }
function Get-CodeMeaning([long]$code) {
    $u = [long]($code -band 0xFFFFFFFFL)
    if ($codeMap.ContainsKey($u)) { return $codeMap[$u] }
    if ($u -gt 0 -and $u -lt 256) { return "The program exited with code $u (its own error; check the app's log)" }
    return 'Unknown result code'
}
function Format-Code([long]$code) { '0x{0:X}' -f ([long]($code -band 0xFFFFFFFFL)) }
function Test-CodeOk([long]$code) {
    $u = [long]($code -band 0xFFFFFFFFL)
    foreach ($c in $okCodes) { if ([long]$c -eq $u) { return $true } }
    return $false
}

# --- Helpers ------------------------------------------------------------------
function Expand-Path([string]$p) {
    if (-not $p) { return $null }
    $p = $p.Trim().Trim('"').Trim()
    if (-not $p) { return $null }
    return [Environment]::ExpandEnvironmentVariables($p)
}
function Test-Rooted([string]$p) { return ($p -match '^[A-Za-z]:\\' -or $p -match '^\\\\') }
function Get-ScriptArg([string]$exe, [string]$argText) {
    if (-not $argText) { return $null }
    $leaf = ([IO.Path]::GetFileName($exe)).ToLowerInvariant()
    $hosts = 'powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','rundll32.exe','mshta.exe','python.exe','pythonw.exe'
    if ($hosts -notcontains $leaf -and $hosts -notcontains "$leaf.exe") { return $null }
    $m = [regex]::Matches($argText, '"([^"]+\.(?:ps1|bat|cmd|vbs|vbe|js|jse|wsf|py|pyw|dll|hta|exe))"|([^\s",]+\.(?:ps1|bat|cmd|vbs|vbe|js|jse|wsf|py|pyw|dll|hta|exe))', 'IgnoreCase')
    foreach ($x in $m) {
        $v = $x.Groups[1].Value
        if (-not $v) { $v = $x.Groups[2].Value }
        $v = Expand-Path $v
        if (Test-Rooted $v) { return $v }
    }
    return $null
}
function Get-TriggerKind($tr) {
    $n = $null
    try { $n = $tr.CimClass.CimClassName } catch { }
    if (-not $n) { $n = [string]$tr.PSObject.TypeNames[0] }
    switch -Wildcard ($n) {
        '*Logon*'        { 'At logon' }
        '*Boot*'         { 'At boot' }
        '*Idle*'         { 'When idle' }
        '*Event*'        { 'On an event' }
        '*SessionState*' { 'On lock/unlock or connect' }
        '*Registration*' { 'When created/changed' }
        '*Daily*'        { 'Daily' }
        '*Weekly*'       { 'Weekly' }
        '*Monthly*'      { 'Monthly' }
        '*Time*'         { 'One time / repeating' }
        default          { 'Other' }
    }
}
function Get-Interval($tr) {
    try {
        $iv = $tr.Repetition.Interval
        if ($iv) { $ts = [System.Xml.XmlConvert]::ToTimeSpan([string]$iv); if ($ts.TotalSeconds -gt 0) { return $ts } }
    } catch { }
    return $null
}
function Format-Span([timespan]$ts) {
    if ($ts.TotalMinutes -lt 1) { return ('{0:N0} sec' -f $ts.TotalSeconds) }
    if ($ts.TotalHours -lt 1) { return ('{0:N0} min' -f $ts.TotalMinutes) }
    if ($ts.TotalDays -lt 1) { return ('{0:N1} h' -f $ts.TotalHours) }
    return ('{0:N1} days' -f $ts.TotalDays)
}
function Show-Rows($rows, [object[]]$props) {
    $rows = @($rows)
    if ($rows.Count -eq 0) { Write-Host '  (none)' -ForegroundColor DarkGray; return }
    $rows | Select-Object -First $limit $props | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    if ($rows.Count -gt $limit) { Write-Host "  ... $($rows.Count - $limit) more (use -ShowAll)" -ForegroundColor DarkGray }
}

Write-Host "Scheduled task health - last $Days days" -ForegroundColor White
if (-not $isAdmin) { Write-Host '[i] Not running as admin: some SYSTEM tasks and the history log may be hidden.' -ForegroundColor Yellow }

# --- Collect tasks ------------------------------------------------------------
$tasks = @()
try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch {
    Write-Host "[!] Could not read scheduled tasks: $($_.Exception.Message)" -ForegroundColor Red
    return
}

# --- History log ----------------------------------------------------------------
$logName = 'Microsoft-Windows-TaskScheduler/Operational'
$historyOn = $false; $historyRead = $false
$hist = @{}
try { $li = Get-WinEvent -ListLog $logName -ErrorAction Stop; $historyOn = [bool]$li.IsEnabled } catch { }
if ($historyOn) {
    try {
        $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = 100, 101, 102, 103, 111, 201; StartTime = $since } -MaxEvents 50000 -ErrorAction Stop)
        $historyRead = $true
        $starts = @{}
        foreach ($e in ($evs | Sort-Object TimeCreated)) {
            $d = @{}
            try { foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' } } catch { continue }
            $tn = $d['TaskName']; if (-not $tn) { continue }
            if (-not $hist.ContainsKey($tn)) { $hist[$tn] = [pscustomobject]@{ Runs = 0; Failures = 0; Stops = 0; Durations = New-Object System.Collections.Generic.List[double]; LastFail = $null; LastFailCode = $null } }
            $h = $hist[$tn]
            $inst = $d['InstanceId']; if (-not $inst) { $inst = $d['TaskInstanceId'] }
            switch ([int]$e.Id) {
                100 { $h.Runs++; if ($inst) { $starts[$inst] = $e.TimeCreated } }
                102 { if ($inst -and $starts.ContainsKey($inst)) { $h.Durations.Add(($e.TimeCreated - $starts[$inst]).TotalSeconds); $starts.Remove($inst) } }
                111 { $h.Stops++ }
                default {
                    $rc = 0L
                    if ($d['ResultCode']) { try { $rc = [long]$d['ResultCode'] } catch { $rc = 1L } }
                    if ([int]$e.Id -ne 201 -or -not (Test-CodeOk $rc)) { $h.Failures++; $h.LastFail = $e.TimeCreated; $h.LastFailCode = $rc }
                }
            }
        }
    } catch {
        if ($_.Exception.Message -notmatch 'No events were found') { Write-Host "[i] Task history log could not be read ($($_.Exception.Message))." -ForegroundColor Yellow } else { $historyRead = $true }
    }
}

# --- Analyse each task ----------------------------------------------------------
$rows = New-Object System.Collections.Generic.List[object]
foreach ($t in $tasks) {
    $full = "$($t.TaskPath)$($t.TaskName)"
    $isMs = ($t.TaskPath -like '\Microsoft\*')
    $info = $null
    try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { }
    $lastRun = $null; $lastCode = $null; $nextRun = $null; $missed = 0
    if ($info) {
        if ($info.LastRunTime -and ([datetime]$info.LastRunTime).Year -gt 2000) { $lastRun = [datetime]$info.LastRunTime }
        if ($info.NextRunTime -and ([datetime]$info.NextRunTime).Year -gt 2000) { $nextRun = [datetime]$info.NextRunTime }
        if ($null -ne $info.LastTaskResult) { $lastCode = [long]$info.LastTaskResult }
        if ($info.NumberOfMissedRuns) { $missed = [int]$info.NumberOfMissedRuns }
    }
    $state = [string]$t.State
    $enabled = ($state -ne 'Disabled')

    # Program and script checks
    $issues = New-Object System.Collections.Generic.List[string]
    $program = ''; $progStatus = 'OK'; $missingPaths = @()
    foreach ($a in @($t.Actions)) {
        $exe = $null
        try { $exe = $a.Execute } catch { }
        if (-not $exe) {
            if ($a.ClassId) { if (-not $program) { $program = "COM handler $($a.ClassId)" } }
            continue
        }
        $p = Expand-Path $exe
        if (-not $program) { $program = $p; if ($a.Arguments) { $program = "$p $($a.Arguments)" } }
        if ((Test-Rooted $p) -and -not (Test-Path -LiteralPath $p -PathType Leaf)) { $missingPaths += $p }
        $sa = Get-ScriptArg $p ([string]$a.Arguments)
        if ($sa -and -not (Test-Path -LiteralPath $sa -PathType Leaf)) { $missingPaths += $sa }
        $wd = Expand-Path ([string]$a.WorkingDirectory)
        if ($wd -and (Test-Rooted $wd) -and -not (Test-Path -LiteralPath $wd -PathType Container)) { $issues.Add("working folder missing: $wd") }
    }
    if ($missingPaths.Count) { $progStatus = 'Missing'; foreach ($m in $missingPaths) { $issues.Add("missing: $m") } }

    # Triggers
    $kinds = @(); $minIv = $null
    foreach ($tr in @($t.Triggers)) {
        if (-not $tr) { continue }
        if ($tr.PSObject.Properties['Enabled'] -and $tr.Enabled -eq $false) { continue }
        $kinds += (Get-TriggerKind $tr)
        $iv = Get-Interval $tr
        if ($iv -and (-not $minIv -or $iv -lt $minIv)) { $minIv = $iv }
    }
    $kinds = @($kinds | Select-Object -Unique)
    $freq = ''
    if ($minIv) { $freq = "every $(Format-Span $minIv)" }

    # Run as
    $runAs = ''
    try { $runAs = [string]$t.Principal.UserId; if (-not $runAs) { $runAs = [string]$t.Principal.GroupId } } catch { }
    $highest = $false
    try { $highest = ([string]$t.Principal.RunLevel -eq 'Highest') } catch { }

    # Result
    $failing = $false
    if ($enabled -and $lastRun -and $lastRun -ge $since -and $null -ne $lastCode -and -not (Test-CodeOk $lastCode)) { $failing = $true }
    if ($failing) { $issues.Add("last run failed: $(Format-Code $lastCode)") }
    if ($missed -gt 0 -and $enabled) { $issues.Add("$missed missed run(s)") }
    $noTrig = ($enabled -and $kinds.Count -eq 0)

    $h = $null; if ($hist.ContainsKey($full)) { $h = $hist[$full] }
    $avg = $null; $max = $null
    if ($h -and $h.Durations.Count) { $avg = [math]::Round(($h.Durations | Measure-Object -Average).Average, 1); $max = [math]::Round(($h.Durations | Measure-Object -Maximum).Maximum, 1) }

    $userFolder = $false
    foreach ($a in @($t.Actions)) { try { $x = Expand-Path $a.Execute; if ($x -match '\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\Temp\\') { $userFolder = $true } } catch { } }
    $systemCtx = ($runAs -match '^(SYSTEM|NT AUTHORITY\\SYSTEM|S-1-5-18|LOCAL SERVICE|NETWORK SERVICE)$')

    $rows.Add([pscustomobject]@{
        Task          = $full
        Source        = $(if ($isMs) { 'Windows' } else { 'App' })
        State         = $state
        LastRun       = $lastRun
        LastResult    = $(if ($null -ne $lastCode -and $lastRun) { Format-Code $lastCode } else { '' })
        Meaning       = $(if ($null -ne $lastCode -and $lastRun) { Get-CodeMeaning $lastCode } else { 'Has not run' })
        NextRun       = $nextRun
        Program       = $program
        ProgramStatus = $progStatus
        Triggers      = ($kinds -join ', ')
        Frequency     = $freq
        IntervalMin   = $(if ($minIv) { [math]::Round($minIv.TotalMinutes, 1) } else { $null })
        RunAs         = $runAs
        Highest       = $highest
        MissedRuns    = $missed
        Runs          = $(if ($h) { $h.Runs } else { $null })
        Failures      = $(if ($h) { $h.Failures } else { $null })
        TimeLimitStops= $(if ($h) { $h.Stops } else { $null })
        AvgSec        = $avg
        MaxSec        = $max
        Failing       = $failing
        NoTriggers    = $noTrig
        UserFolderAsSystem = ($userFolder -and ($systemCtx -or $highest) -and -not $isMs)
        Enabled       = $enabled
        Issues        = ($issues -join '; ')
    })
}

$show = @($rows | Where-Object { $IncludeMicrosoft -or $_.Source -eq 'App' })
$app = @($rows | Where-Object Source -eq 'App')
$ms = @($rows | Where-Object Source -eq 'Windows')
$failingAll = @($rows | Where-Object Failing)
$failingApp = @($failingAll | Where-Object Source -eq 'App')
$failingMs = @($failingAll | Where-Object Source -eq 'Windows')
$broken = @($rows | Where-Object { $_.Enabled -and ($_.ProgramStatus -eq 'Missing' -or $_.Issues -match 'working folder missing') })
$brokenDisabled = @($rows | Where-Object { -not $_.Enabled -and $_.ProgramStatus -eq 'Missing' -and $_.Source -eq 'App' })
$frequent = @($show | Where-Object { $_.Enabled -and $_.IntervalMin -and $_.IntervalMin -le 60 } | Sort-Object IntervalMin)
$onLogon = @($show | Where-Object { $_.Enabled -and $_.Triggers -match 'At logon|At boot|When idle' })
$running = @($rows | Where-Object State -eq 'Running')

# --- Summary --------------------------------------------------------------------
Write-Section 'Summary'
Write-Host ("  Tasks: {0} ({1} from apps, {2} from Windows)" -f $rows.Count, $app.Count, $ms.Count)
Write-Host ("  Enabled: {0}   Disabled: {1}   Running now: {2}" -f @($rows | Where-Object Enabled).Count, @($rows | Where-Object { -not $_.Enabled }).Count, $running.Count)
Write-Host ("  Failing (last run in $Days days): {0} app, {1} Windows" -f $failingApp.Count, $failingMs.Count)
Write-Host ("  Broken (missing program/script/folder): {0}   Repeat hourly or more: {1}" -f $broken.Count, @($rows | Where-Object { $_.Enabled -and $_.IntervalMin -and $_.IntervalMin -le 60 }).Count)
$hs = 'off'
if ($historyOn -and $historyRead) { $hs = 'on' } elseif ($historyOn) { $hs = 'on, but could not be read (run as admin)' }
Write-Host "  Task history log: $hs"

# --- Failing --------------------------------------------------------------------
Write-Section 'Failing tasks'
$fl = $failingApp; if ($IncludeMicrosoft) { $fl = $failingAll }
Show-Rows ($fl | Sort-Object LastRun -Descending) @('Task', @{n='Last run';e={ if ($_.LastRun) { $_.LastRun.ToString('yyyy-MM-dd HH:mm') } }}, 'LastResult', 'Meaning')
if (-not $IncludeMicrosoft -and $failingMs.Count) { Write-Host "  ($($failingMs.Count) Windows task(s) also failing; add -IncludeMicrosoft to list them)" -ForegroundColor DarkGray }

# --- Broken ---------------------------------------------------------------------
Write-Section 'Broken tasks (enabled, but something they need is missing)'
Show-Rows $broken @('Task', 'Source', 'State', 'Issues')
if ($brokenDisabled.Count) { Write-Host "  Also $($brokenDisabled.Count) disabled app task(s) pointing to missing programs (safe to delete once checked)." -ForegroundColor DarkGray }

# --- Frequent -------------------------------------------------------------------
Write-Section 'Tasks that run hourly or more often'
Show-Rows $frequent @('Task', 'Frequency', 'RunAs', @{n='Program';e={ if ($_.Program.Length -gt 70) { $_.Program.Substring(0, 67) + '...' } else { $_.Program } }})
Write-Section 'Tasks that start at logon, at boot or when idle'
Show-Rows ($onLogon | Sort-Object Triggers, Task) @('Task', 'Triggers', 'RunAs')

# --- History --------------------------------------------------------------------
Write-Section "Run history (last $Days days)"
if ($historyOn -and $historyRead) {
    $hr = @($show | Where-Object { $_.Runs -or $_.Failures } | Sort-Object @{e={ [double]$_.Runs * [double]$(if ($_.AvgSec) { $_.AvgSec } else { 0 }) }} -Descending)
    Show-Rows $hr @('Task', 'Runs', 'Failures', 'TimeLimitStops', @{n='Avg';e={ if ($null -ne $_.AvgSec) { Format-Span ([timespan]::FromSeconds($_.AvgSec)) } }}, @{n='Longest';e={ if ($null -ne $_.MaxSec) { Format-Span ([timespan]::FromSeconds($_.MaxSec)) } }})
} elseif ($historyOn) {
    Write-Host '  History is on, but this account cannot read it. Run as administrator to see runs and durations.' -ForegroundColor DarkGray
} else {
    Write-Host '  Task history is off, so run counts and durations are not available.' -ForegroundColor DarkGray
    Write-Host '  To turn it on yourself (admin): wevtutil set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true' -ForegroundColor DarkGray
}

# --- Findings -------------------------------------------------------------------
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([int]$rank, [string]$level, [string]$text) { $findings.Add([pscustomobject]@{ Rank = $rank; Level = $level; Text = $text }) }

foreach ($r in @($rows | Where-Object UserFolderAsSystem)) {
    Add-Finding 1 'Risk' "$($r.Task) runs a program from a user, AppData or Temp folder with full rights ($($r.RunAs)$(if ($r.Highest) { ', highest privileges' })). Anything that can write to that folder can take over the PC. If you don't recognise it, disable it in Task Scheduler and run Find-SuspiciousStartup.ps1."
}
foreach ($r in $failingApp) {
    $hint = ''
    if ($r.LastResult -eq '0x8004130F') { $hint = ' Open it in Task Scheduler and re-enter the account password (Properties > Change User or Group, then OK).' }
    elseif ($r.LastResult -match '^0x8007000[23]$') { $hint = ' The program or a folder is gone; reinstall the app or delete the task.' }
    elseif ($r.LastResult -eq '0x80070005') { $hint = ' Check the account it runs as can reach the program and its files.' }
    elseif ($r.LastResult -eq '0x800710E0') { $hint = ' Check its Conditions tab (AC power, idle) and "Run only when user is logged on".' }
    else { $hint = ' Check the app is still installed and working; if it is a backup or sync task, confirm it actually ran.' }
    $lvl = 'Warn'; if ($r.Task -match 'backup|sync|copy|robocopy') { $lvl = 'Risk' }
    Add-Finding $(if ($lvl -eq 'Risk') { 2 } else { 3 }) $lvl "$($r.Task) failed last run on $($r.LastRun.ToString('yyyy-MM-dd HH:mm')): $($r.LastResult) - $($r.Meaning).$hint"
}
foreach ($r in $broken) {
    Add-Finding 3 'Warn' "$($r.Task) is enabled but $($r.Issues -replace '; last run failed:.*$', ''). It is probably left over from an uninstalled app; disable or delete it in Task Scheduler after checking."
}
if ($brokenDisabled.Count) { Add-Finding 6 'Info' "$($brokenDisabled.Count) disabled app task(s) point to programs that no longer exist. They do nothing, but you can delete them to tidy up." }
foreach ($r in @($frequent | Where-Object { $_.Source -eq 'App' -and $_.IntervalMin -le 15 })) {
    Add-Finding 4 'Warn' "$($r.Task) runs $($r.Frequency). If a console window flashes up now and then, or the PC never stays idle, this is a likely cause; set it to run less often or disable it if you don't need it."
}
foreach ($r in @($rows | Where-Object { $_.Source -eq 'App' -and $_.TimeLimitStops -gt 0 })) {
    Add-Finding 4 'Warn' "$($r.Task) was stopped $($r.TimeLimitStops) time(s) for running past its time limit, so it may never finish its job."
}
foreach ($r in @($rows | Where-Object { $_.Source -eq 'App' -and $_.MissedRuns -gt 0 })) {
    Add-Finding 5 'Info' "$($r.Task) missed $($r.MissedRuns) scheduled run(s), usually because the PC was off or asleep. Tick 'Run task as soon as possible after a scheduled start is missed' if it matters."
}
foreach ($r in @($rows | Where-Object { $_.Source -eq 'App' -and $_.NoTriggers })) {
    Add-Finding 5 'Info' "$($r.Task) is enabled but has no active triggers, so it only runs when started by hand or by its app."
}
foreach ($r in @($rows | Where-Object { $_.Source -eq 'App' -and $_.State -eq 'Running' -and $_.LastRun -and $_.LastRun -lt (Get-Date).AddHours(-6) })) {
    Add-Finding 4 'Warn' "$($r.Task) has been running since $($r.LastRun.ToString('yyyy-MM-dd HH:mm')). It may be stuck; check it in Task Scheduler."
}
$appLogon = @($app | Where-Object { $_.Enabled -and $_.Triggers -match 'At logon|At boot' })
if ($appLogon.Count -ge 10) { Add-Finding 5 'Info' "$($appLogon.Count) app tasks start at logon or boot. They slow startup like Startup apps do; run Get-StartupImpact.ps1 to see which matter." }
if ($failingMs.Count -ge 5) { Add-Finding 6 'Info' "$($failingMs.Count) Windows tasks report a failed last run. A few of these are normal; many at once can mean a broken update or service, so run Get-UpdateHealth.ps1." }
if (-not $historyOn) { Add-Finding 7 'Info' 'Task history is off, so this report cannot show run counts or how long tasks take. Turn it on (see above) and run this again in a few days.' }
if (-not $isAdmin) { Add-Finding 7 'Info' 'Run as administrator to include tasks owned by SYSTEM and other accounts.' }

Write-Section 'Findings'
if ($findings.Count -eq 0) { Write-Host '  No problems found.' -ForegroundColor Green }
$i = 0
foreach ($f in ($findings | Sort-Object Rank)) {
    $i++
    $c = 'Gray'; if ($f.Level -eq 'Risk') { $c = 'Red' } elseif ($f.Level -eq 'Warn') { $c = 'Yellow' }
    Write-Host ("  {0}. [{1}] {2}" -f $i, $f.Level, $f.Text) -ForegroundColor $c
}

if ($CsvPath) {
    try {
        $show | Select-Object Task, Source, State, LastRun, LastResult, Meaning, NextRun, Program, ProgramStatus, Triggers, Frequency, RunAs, Highest, MissedRuns, Runs, Failures, TimeLimitStops, AvgSec, MaxSec, Issues |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''; Write-Host "Saved: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "[!] Could not save CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
