<#
.SYNOPSIS
    Get-SearchIndexReport.ps1 - Answers "Why is Windows search slow, broken
    or eating my CPU?" Checks the Windows Search service, how hard the
    indexer is working right now, how big the index is, which folders are
    indexed, Classic vs Enhanced mode, search policies and recent indexer
    errors, then says what to fix. Read-only unless you ask for a restart
    or a rebuild.

.DESCRIPTION
    Start menu and File Explorer search depend on the Windows Search
    indexer. When it is off, search is slow and Outlook search breaks;
    when it is stuck, SearchIndexer.exe can sit at high CPU for days; and
    when it indexes big code, mail or media folders the index can grow to
    many GB. This report puts all of that on one screen.

    Checks:
      Service          Windows Search (WSearch): installed, running, start
                       type, and whether a rebuild is still pending
      Indexer load     CPU and memory of SearchIndexer, SearchProtocolHost
                       and SearchFilterHost, sampled for -SampleSeconds
      Index size       Size of the index folder, the drive it is on and
                       that drive's free space (folder size needs admin)
      Mode             Classic (your libraries and Desktop) or Enhanced
                       (the whole PC), when Windows records it
      Locations        Every include and exclude rule, which ones you or an
                       app added, and ones that point to a missing folder,
                       a removable drive or a network share. Account IDs in
                       rules are shown as {SID}.
      Policies         Any Windows Search group policy values that are set
      Errors           Windows Search warnings and errors from the
                       Application log for the last -Days days, grouped,
                       with corruption flagged

    Ends with Findings: each problem in plain English with the fix to try.
    Disk space used by the index is also covered by Get-HiddenSpaceReport.ps1.

    Safety level : READ-ONLY by default. Reads the service list, the
                   registry, performance counters and the event log. Makes
                   no network calls. Writes a file only with -CsvPath.
                   -Restart restarts the Windows Search service and
                   -Rebuild makes Windows delete and rebuild the index; both
                   need admin and ask you to type YES first (unless -Force).
                   Search results are incomplete for a while after a rebuild.
    Admin        : Optional for the report (needed to read the index folder
                   size). Required for -Restart and -Rebuild.

.PARAMETER SampleSeconds
    How long to watch indexer CPU and memory, 1 to 120 (default 10).

.PARAMETER Days
    How many days of Windows Search events to read, 1 to 365 (default 14).

.PARAMETER All
    Print every include and exclude rule (default: only the ones you or an
    app added, plus any problem rules) and every event group.

.PARAMETER CsvPath
    Export the checks, locations, events and findings to this CSV file.

.PARAMETER OpenOptions
    Open the classic Indexing Options window after the report.

.PARAMETER Restart
    Restart the Windows Search service (admin, asks for YES).

.PARAMETER Rebuild
    Rebuild the index from scratch (admin, asks for YES). Stops Windows
    Search, marks the index for rebuild and starts the service again.

.PARAMETER Force
    With -Restart or -Rebuild, skip the YES prompt.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-SearchIndexReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-SearchIndexReport.ps1 -SampleSeconds 30 -Days 60 -All -CsvPath "$env:USERPROFILE\Desktop\search-index.csv"

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-SearchIndexReport.ps1 -Rebuild
    (run from an admin PowerShell)
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 120)][int]$SampleSeconds = 10,
    [ValidateRange(1, 365)][int]$Days = 14,
    [switch]$All,
    [string]$CsvPath,
    [switch]$OpenOptions,
    [switch]$Restart,
    [switch]$Rebuild,
    [switch]$Force
)

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1TB) { return '{0:N2} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N0} KB' -f ($Bytes / 1KB) }
    return '{0:N0} B' -f $Bytes
}
function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }
function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
function Get-RegValues {
    param([string]$Path)
    try { return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop) } catch { return $null }
}
function Hide-Sid { param([string]$Text) return ($Text -replace '\{?S-1-5-21-\d+-\d+-\d+-\d+\}?', '{SID}') }

$rows = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]
function Add-Row { param($Section, $Item, $Value, $Detail = '') $rows.Add([pscustomobject]@{ Section = $Section; Item = $Item; Value = "$Value"; Detail = "$Detail" }) }
function Add-Finding { param([string]$Text, [string]$Fix) $findings.Add([pscustomobject]@{ Text = $Text; Fix = $Fix }) }
function Show { param([string]$Label, $Value) Write-Host ('  {0,-22} {1}' -f $Label, $Value) }

$isAdmin = Test-IsAdmin
$searchKey = 'HKLM:\SOFTWARE\Microsoft\Windows Search'
$optionsFix = 'Open Indexing Options (run this script with -OpenOptions, or Win+R: control.exe srchadmin.dll).'

Write-Host 'Windows Search index report' -ForegroundColor Cyan
Write-Host ('{0:yyyy-MM-dd HH:mm}  |  admin: {1}' -f (Get-Date), $(if ($isAdmin) { 'yes' } else { 'no' })) -ForegroundColor DarkGray

# ---------- Service ----------
Write-Section 'Service'
$svc = $null; $svcCim = $null
try { $svc = Get-Service -Name WSearch -ErrorAction Stop } catch { }
try { $svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='WSearch'" -ErrorAction Stop } catch { }
$searchReg = Get-RegValues $searchKey
if (-not $svc) {
    Show 'Windows Search' 'Not found'
    Add-Row 'Service' 'WSearch' 'Not found'
    Add-Finding 'The Windows Search service is not installed or could not be read, so search falls back to slow folder-by-folder scanning.' 'Settings > System > Optional features (or Turn Windows features on or off) and make sure Windows Search is on, then restart.'
} else {
    $startMode = if ($svcCim) { $svcCim.StartMode } else { "$($svc.StartType)" }
    $delayed = $false
    $svcReg = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\WSearch'
    if ($svcReg -and $svcReg.DelayedAutostart -eq 1) { $delayed = $true }
    $startText = $startMode; if ($delayed -and $startMode -like 'Auto*') { $startText = 'Automatic (delayed start)' }
    Show 'Status' $svc.Status
    Show 'Start type' $startText
    Add-Row 'Service' 'Status' $svc.Status
    Add-Row 'Service' 'Start type' $startText
    if ($startMode -eq 'Disabled') {
        Add-Finding 'Windows Search is disabled, so Start and File Explorer search are slow and Outlook search may not work.' 'From an admin PowerShell: Set-Service WSearch -StartupType Automatic; Start-Service WSearch'
    } elseif ("$($svc.Status)" -ne 'Running') {
        Add-Finding ('Windows Search is set to {0} but is {1}.' -f $startText, $svc.Status) 'From an admin PowerShell: Start-Service WSearch (or run this script with -Restart). If it stops again, check the Errors section.'
    }
}
if ($searchReg -and $null -ne $searchReg.SetupCompletedSuccessfully) {
    $setupOk = [int]$searchReg.SetupCompletedSuccessfully
    Show 'Index setup complete' $(if ($setupOk -eq 1) { 'Yes' } else { 'No (a rebuild is pending or running)' })
    Add-Row 'Service' 'SetupCompletedSuccessfully' $setupOk
    if ($setupOk -ne 1) { Add-Finding 'Windows Search is marked for a rebuild that has not finished, so results will be incomplete until it does.' 'Leave the PC on and plugged in for a few hours. If it never finishes, run this script with -Rebuild.' }
}

# ---------- Indexer load ----------
Write-Section ('Indexer load ({0} s sample)' -f $SampleSeconds)
$cores = [Environment]::ProcessorCount; if ($cores -lt 1) { $cores = 1 }
$cpuSamples = New-Object System.Collections.Generic.List[double]
$peakMem = 0.0; $seen = @{}; $sampleOk = $true
for ($i = 0; $i -lt $SampleSeconds; $i++) {
    try {
        $procs = @(Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE 'SearchIndexer%' OR Name LIKE 'SearchProtocolHost%' OR Name LIKE 'SearchFilterHost%'" -ErrorAction Stop)
    } catch { $sampleOk = $false; break }
    $cpu = 0.0; $mem = 0.0
    foreach ($p in $procs) { $cpu += [double]$p.PercentProcessorTime; $mem += [double]$p.WorkingSetPrivate; $seen[($p.Name -replace '#\d+$', '')] = $true }
    $cpuSamples.Add($cpu / $cores)
    if ($mem -gt $peakMem) { $peakMem = $mem }
    if ($i -lt $SampleSeconds - 1) { Start-Sleep -Seconds 1 }
}
$avgCpu = $null; $maxCpu = $null
if ($sampleOk -and $cpuSamples.Count -gt 0) {
    $avgCpu = ($cpuSamples | Measure-Object -Average).Average
    $maxCpu = ($cpuSamples | Measure-Object -Maximum).Maximum
    Show 'Processes seen' $(if ($seen.Count) { ($seen.Keys | Sort-Object) -join ', ' } else { 'none running' })
    Show 'CPU average' ('{0:N1} % of all cores' -f $avgCpu)
    Show 'CPU peak' ('{0:N1} %' -f $maxCpu)
    Show 'Memory (peak)' (Format-Size $peakMem)
    Add-Row 'Load' 'CPU average %' ('{0:N1}' -f $avgCpu)
    Add-Row 'Load' 'CPU peak %' ('{0:N1}' -f $maxCpu)
    Add-Row 'Load' 'Private memory peak' (Format-Size $peakMem)
    if ($avgCpu -ge 15) {
        Add-Finding ('The indexer averaged {0:N0}% CPU during the sample, so it is busy indexing right now.' -f $avgCpu) 'That is normal for a few hours after copying lots of files or a rebuild. If it lasts for days, remove big folders you never search (code, mail archives, VM disks) from the indexed locations, or run -Rebuild.'
    }
    if ($peakMem -ge 1GB) { Add-Finding ('The indexer is using {0} of memory.' -f (Format-Size $peakMem)) 'Usually a sign of a very large index. Remove big folders you never search, then restart the service with -Restart.' }
} else {
    Show 'CPU' 'Could not read performance counters'
    Add-Row 'Load' 'CPU' 'n/a'
}

# ---------- Index size ----------
Write-Section 'Index size'
$dataDir = $null
if ($searchReg -and $searchReg.DataDirectory) { $dataDir = [Environment]::ExpandEnvironmentVariables("$($searchReg.DataDirectory)") }
if (-not $dataDir) { $pd = $env:ProgramData; if (-not $pd) { $pd = 'C:\ProgramData' }; $dataDir = $pd + '\Microsoft\Search\Data\Applications\Windows' }
$indexRoot = $dataDir -replace '[\\/]Applications[\\/]Windows[\\/]?$', ''
Show 'Location' $indexRoot
Add-Row 'Index' 'Location' $indexRoot
$indexBytes = $null
if (Test-Path -LiteralPath $indexRoot) {
    try {
        $files = @(Get-ChildItem -LiteralPath $indexRoot -Recurse -File -Force -ErrorAction Stop)
        $indexBytes = [double](($files | Measure-Object Length -Sum).Sum)
        $db = $files | Where-Object { $_.Name -in 'Windows.edb', 'Windows.db', 'Windows-gather.db' } | Sort-Object Length -Descending | Select-Object -First 1
        Show 'Size' (Format-Size $indexBytes)
        if ($db) { Show 'Main database' ('{0} ({1})' -f $db.Name, (Format-Size $db.Length)) }
        Add-Row 'Index' 'Size bytes' ([int64]$indexBytes)
    } catch {
        Show 'Size' $(if ($isAdmin) { 'Could not read' } else { 'Admin needed' })
        Add-Row 'Index' 'Size' 'n/a'
    }
} else { Show 'Size' 'Folder not found'; Add-Row 'Index' 'Size' 'Folder not found' }
if ($null -ne $indexBytes -and $indexBytes -ge 2GB) {
    Add-Finding ('The search index is {0}, which is large. It usually grows from indexing mail, code or big media folders, or from Enhanced mode.' -f (Format-Size $indexBytes)) ('Remove folders you never search from the indexed locations, then run -Rebuild to shrink it. ' + $optionsFix)
}
$qualifier = $null; if ($indexRoot -match '^([A-Za-z]:)') { $qualifier = $Matches[1].ToUpper() }
if ($qualifier) {
    try {
        $vol = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $qualifier) -ErrorAction Stop
        if ($vol) {
            Show 'Drive free space' ('{0} free of {1} on {2}' -f (Format-Size $vol.FreeSpace), (Format-Size $vol.Size), $qualifier)
            Add-Row 'Index' 'Drive free bytes' $vol.FreeSpace $qualifier
            if ($vol.FreeSpace -lt 2GB) { Add-Finding ('Only {0} is free on {1}, where the index lives. Windows Search pauses indexing when the drive is nearly full.' -f (Format-Size $vol.FreeSpace), $qualifier) 'Free up space (Clear-TempAndCache.ps1, Get-HiddenSpaceReport.ps1), then search catches up on its own.' }
        }
    } catch { }
}

# ---------- Mode ----------
Write-Section 'Mode'
$mode = 'Unknown (not recorded)'
$gatherReg = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Windows Search\Gather\Windows\SystemIndex'
$enhanced = $null
foreach ($r in @($searchReg, $gatherReg)) { if ($r -and $null -ne $r.EnableFindMyFiles) { $enhanced = [int]$r.EnableFindMyFiles } }
if ($null -ne $enhanced) { $mode = if ($enhanced -eq 1) { 'Enhanced (indexes the whole PC)' } else { 'Classic (libraries and Desktop)' } }
Show 'Find my files' $mode
Add-Row 'Mode' 'Find my files' $mode
if ($enhanced -eq 1) { Add-Finding 'Enhanced mode is on, so the indexer crawls the whole PC. That uses more CPU, battery and index space.' 'Settings > Privacy & security > Searching Windows > Find my files: choose Classic, then add only the folders you search.' }

# ---------- Locations ----------
Write-Section 'Indexed locations'
$rulesRoot = 'HKLM:\SOFTWARE\Microsoft\Windows Search\CrawlScopeManager\Windows\SystemIndex'
$rules = New-Object System.Collections.Generic.List[object]
foreach ($set in 'DefaultRules', 'WorkingSetRules') {
    $keys = @(); try { $keys = @(Get-ChildItem -LiteralPath ($rulesRoot + '\' + $set) -ErrorAction Stop) } catch { }
    foreach ($k in $keys) {
        $v = Get-RegValues $k.PSPath
        if (-not $v -or -not $v.URL) { continue }
        $url = "$($v.URL)"
        $isDefault = ($set -eq 'DefaultRules') -or ($v.Default -eq 1)
        $rules.Add([pscustomobject]@{ Url = $url; Include = ($v.Include -eq 1); Default = $isDefault; Policy = ($v.Policy -eq 1); Problem = '' })
    }
}
# Working set rules override default rules for the same URL; keep the last one.
$byUrl = [ordered]@{}; foreach ($r in $rules) { $byUrl[$r.Url.ToLowerInvariant()] = $r }
$final = @($byUrl.Values)
foreach ($r in $final) {
    if (-not $r.Include -or $r.Url -notmatch '^file:///?(.+)$') { continue }
    $path = ($Matches[1] -replace '/', '\').TrimEnd('\')
    if ($path -match '\*') { continue }
    if ($path -match '^\\\\') { $r.Problem = 'network share'; continue }
    $drive = $null; if ($path -match '^([A-Za-z]:)') { $drive = $Matches[1].ToUpper() }
    if ($drive -and -not (Test-Path -LiteralPath ($drive + '\'))) { $r.Problem = 'drive not connected'; continue }
    if (-not (Test-Path -LiteralPath $path)) { $r.Problem = 'folder not found'; continue }
    if ($drive) {
        try { $ld = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $drive) -ErrorAction Stop; if ($ld -and $ld.DriveType -eq 2) { $r.Problem = 'removable drive' } } catch { }
    }
}
$included = @($final | Where-Object Include); $excluded = @($final | Where-Object { -not $_.Include })
$custom = @($final | Where-Object { -not $_.Default })
Show 'Rules' ('{0} include, {1} exclude, {2} added by you or an app' -f $included.Count, $excluded.Count, $custom.Count)
$mapi = @($included | Where-Object { $_.Url -match '^mapi' })
if ($mapi.Count) { Show 'Outlook mail' ('indexed ({0} store rule(s))' -f $mapi.Count) }
$toShow = if ($All) { $final } else { @($final | Where-Object { -not $_.Default -or $_.Problem }) }
if ($final.Count -eq 0) { Write-Host '  Could not read the location rules.' -ForegroundColor DarkYellow }
elseif ($toShow.Count) {
    $toShow | Sort-Object @{ E = { -not $_.Include } }, Url | Format-Table @{ N = 'Rule'; E = { if ($_.Include) { 'Include' } else { 'Exclude' } } },
        @{ N = 'Added by'; E = { if ($_.Policy) { 'Policy' } elseif ($_.Default) { 'Windows' } else { 'You/app' } } },
        @{ N = 'Location'; E = { Hide-Sid $_.Url } }, @{ N = 'Problem'; E = { $_.Problem } } -AutoSize -Wrap | Out-String -Width 200 | Write-Host
}
foreach ($r in $final) { Add-Row 'Location' $(if ($r.Include) { 'Include' } else { 'Exclude' }) (Hide-Sid $r.Url) ((@($(if ($r.Default) { 'default' } else { 'custom' }), $r.Problem) | Where-Object { $_ }) -join '; ') }
foreach ($r in @($final | Where-Object Problem)) {
    $fix = switch ($r.Problem) {
        'folder not found' { 'Remove it from the indexed locations. ' + $optionsFix }
        'drive not connected' { 'Reconnect the drive, or remove the location if the drive is gone. ' + $optionsFix }
        'removable drive' { 'Fine if the drive stays plugged in; otherwise remove it so the indexer stops retrying. ' + $optionsFix }
        default { 'Indexing network shares is slow and unreliable; remove it and search the share directly. ' + $optionsFix }
    }
    Add-Finding ('Indexed location {0}: {1}.' -f (Hide-Sid $r.Url), $r.Problem) $fix
}

# ---------- Policies ----------
Write-Section 'Policies'
$pol = Get-RegValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'
$polProps = @(); if ($pol) { $polProps = @($pol.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) }
if ($polProps.Count -eq 0) { Write-Host '  None set.' }
else {
    foreach ($p in $polProps) { Show $p.Name $p.Value; Add-Row 'Policy' $p.Name $p.Value }
    Write-Host '  (Set by group policy or a tweak tool; Windows Search follows these over your settings.)' -ForegroundColor DarkGray
}

# ---------- Errors ----------
Write-Section ('Windows Search errors and warnings (last {0} days)' -f $Days)
$events = @()
$eventsOk = $true
try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Search'; Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 2000 -ErrorAction Stop) }
catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' -and $_.Exception.Message -notmatch 'No events were found') { $eventsOk = $false } }
if (-not $eventsOk) { Write-Host '  Could not read the Application log.' -ForegroundColor DarkYellow }
elseif ($events.Count -eq 0) { Write-Host '  None.' }
else {
    $groups = @($events | Group-Object Id | Sort-Object Count -Descending)
    $list = @(); foreach ($g in $groups) {
        $first = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        $msg = (("$($first.Message)" -split "\r?\n" | Where-Object { $_.Trim() } | Select-Object -First 1))
        $msg = Hide-Sid $msg; if ($msg.Length -gt 110) { $msg = $msg.Substring(0, 107) + '...' }
        $list += [pscustomobject]@{ Id = $g.Name; Level = $first.LevelDisplayName; Count = $g.Count; Last = $first.TimeCreated; Message = $msg; Corrupt = (@($g.Group | Where-Object { "$($_.Message)" -match 'corrupt' }).Count -gt 0) }
    }
    $limit = if ($All) { $list.Count } else { [Math]::Min(10, $list.Count) }
    $list | Select-Object -First $limit | Format-Table Id, Level, Count, @{ N = 'Last'; E = { $_.Last.ToString('yyyy-MM-dd HH:mm') } }, Message -AutoSize -Wrap | Out-String -Width 200 | Write-Host
    if ($list.Count -gt $limit) { Write-Host ('  ...and {0} more event IDs (use -All).' -f ($list.Count - $limit)) -ForegroundColor DarkGray }
    foreach ($e in $list) { Add-Row 'Event' $e.Id $e.Count ('{0:yyyy-MM-dd HH:mm} {1}: {2}' -f $e.Last, $e.Level, $e.Message) }
    $corrupt = @($list | Where-Object Corrupt)
    $errCount = (@($events | Where-Object { $_.Level -le 2 })).Count
    if ($corrupt.Count) { Add-Finding ('Windows Search logged index corruption (event ID {0}) in the last {1} days.' -f (($corrupt.Id) -join ', '), $Days) 'Run this script with -Rebuild from an admin PowerShell. Windows also repairs some corruption on its own after a restart.' }
    elseif ($errCount -ge 10) { Add-Finding ('Windows Search logged {0} errors in the last {1} days.' -f $errCount, $Days) 'Restart the service with -Restart. If the same error keeps coming back, run -Rebuild.' }
}

# ---------- Findings ----------
Write-Section 'Findings'
if ($findings.Count -eq 0) { Write-Host 'Windows Search looks healthy: running, not overworked, a reasonable index size and no corruption logged.' -ForegroundColor Green }
else {
    $n = 0
    foreach ($f in $findings) {
        $n++
        Write-Host ("$n. " + $f.Text)
        if ($f.Fix) { Write-Host ('   Fix: ' + $f.Fix) -ForegroundColor DarkCyan }
        Add-Row 'Finding' ("Finding $n") $f.Text $f.Fix
    }
}

if ($CsvPath) {
    try {
        $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host ''; Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}

# ---------- Actions (only when asked) ----------
if ($Restart -or $Rebuild) {
    Write-Host ''
    $what = if ($Rebuild) { 'REBUILD the search index (Windows deletes it and indexes everything again; search is incomplete for a while)' } else { 'RESTART the Windows Search service' }
    if (-not $isAdmin) { Write-Host ('-Restart and -Rebuild need an admin PowerShell. Nothing was changed.') -ForegroundColor Red; return }
    if (-not $svc) { Write-Host 'Windows Search is not installed. Nothing was changed.' -ForegroundColor Red; return }
    if (-not $Force) {
        $answer = Read-Host ("About to $what. Type YES to continue")
        if ($answer -cne 'YES') { Write-Host 'Cancelled. Nothing was changed.' -ForegroundColor Yellow; return }
    }
    try {
        Stop-Service -Name WSearch -Force -ErrorAction Stop
        if ($Rebuild) { Set-ItemProperty -LiteralPath $searchKey -Name SetupCompletedSuccessfully -Value 0 -Type DWord -ErrorAction Stop }
        Start-Service -Name WSearch -ErrorAction Stop
        if ($Rebuild) { Write-Host 'Rebuild started. Leave the PC on and plugged in; check progress in Indexing Options.' -ForegroundColor Green }
        else { Write-Host 'Windows Search restarted.' -ForegroundColor Green }
    } catch {
        Write-Host ('Failed: ' + $_.Exception.Message) -ForegroundColor Red
        try { Start-Service -Name WSearch -ErrorAction Stop } catch { Write-Host 'Windows Search is not running. Start it with: Start-Service WSearch' -ForegroundColor Red }
    }
} else {
    Write-Host ''
    Write-Host 'Nothing was changed. Use -Restart or -Rebuild (admin) to act, or -OpenOptions to adjust indexed locations.' -ForegroundColor DarkGray
}

if ($OpenOptions) { try { Start-Process -FilePath 'control.exe' -ArgumentList 'srchadmin.dll' -ErrorAction Stop } catch { Write-Host 'Could not open Indexing Options. Press Win+R and run: control.exe srchadmin.dll' -ForegroundColor DarkYellow } }
