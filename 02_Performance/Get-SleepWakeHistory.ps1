<#
.SYNOPSIS
    Get-SleepWakeHistory.ps1 - Shows when this PC went to sleep and woke up
    over the last days, what woke it each time (you, a scheduled task, the
    network adapter, a USB device), what put it to sleep, and everything
    that is allowed to wake it right now, with plain-English findings.
    Read-only.

.DESCRIPTION
    Answers "why did my PC wake up at 3 AM?", "why is my laptop warm and
    the battery drained in my bag?" and "why does it wake right back up
    after I put it to sleep?".

    It reads:

      Sleep setup   Which sleep types this PC supports (classic S3 sleep or
                    Modern Standby), whether hibernate is available and
                    whether wake timers are allowed on AC and battery
      Timeline      Every sleep and wake in the last -Days days from the
                    System log: when it went to sleep, why (idle timeout,
                    lid or power button, an app), how long it slept and what
                    woke it, sorted into You (keyboard, mouse, lid, power
                    button), Timer (a scheduled task), Network, USB device,
                    Power source or Unknown. Modern Standby sessions are
                    paired from Kernel-Power events 506 and 507
      Wake sources  Each wake source with how many times it woke the PC,
                    how many of those were at night (11 PM - 6 AM) and the
                    last time
      Can wake now  Active wake timers (powercfg /waketimers), enabled
                    scheduled tasks set to "Wake the computer to run this
                    task", the Automatic Maintenance wake setting, devices
                    armed to wake the PC and network adapters with Wake on
                    Magic Packet or Wake on Pattern turned on
      Findings      Numbered, worst first, with fixes you apply yourself

    Sources (all local): Get-WinEvent on the System log
    (Power-Troubleshooter event 1, Kernel-Power events 42, 506 and 507),
    powercfg (/a, /q, /waketimers, /devicequery), Get-ScheduledTask,
    Get-NetAdapterPowerManagement, the Automatic Maintenance registry key
    and Win32_Battery.

    Safety level : READ-ONLY. Changes no settings, tasks or devices, makes
                   no network calls and writes nothing unless you pass
                   -CsvPath. Fixes are printed as suggestions only.
    Admin        : Not required. Run as administrator to also list active
                   wake timers (powercfg /waketimers needs it on most PCs).

.PARAMETER Days
    How many days of sleep and wake history to read, 1-60 (default 7).

.PARAMETER ShowAll
    List every sleep in the timeline instead of the 25 most recent.

.PARAMETER CsvPath
    Save the timeline, wake sources, wake causes and findings to a CSV.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-SleepWakeHistory.ps1
    Last 7 days of sleep and wake, plus what can wake the PC now.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-SleepWakeHistory.ps1 -Days 30 -ShowAll -CsvPath "$env:USERPROFILE\Desktop\sleep.csv"
    A month of history, every sleep listed, saved to a CSV.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 60)][int]$Days = 7,
    [switch]$ShowAll,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'
$findings = New-Object System.Collections.Generic.List[object]
$rows = New-Object System.Collections.Generic.List[object]
$notes = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Level, [string]$Text, [string]$Fix = '')
    $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text; Fix = $Fix })
}
function Add-Row([string]$Section, [string]$Item, $Value, [string]$Detail = '') {
    $rows.Add([pscustomobject]@{ Section = $Section; Item = $Item; Value = "$Value"; Detail = $Detail })
}
function Write-Section([string]$Title) { Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Cyan }
function Get-Prop {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [hashtable]) { return $Obj[$Name] }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}
function Format-Span($Span) {
    if ($null -eq $Span) { return 'n/a' }
    $t = [timespan]$Span
    if ($t.TotalMinutes -lt 1) { return ('{0} s' -f [math]::Max(0, [int]$t.TotalSeconds)) }
    if ($t.TotalHours -lt 1) { return ('{0} min' -f [int][math]::Floor($t.TotalMinutes)) }
    if ($t.TotalDays -lt 1) { return ('{0} h {1} min' -f [int][math]::Floor($t.TotalHours), $t.Minutes) }
    return ('{0} d {1} h' -f [int][math]::Floor($t.TotalDays), $t.Hours)
}
function Format-When($Date) { if ($null -eq $Date) { return 'n/a' } return ([datetime]$Date).ToString('ddd MM-dd HH:mm') }
function Test-Night($Date) { if ($null -eq $Date) { return $false } $h = ([datetime]$Date).Hour; return ($h -ge 23 -or $h -lt 6) }
function Limit-Text([string]$Text, [int]$Max = 60) { if ($Text.Length -le $Max) { return $Text } return $Text.Substring(0, $Max - 3) + '...' }

# Parses the ISO times in Power-Troubleshooter events (they carry hidden
# left-to-right marks and 9-digit fractions that [datetime] can't read).
function ConvertFrom-EventTime([string]$Text) {
    if (-not $Text) { return $null }
    $clean = $Text -replace '[\u200E\u200F]', ''
    if ($clean -match '(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})') {
        $utc = [datetime]::ParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        return [datetime]::SpecifyKind($utc, [DateTimeKind]::Utc).ToLocalTime()
    }
    return $null
}

# Reads named <Data> values from an event, falling back to an empty table.
function Get-EventData($Event) {
    $data = @{}
    try {
        if ($Event.PSObject.Methods['ToXml']) {
            $xml = [xml]$Event.ToXml()
            foreach ($d in @($xml.Event.EventData.Data)) {
                $n = Get-Prop $d 'Name'
                if ($n) { $data[$n] = "$($d.'#text')" }
            }
        }
    } catch { }
    return $data
}

# Sorts a wake or exit reason into a category. Order matters: timers first
# (task names can contain any word), and HID keyboards before USB.
function Get-WakeKind([string]$Source) {
    $s = "$Source"
    if (-not $s.Trim() -or $s -match '^\s*(unknown|0)\s*$') { return 'Unknown' }
    if ($s -match 'timer|scheduled task|NT TASK|\btask\b') { return 'Timer' }
    if ($s -match 'power button|\blid\b|keyboard|mouse|\bHID\b|\binput\b|touch|\bpen\b|fingerprint') { return 'You' }
    if ($s -match 'ethernet|wi-?fi|wireless|wlan|\blan\b|network|\bnic\b|gbe|killer|802\.11|remote') { return 'Network' }
    if ($s -match 'battery|ac adapter|power source|charger|\bAC\b|\bDC\b') { return 'Power source' }
    if ($s -match 'usb|xhci|host controller|hub') { return 'USB device' }
    return 'Other device'
}
function Get-WakeSourceText([string]$Raw) {
    $t = ("$Raw" -replace '\s+', ' ').Trim()
    $t = $t -replace '^Device\s*-\s*', '' -replace '^Timer\s*-\s*', 'Timer: '
    if ($t -match "execute '([^']+)'") { $t = "Timer: task $($Matches[1] -replace '^NT TASK', '')" }
    if (-not $t) { $t = 'Unknown' }
    return $t
}

# Wrappers so the mock test can stand in for external tools.
function Invoke-PowerCfg([string[]]$CfgArgs) { try { return @(& powercfg.exe @CfgArgs 2>&1 | ForEach-Object { "$_" }) } catch { return @() } }
function Get-LogEvents([string]$Provider, [int[]]$Ids, [datetime]$Since) {
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $Provider; Id = $Ids; StartTime = $Since } -ErrorAction Stop)
    } catch {
        if ($_.Exception.Message -notmatch 'No events were found') { $notes.Add("Could not read $Provider events: $($_.Exception.Message)") }
        return @()
    }
}

Write-Host 'Get-SleepWakeHistory - when this PC slept, what woke it and what can wake it (read-only)' -ForegroundColor White

# ------------------------------------------------------------- Sleep setup
$hasBattery = $false
try { $hasBattery = @(Get-CimInstance Win32_Battery -ErrorAction Stop).Count -gt 0 } catch { }

$avail = Invoke-PowerCfg @('/a')
$availPart = (($avail -join ' ') -split 'not available')[0]
$modernStandby = $availPart -match 'S0 Low Power Idle'
$s3 = $availPart -match 'Standby \(S3\)'
$hibernate = $availPart -match 'Hibernate'
$sleepType = if ($modernStandby) { 'Modern Standby (S0 Low Power Idle)' } elseif ($s3) { 'Classic sleep (S3)' } elseif ($avail.Count) { 'No standby sleep available' } else { 'unknown (powercfg /a gave no answer)' }

$rtcName = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'Important wake timers only' }
$rtcAc = $null; $rtcDc = $null
foreach ($l in (Invoke-PowerCfg @('/q', 'SCHEME_CURRENT', 'SUB_SLEEP', 'RTCWAKE'))) {
    if ($l -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') { $rtcAc = [Convert]::ToInt32($Matches[1], 16) }
    if ($l -match 'Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)') { $rtcDc = [Convert]::ToInt32($Matches[1], 16) }
}
function Format-Rtc($v) { if ($null -eq $v) { return 'n/a' } if ($rtcName.ContainsKey([int]$v)) { return $rtcName[[int]$v] } return "value $v" }

# ---------------------------------------------------------------- History
$since = (Get-Date).AddDays(-$Days)
$ptEvents = Get-LogEvents 'Microsoft-Windows-Power-Troubleshooter' @(1) $since
$kpEvents = Get-LogEvents 'Microsoft-Windows-Kernel-Power' @(42, 506, 507) $since
$sleepEvents = @($kpEvents | Where-Object { $_.Id -eq 42 })

# "Why it went to sleep" comes from the Kernel-Power 42 event logged closest
# to the sleep time (within 3 minutes).
function Get-SleepReason($At) {
    if ($null -eq $At) { return '' }
    $best = $null; $bestGap = 181
    foreach ($e in $sleepEvents) {
        $gap = [math]::Abs((New-TimeSpan -Start $e.TimeCreated -End $At).TotalSeconds)
        if ($gap -lt $bestGap) { $best = $e; $bestGap = $gap }
    }
    if (-not $best) { return '' }
    if ("$($best.Message)" -match 'Sleep Reason:\s*(.+)') { return $Matches[1].Trim() }
    return ''
}

$timeline = New-Object System.Collections.Generic.List[object]
foreach ($e in $ptEvents) {
    $d = Get-EventData $e
    $msg = "$($e.Message)"
    $sleepAt = ConvertFrom-EventTime $d['SleepTime']
    $wakeAt = ConvertFrom-EventTime $d['WakeTime']
    if (-not $sleepAt -and $msg -match 'Sleep Time:\s*(\S+)') { $sleepAt = ConvertFrom-EventTime $Matches[1] }
    if (-not $wakeAt -and $msg -match 'Wake Time:\s*(\S+)') { $wakeAt = ConvertFrom-EventTime $Matches[1] }
    if (-not $wakeAt) { $wakeAt = $e.TimeCreated }
    $raw = $d['WakeSourceText']
    if (-not $raw -and $msg -match 'Wake Source:\s*(.+)') { $raw = $Matches[1] }
    $src = Get-WakeSourceText $raw
    $timeline.Add([pscustomobject]@{
        Type = 'Sleep'; SleptAt = $sleepAt; WokeAt = $wakeAt
        Asleep = $(if ($sleepAt) { New-TimeSpan -Start $sleepAt -End $wakeAt } else { $null })
        Because = (Get-SleepReason $sleepAt); Source = $src; Kind = (Get-WakeKind $src)
    })
}

# Modern Standby: pair each exit (507) with the entry (506) before it.
$open = $null
foreach ($e in @($kpEvents | Where-Object { $_.Id -in 506, 507 } | Sort-Object TimeCreated)) {
    $reason = ''
    if ("$($e.Message)" -match 'Reason:\s*(.+)') { $reason = $Matches[1].Trim().TrimEnd('.') }
    if ($e.Id -eq 506) { $open = [pscustomobject]@{ At = $e.TimeCreated; Reason = $reason }; continue }
    $src = if ($reason) { $reason } else { 'Unknown' }
    $timeline.Add([pscustomobject]@{
        Type = 'Modern Standby'; SleptAt = $(if ($open) { $open.At } else { $null }); WokeAt = $e.TimeCreated
        Asleep = $(if ($open) { New-TimeSpan -Start $open.At -End $e.TimeCreated } else { $null })
        Because = $(if ($open) { $open.Reason } else { '' }); Source = $src; Kind = (Get-WakeKind $src)
    })
    $open = $null
}
$timeline = @($timeline | Sort-Object WokeAt -Descending)
$userWakes = @($timeline | Where-Object { $_.Kind -eq 'You' })
$autoWakes = @($timeline | Where-Object { $_.Kind -ne 'You' })
$nightAuto = @($autoWakes | Where-Object { Test-Night $_.WokeAt })
$quickWakes = @($timeline | Where-Object { $_.Kind -ne 'You' -and $null -ne $_.Asleep -and $_.Asleep.TotalSeconds -lt 120 })
$totalAsleep = [timespan]::Zero
foreach ($t in $timeline) { if ($null -ne $t.Asleep -and $t.Asleep.TotalSeconds -gt 0) { $totalAsleep += $t.Asleep } }

$sources = @($timeline | Group-Object Source | ForEach-Object {
    $g = @($_.Group)
    [pscustomobject]@{
        Source = $_.Name; Kind = $g[0].Kind; Count = $g.Count
        Night = @($g | Where-Object { Test-Night $_.WokeAt }).Count
        Last = ($g | Sort-Object WokeAt -Descending | Select-Object -First 1).WokeAt
    }
} | Sort-Object Count -Descending)

# --------------------------------------------------------- What can wake it
$timers = New-Object System.Collections.Generic.List[object]
$timerNote = ''
$wt = Invoke-PowerCfg @('/waketimers')
if (($wt -join ' ') -match 'administrator|privilege|denied') { $timerNote = 'run as administrator to list them' }
else {
    $cur = $null
    foreach ($l in $wt) {
        if ($l -match '^\s*Timer set by\s+(.+?)\s+expires at\s+(.+?)\.?\s*$') {
            $cur = [pscustomobject]@{ Owner = $Matches[1].Trim(); Expires = $Matches[2].Trim(); Reason = '' }
            $timers.Add($cur)
        } elseif ($l -match '^\s*Reason:\s*(.+)$' -and $cur) { $cur.Reason = Get-WakeSourceText $Matches[1] }
    }
}

$wakeTasks = @()
$taskNote = ''
try {
    $wakeTasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
        (Get-Prop (Get-Prop $_ 'Settings') 'WakeToRun') -eq $true -and "$(Get-Prop $_ 'State')" -ne 'Disabled'
    } | ForEach-Object {
        $p = "$(Get-Prop $_ 'TaskPath')"
        $next = $null
        try { $next = Get-Prop (Get-ScheduledTaskInfo -InputObject $_ -ErrorAction Stop) 'NextRunTime' } catch { }
        [pscustomobject]@{ Task = ($p + (Get-Prop $_ 'TaskName')); Microsoft = ($p -like '\Microsoft\*'); NextRun = $next }
    } | Sort-Object Microsoft, Task)
} catch { $taskNote = "Could not list scheduled tasks: $($_.Exception.Message)" }

$maintWake = $null
try { $maintWake = Get-Prop (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' -ErrorAction Stop) 'WakeUp' } catch { }

$armed = @(Invoke-PowerCfg @('/devicequery', 'wake_armed') | Where-Object { $_ -and $_.Trim() -and $_ -notmatch '^\s*NONE\s*$' } | ForEach-Object { $_.Trim() })

$nicWake = @()
try {
    $nicWake = @(Get-NetAdapterPowerManagement -ErrorAction Stop | Where-Object {
        "$(Get-Prop $_ 'WakeOnMagicPacket')" -eq 'Enabled' -or "$(Get-Prop $_ 'WakeOnPattern')" -eq 'Enabled'
    } | ForEach-Object {
        [pscustomobject]@{ Name = "$(Get-Prop $_ 'Name')"; Magic = "$(Get-Prop $_ 'WakeOnMagicPacket')"; Pattern = "$(Get-Prop $_ 'WakeOnPattern')" }
    })
} catch { }

# ---------------------------------------------------------------- Findings
if ($nightAuto.Count) {
    $top = @($nightAuto | Group-Object Source | Sort-Object Count -Descending)[0]
    $lvl = if ($nightAuto.Count -ge 3) { 'High' } else { 'Medium' }
    Add-Finding $lvl ("The PC woke up on its own {0} time(s) at night (11 PM - 6 AM). Most often: {1} ({2}x)." -f $nightAuto.Count, (Limit-Text $top.Name 80), $top.Count) 'See the findings for that wake source below. Timers come from scheduled tasks, network wakes from the adapter, and unknown wakes are often the BIOS clock or a USB device.'
}
$timerWakes = @($timeline | Where-Object { $_.Kind -eq 'Timer' })
if ($timerWakes.Count) {
    $names = ($timerWakes | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$(Limit-Text $_.Name 70) ($($_.Count)x)" }) -join '; '
    Add-Finding 'Medium' ("Scheduled tasks woke the PC {0} time(s): {1}." -f $timerWakes.Count, $names) 'Untick "Wake the computer to run this task" on that task in Task Scheduler (Conditions tab), or set "Allow wake timers" to Disabled or Important only in Power Options > Advanced settings > Sleep.'
}
$netWakes = @($timeline | Where-Object { $_.Kind -eq 'Network' })
if ($netWakes.Count) {
    Add-Finding 'Medium' ("The network adapter woke the PC {0} time(s). Traffic on the network can wake it, not just you." -f $netWakes.Count) 'Device Manager > the network adapter > Power Management: tick "Only allow a magic packet to wake the computer", or untick "Allow this device to wake the computer".'
}
if ($quickWakes.Count -ge 2) {
    Add-Finding 'Medium' ("The PC woke back up less than 2 minutes after going to sleep {0} time(s), without you." -f $quickWakes.Count) 'Look at the wake source on those rows. A mouse, a USB hub or a network adapter is the usual cause.'
}
$unknown = @($timeline | Where-Object { $_.Kind -eq 'Unknown' })
if ($unknown.Count -ge 3) {
    Add-Finding 'Low' ("Windows couldn't tell what woke the PC {0} time(s)." -f $unknown.Count) 'Check the BIOS/UEFI for "Wake on RTC/alarm", "Wake on LAN" or "USB wake" options, and update the BIOS and chipset drivers.'
}
$usbWakes = @($timeline | Where-Object { $_.Kind -in 'USB device', 'Other device' })
if ($usbWakes.Count -ge 3) {
    Add-Finding 'Low' ("A USB or other device woke the PC {0} time(s)." -f $usbWakes.Count) 'Device Manager > that device (or its USB hub) > Power Management > untick "Allow this device to wake the computer". Keep it on for the keyboard you wake the PC with.'
}
if ($hasBattery -and $rtcDc -eq 1) {
    Add-Finding 'Medium' 'Wake timers are enabled on battery, so scheduled tasks can wake the laptop in a bag and drain it.' 'Power Options > Change plan settings > Change advanced power settings > Sleep > Allow wake timers > On battery: Disabled (or Important wake timers only).'
}
$thirdParty = @($wakeTasks | Where-Object { -not $_.Microsoft })
if ($thirdParty.Count) {
    Add-Finding 'Low' ("{0} non-Microsoft scheduled task(s) are set to wake the PC: {1}." -f $thirdParty.Count, (($thirdParty | Select-Object -First 4 | ForEach-Object { $_.Task }) -join ', ')) 'In Task Scheduler open each task > Conditions > untick "Wake the computer to run this task" if you do not need it.'
}
if ("$maintWake" -eq '1') {
    Add-Finding 'Low' 'Automatic Maintenance is allowed to wake the PC to run updates and maintenance.' 'Control Panel > Security and Maintenance > Maintenance > Change maintenance settings > untick "Allow scheduled maintenance to wake up my computer".'
}
$patternNics = @($nicWake | Where-Object { $_.Pattern -eq 'Enabled' })
if ($patternNics.Count) {
    Add-Finding 'Low' ("Wake on Pattern is on for: {0}. Ordinary network chatter can match a pattern and wake the PC." -f (($patternNics | ForEach-Object { $_.Name }) -join ', ')) 'Device Manager > adapter > Power Management > "Only allow a magic packet to wake the computer", or Advanced > Wake on Pattern Match: Disabled.'
}
if ($modernStandby -and $hasBattery) {
    Add-Finding 'Info' 'This laptop uses Modern Standby, which stays partly awake while "asleep". If the battery drains overnight, the sleep study shows which apps and devices kept it busy.' 'As administrator run: powercfg /sleepstudy /output "$env:USERPROFILE\Desktop\sleepstudy.html" and open the file. Hibernate (or "Hibernate after" a few hours) stops the drain.'
}
if (-not $timeline.Count) {
    Add-Finding 'Info' ("No sleep or wake was logged in the last {0} day(s). The PC may never sleep, or the System log was cleared." -f $Days) 'Check Settings > System > Power & battery > Screen and sleep. Get-PowerReport.ps1 shows what is keeping the PC awake.'
}
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted = @($findings | Sort-Object { $order[$_.Level] })

# ------------------------------------------------------------------ Output
Write-Section 'Sleep setup'
Write-Host ("  Sleep type            : {0}" -f $sleepType)
Write-Host ("  Hibernate available   : {0}" -f $(if ($hibernate) { 'Yes' } elseif ($avail.Count) { 'No' } else { 'unknown' }))
Write-Host ("  Wake timers allowed   : plugged in {0}{1}" -f (Format-Rtc $rtcAc), $(if ($hasBattery) { ", on battery $(Format-Rtc $rtcDc)" } else { '' }))
Write-Host ("  Laptop (has battery)  : {0}" -f $(if ($hasBattery) { 'Yes' } else { 'No' }))

Write-Section ("Summary (last {0} days)" -f $Days)
Write-Host ("  Sleeps logged         : {0} ({1} classic sleep, {2} Modern Standby)" -f $timeline.Count, @($timeline | Where-Object { $_.Type -eq 'Sleep' }).Count, @($timeline | Where-Object { $_.Type -ne 'Sleep' }).Count)
Write-Host ("  Time asleep           : {0}" -f (Format-Span $totalAsleep))
Write-Host ("  Woken by you          : {0}" -f $userWakes.Count)
Write-Host ("  Woke on its own       : {0} ({1} at night)" -f $autoWakes.Count, $nightAuto.Count)
Write-Host ("  Woke within 2 minutes : {0}" -f $quickWakes.Count)

Write-Section 'Timeline (newest first)'
$show = if ($ShowAll) { $timeline } else { @($timeline | Select-Object -First 25) }
if (-not $show.Count) { Write-Host '  (nothing logged)' }
else {
    Write-Host ('  {0,-16} {1,-16} {2,-11} {3,-20} {4}' -f 'Went to sleep', 'Woke', 'Asleep', 'Slept because', 'Woken by')
    foreach ($t in $show) {
        $line = '  {0,-16} {1,-16} {2,-11} {3,-20} {4}' -f (Format-When $t.SleptAt), (Format-When $t.WokeAt), (Format-Span $t.Asleep), (Limit-Text "$($t.Because)" 20), ("[{0}] {1}" -f $t.Kind, (Limit-Text $t.Source 60))
        $color = if ($t.Kind -ne 'You' -and (Test-Night $t.WokeAt)) { 'Yellow' } elseif ($t.Kind -eq 'You') { 'Gray' } else { 'White' }
        Write-Host $line -ForegroundColor $color
    }
    if (-not $ShowAll -and $timeline.Count -gt 25) { Write-Host ("  ... {0} older, add -ShowAll to list them" -f ($timeline.Count - 25)) -ForegroundColor DarkGray }
}

Write-Section 'Wake sources'
if (-not $sources.Count) { Write-Host '  (none)' }
foreach ($s in $sources) { Write-Host ('  {0,4}x  {1,-12} night {2,-3} last {3}  {4}' -f $s.Count, $s.Kind, $s.Night, (Format-When $s.Last), (Limit-Text $s.Source 70)) }

Write-Section 'What can wake this PC now'
if ($timerNote) { Write-Host "  Wake timers           : $timerNote" -ForegroundColor DarkGray }
elseif (-not $timers.Count) { Write-Host '  Wake timers           : none active' }
else {
    Write-Host ("  Wake timers           : {0} active" -f $timers.Count)
    foreach ($t in $timers) { Write-Host ("     - expires {0}: {1}" -f $t.Expires, $(if ($t.Reason) { Limit-Text $t.Reason 90 } else { Limit-Text $t.Owner 90 })) }
}
if ($taskNote) { Write-Host "  Wake-to-run tasks     : $taskNote" -ForegroundColor DarkYellow }
else {
    Write-Host ("  Wake-to-run tasks     : {0} enabled ({1} non-Microsoft)" -f $wakeTasks.Count, $thirdParty.Count)
    foreach ($t in $wakeTasks) { Write-Host ("     - {0}{1}{2}" -f $t.Task, $(if (-not $t.Microsoft) { '  [non-Microsoft]' } else { '' }), $(if ($t.NextRun) { "  next $(Format-When $t.NextRun)" } else { '' })) }
}
Write-Host ("  Maintenance can wake  : {0}" -f $(switch ("$maintWake") { '1' { 'Yes' } '0' { 'No' } default { 'not set (Windows default)' } }))
Write-Host ("  Devices armed to wake : {0}" -f $(if ($armed.Count) { $armed.Count } else { 'none' }))
foreach ($a in $armed) { Write-Host "     - $a" }
if ($nicWake.Count) {
    Write-Host '  Network adapter wake  :'
    foreach ($nw in $nicWake) { Write-Host ("     - {0}: magic packet {1}, pattern {2}" -f $nw.Name, $nw.Magic, $nw.Pattern) }
}
foreach ($nt in $notes) { Write-Host "  $nt" -ForegroundColor DarkYellow }

Write-Section 'Findings'
if (-not $sorted.Count) { Write-Host '  No problems found. The PC only woke when you woke it.' -ForegroundColor Green }
$n = 0
foreach ($f in $sorted) {
    $n++
    $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Gray' } default { 'DarkGray' } }
    Write-Host ("  {0}. [{1}] {2}" -f $n, $f.Level, $f.Text) -ForegroundColor $color
    if ($f.Fix) { Write-Host ("     Fix: {0}" -f $f.Fix) -ForegroundColor DarkGray }
}

# ----------------------------------------------------------------------- CSV
if ($CsvPath) {
    Add-Row 'Setup' 'SleepType' $sleepType; Add-Row 'Setup' 'Hibernate' $hibernate
    Add-Row 'Setup' 'WakeTimersAC' (Format-Rtc $rtcAc); Add-Row 'Setup' 'WakeTimersDC' (Format-Rtc $rtcDc)
    foreach ($t in $timeline) { Add-Row ("Timeline-$($t.Type)") (Format-When $t.WokeAt) $t.Kind ("slept {0}, asleep {1}, because {2}, woken by {3}" -f (Format-When $t.SleptAt), (Format-Span $t.Asleep), $t.Because, $t.Source) }
    foreach ($s in $sources) { Add-Row 'WakeSource' $s.Source $s.Count ("{0}, {1} at night, last {2}" -f $s.Kind, $s.Night, (Format-When $s.Last)) }
    foreach ($t in $timers) { Add-Row 'WakeTimer' $t.Owner $t.Expires $t.Reason }
    foreach ($t in $wakeTasks) { Add-Row 'WakeTask' $t.Task $(if ($t.Microsoft) { 'Microsoft' } else { 'Non-Microsoft' }) (Format-When $t.NextRun) }
    foreach ($a in $armed) { Add-Row 'WakeArmedDevice' $a 'armed' }
    foreach ($nw in $nicWake) { Add-Row 'NetworkWake' $nw.Name ("magic {0}, pattern {1}" -f $nw.Magic, $nw.Pattern) }
    foreach ($f in $sorted) { Add-Row 'Finding' $f.Level $f.Text $f.Fix }
    try {
        $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host ''
        Write-Host ("Saved {0} row(s) to {1}" -f $rows.Count, $CsvPath) -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
Write-Host ''
Write-Host 'Nothing was changed. Fixes above are suggestions only.' -ForegroundColor DarkGray
