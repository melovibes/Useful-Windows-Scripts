<#
.SYNOPSIS
    Get-ThermalReport.ps1 - Shows whether this PC is running hot or slowing
    its CPU down to cool off: live CPU speed versus its rated speed, thermal
    zone temperatures and limits, how often firmware throttled the CPU in the
    last few days, power settings that cap CPU speed, and NVIDIA GPU
    temperature when available, with plain-English findings. Read-only.

.DESCRIPTION
    Answers "why does my PC get slow when it's been working for a while?"
    Laptops and small desktops slow the CPU down when they get too hot or
    when power is limited. This script watches the CPU for -Seconds seconds
    (default 15) and puts what it sees in one report:

      CPU          Model, cores, rated (base) speed, and the actual speed,
                   busy % and "% of rated speed" over the sample
                   (average, lowest and highest)
      Thermal      Every ACPI thermal zone Windows exposes: temperature,
                   "% passive limit" (below 100 means Windows is slowing
                   the CPU to cool it) and throttle reason
      Throttling   Times firmware limited CPU speed in the last -Days days
                   (System log, Kernel-Processor-Power event 37) with total
                   time limited, plus thermal warnings from Kernel-Power
      Power        Active power plan, Windows power mode (best efficiency /
                   balanced / best performance), maximum processor state
                   on AC and battery, and whether the PC is on battery now
      GPU          NVIDIA GPU temperature, load and clock, only if
                   nvidia-smi is installed (it ships with the driver)
      Findings     Numbered list of what to look at, with what to do

    Tip: throttling only shows up under load. Run it while a game, render or
    big compile is running, or add -Stress to keep every core busy during the
    sample so you can see whether speed drops as the PC heats up.

    Sources (all local): Get-CimInstance Win32_Processor and Win32_Battery,
    Get-Counter (Processor Information and Thermal Zone Information
    counters), MSAcpi_ThermalZoneTemperature (admin only, used when the
    counters are missing), Get-WinEvent on the System log, powercfg and the
    power mode registry value, and nvidia-smi when present.

    Safety level : READ-ONLY. Changes no settings, makes no network calls and
                   writes nothing unless you pass -CsvPath. -Stress only
                   runs busy loops in background PowerShell jobs for the
                   sample time (max 120 s) and always stops them, even if
                   you press Ctrl+C. Fixes are printed as suggestions only.

    Admin        : Not required. Without admin, temperatures come only from
                   the Thermal Zone Information counters; running as
                   administrator also tries MSAcpi_ThermalZoneTemperature.

    Note: ACPI thermal zones are what the motherboard reports to Windows.
    They are often not the CPU core temperature, and some PCs report a fixed
    placeholder value (for example 27.8 C that never changes). Use the
    throttling and speed numbers as the main signal.

.PARAMETER Seconds
    How long to watch the CPU, 5-120 seconds (default 15).

.PARAMETER Days
    How many days of the System log to check for throttling events (default 7).

.PARAMETER Stress
    Keep every logical core busy during the sample so throttling shows up.
    Expect the fans to spin up. Stopped automatically when the sample ends.

.PARAMETER CsvPath
    Save every sample, thermal zone, event summary and setting to a CSV.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-ThermalReport.ps1
    Watch for 15 seconds and report.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-ThermalReport.ps1 -Stress -Seconds 60
    Load every core for a minute and see whether the CPU slows down as it heats up.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-ThermalReport.ps1 -Days 30 -CsvPath "$env:USERPROFILE\Desktop\thermal.csv"
#>
[CmdletBinding()]
param(
    [ValidateRange(5, 120)][int]$Seconds = 15,
    [ValidateRange(1, 365)][int]$Days = 7,
    [switch]$Stress,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'
$findings = New-Object System.Collections.Generic.List[object]
$rows = New-Object System.Collections.Generic.List[object]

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
function Get-Avg($Values) { $v = @($Values | Where-Object { $null -ne $_ }); if ($v.Count) { return [math]::Round((($v | Measure-Object -Average).Average), 1) } return $null }
function Get-Min($Values) { $v = @($Values | Where-Object { $null -ne $_ }); if ($v.Count) { return [math]::Round((($v | Measure-Object -Minimum).Minimum), 1) } return $null }
function Get-Max($Values) { $v = @($Values | Where-Object { $null -ne $_ }); if ($v.Count) { return [math]::Round((($v | Measure-Object -Maximum).Maximum), 1) } return $null }
function Format-Num($n, [string]$Unit = '') { if ($null -eq $n) { return 'n/a' } return ('{0}{1}' -f $n, $Unit) }

# Wrappers so the mock test can stand in for external tools.
function Invoke-PowerCfg([string[]]$CfgArgs) { try { return @(& powercfg.exe @CfgArgs 2>$null) } catch { return @() } }
function Invoke-NvidiaSmi {
    $cmd = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { return $null }
    try { return @(& $cmd.Source '--query-gpu=name,temperature.gpu,utilization.gpu,clocks.sm,clocks.max.sm' '--format=csv,noheader,nounits' 2>$null) } catch { return $null }
}

$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

Write-Host 'Get-ThermalReport - CPU heat and throttling check (read-only)' -ForegroundColor White

# ----------------------------------------------------------------- CPU info
$cpuName = 'Unknown CPU'; $baseMHz = $null; $cores = $null; $threads = $null
try {
    $cpus = @(Get-CimInstance Win32_Processor -ErrorAction Stop)
    if ($cpus.Count) {
        $cpuName = ("$(Get-Prop $cpus[0] 'Name')").Trim()
        $baseMHz = Get-Prop $cpus[0] 'MaxClockSpeed'
        $cores = ($cpus | ForEach-Object { [int](Get-Prop $_ 'NumberOfCores') } | Measure-Object -Sum).Sum
        $threads = ($cpus | ForEach-Object { [int](Get-Prop $_ 'NumberOfLogicalProcessors') } | Measure-Object -Sum).Sum
    }
} catch { Write-Host "  Could not read CPU details: $($_.Exception.Message)" -ForegroundColor DarkYellow }

# ------------------------------------------------------------ power settings
$onBattery = $false; $batteryPct = $null
try {
    $bats = @(Get-CimInstance Win32_Battery -ErrorAction Stop)
    if ($bats.Count) {
        $onBattery = [bool](@($bats | Where-Object { (Get-Prop $_ 'BatteryStatus') -eq 1 }).Count)
        $batteryPct = Get-Prop $bats[0] 'EstimatedChargeRemaining'
    }
} catch { }

$planName = 'Unknown'
$active = Invoke-PowerCfg @('/getactivescheme')
foreach ($l in $active) { if ("$l" -match '\(([^)]+)\)\s*\*?\s*$') { $planName = $Matches[1]; break } }

$maxAc = $null; $maxDc = $null; $minAc = $null
foreach ($pair in @(@('PROCTHROTTLEMAX', 'max'), @('PROCTHROTTLEMIN', 'min'))) {
    $out = Invoke-PowerCfg @('/query', 'SCHEME_CURRENT', 'SUB_PROCESSOR', $pair[0])
    foreach ($l in $out) {
        if ("$l" -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') { if ($pair[1] -eq 'max') { $maxAc = [Convert]::ToInt32($Matches[1], 16) } else { $minAc = [Convert]::ToInt32($Matches[1], 16) } }
        if ("$l" -match 'Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)') { if ($pair[1] -eq 'max') { $maxDc = [Convert]::ToInt32($Matches[1], 16) } }
    }
}

$modeNames = @{
    '961cc777-2547-4f9d-8174-7d86181b8a7a' = 'Best power efficiency'
    '00000000-0000-0000-0000-000000000000' = 'Balanced'
    'ded574b5-45a0-4f42-8737-46345c09c238' = 'Best performance'
}
$modeAc = $null; $modeDc = $null
try {
    $pk = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -ErrorAction Stop
    $a = "$(Get-Prop $pk 'ActiveOverlayAcPowerScheme')".ToLower(); $d = "$(Get-Prop $pk 'ActiveOverlayDcPowerScheme')".ToLower()
    if ($a) { $modeAc = $(if ($modeNames.ContainsKey($a)) { $modeNames[$a] } else { 'Custom' }) }
    if ($d) { $modeDc = $(if ($modeNames.ContainsKey($d)) { $modeNames[$d] } else { 'Custom' }) }
} catch { }
$modeNow = $(if ($onBattery) { $modeDc } else { $modeAc })

# ------------------------------------------------------------- live sample
$counterPaths = @(
    '\Processor Information(_Total)\% Processor Performance',
    '\Processor Information(_Total)\% Processor Time',
    '\Thermal Zone Information(*)\Temperature',
    '\Thermal Zone Information(*)\% Passive Limit',
    '\Thermal Zone Information(*)\Throttle Reasons'
)
$jobs = @()
$samples = New-Object System.Collections.Generic.List[object]
$zones = @{}
$counterError = $null
try {
    if ($Stress) {
        $n = $(if ($threads) { [int]$threads } else { [Environment]::ProcessorCount })
        $until = (Get-Date).AddSeconds($Seconds + 3)
        Write-Host ("Stress: keeping {0} logical processors busy for about {1} seconds..." -f $n, $Seconds) -ForegroundColor Yellow
        for ($j = 0; $j -lt $n; $j++) {
            $jobs += Start-Job -ScriptBlock { param($u) $x = 0; while ((Get-Date) -lt $u) { $x = ($x + 1) % 1000003 } } -ArgumentList $until
        }
        Start-Sleep -Seconds 2
    }
    Write-Host ("Watching the CPU for {0} seconds..." -f $Seconds) -ForegroundColor DarkGray
    $sets = @(Get-Counter -Counter $counterPaths -SampleInterval 1 -MaxSamples $Seconds -ErrorAction SilentlyContinue -ErrorVariable cerr)
    if (-not $sets.Count -and $cerr) { $counterError = "$($cerr[0])" }
    $i = 0
    foreach ($set in $sets) {
        $i++
        $perf = $null; $busy = $null
        foreach ($s in @(Get-Prop $set 'CounterSamples')) {
            $path = "$(Get-Prop $s 'Path')".ToLower(); $val = [double](Get-Prop $s 'CookedValue'); $inst = "$(Get-Prop $s 'InstanceName')"
            if ($path -like '*processor information(_total)\% processor performance') { $perf = $val }
            elseif ($path -like '*processor information(_total)\% processor time') { $busy = $val }
            elseif ($path -like '*thermal zone information(*') {
                if (-not $zones.ContainsKey($inst)) { $zones[$inst] = @{ Temps = New-Object System.Collections.Generic.List[double]; Passive = New-Object System.Collections.Generic.List[double]; Reasons = New-Object System.Collections.Generic.List[double] } }
                if ($path -like '*\temperature') { if ($val -gt 0) { $zones[$inst].Temps.Add([math]::Round($val - 273.15, 1)) } }
                elseif ($path -like '*\% passive limit') { $zones[$inst].Passive.Add($val) }
                elseif ($path -like '*\throttle reasons') { $zones[$inst].Reasons.Add($val) }
            }
        }
        $mhz = $null
        if ($null -ne $perf -and $baseMHz) { $mhz = [math]::Round($baseMHz * $perf / 100) }
        $samples.Add([pscustomobject]@{ Second = $i; BusyPct = $(if ($null -ne $busy) { [math]::Round($busy, 1) } else { $null }); SpeedPct = $(if ($null -ne $perf) { [math]::Round($perf, 1) } else { $null }); MHz = $mhz })
    }
} finally {
    if ($jobs.Count) {
        $jobs | Stop-Job -ErrorAction SilentlyContinue
        $jobs | Remove-Job -Force -ErrorAction SilentlyContinue
        Write-Host 'Stress stopped.' -ForegroundColor DarkGray
    }
}

# Admin fallback for temperatures when the counters gave none.
$acpiTemps = @()
if (-not @($zones.Keys | Where-Object { $zones[$_].Temps.Count }).Count -and $isAdmin) {
    try {
        foreach ($z in @(Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop)) {
            $t = Get-Prop $z 'CurrentTemperature'
            if ($t -and $t -gt 0) { $acpiTemps += [pscustomobject]@{ Zone = "$(Get-Prop $z 'InstanceName')"; TempC = [math]::Round($t / 10 - 273.15, 1) } }
        }
    } catch { }
}

# ------------------------------------------------------------- event history
$since = (Get-Date).AddDays(-$Days)
$limitEvents = @(); $thermalEvents = @(); $eventNote = $null
try {
    $limitEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 37; StartTime = $since } -ErrorAction Stop)
} catch { if ("$($_.Exception.Message)" -notmatch 'No events were found') { $eventNote = $_.Exception.Message } }
try {
    $thermalEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; StartTime = $since } -ErrorAction Stop |
        Where-Object { "$(Get-Prop $_ 'Message')" -match 'thermal|temperature' -and "$(Get-Prop $_ 'Message')" -notmatch 'enumerated' })
} catch { }
$limitedSecs = 0
foreach ($e in $limitEvents) { if ("$(Get-Prop $e 'Message')" -match '(\d+)\s+seconds') { $limitedSecs += [int]$Matches[1] } }
$limitDays = @($limitEvents | ForEach-Object { ([datetime](Get-Prop $_ 'TimeCreated')).Date } | Sort-Object -Unique).Count
$lastLimit = $null
if ($limitEvents.Count) { $lastLimit = ($limitEvents | ForEach-Object { [datetime](Get-Prop $_ 'TimeCreated') } | Sort-Object -Descending | Select-Object -First 1) }

# ----------------------------------------------------------------------- GPU
$gpus = @()
$smi = Invoke-NvidiaSmi
if ($smi) {
    foreach ($l in $smi) {
        $p = @("$l" -split ',' | ForEach-Object { $_.Trim() })
        if ($p.Count -ge 5) {
            $num = { param($s) $o = 0.0; if ([double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$o)) { $o } else { $null } }
            $gpus += [pscustomobject]@{ Name = $p[0]; TempC = (& $num $p[1]); LoadPct = (& $num $p[2]); MHz = (& $num $p[3]); MaxMHz = (& $num $p[4]) }
        }
    }
}

# ------------------------------------------------------------------ analysis
$busyAvg = Get-Avg ($samples | ForEach-Object { $_.BusyPct })
$speedAvg = Get-Avg ($samples | ForEach-Object { $_.SpeedPct })
$speedMin = Get-Min ($samples | ForEach-Object { $_.SpeedPct })
$speedMax = Get-Max ($samples | ForEach-Object { $_.SpeedPct })
$mhzAvg = Get-Avg ($samples | ForEach-Object { $_.MHz })
$busySamples = @($samples | Where-Object { $null -ne $_.BusyPct -and $_.BusyPct -ge 60 -and $null -ne $_.SpeedPct })
$busySpeed = Get-Avg ($busySamples | ForEach-Object { $_.SpeedPct })

# Speed trend under load: compare first and last third of busy samples.
$trendDrop = $null
if ($busySamples.Count -ge 6) {
    $third = [math]::Floor($busySamples.Count / 3)
    $first = Get-Avg ($busySamples[0..($third - 1)] | ForEach-Object { $_.SpeedPct })
    $last = Get-Avg ($busySamples[($busySamples.Count - $third)..($busySamples.Count - 1)] | ForEach-Object { $_.SpeedPct })
    if ($first -and $last) { $trendDrop = [math]::Round($first - $last, 1) }
}

$zoneRows = @()
foreach ($k in @($zones.Keys | Sort-Object)) {
    $z = $zones[$k]
    $zoneRows += [pscustomobject]@{
        Zone = $k; NowC = $(if ($z.Temps.Count) { $z.Temps[$z.Temps.Count - 1] } else { $null })
        MaxC = (Get-Max $z.Temps); MinPassive = (Get-Min $z.Passive); Reason = (Get-Max $z.Reasons)
        Flat = ($z.Temps.Count -ge 5 -and (Get-Max $z.Temps) -eq (Get-Min $z.Temps))
    }
}
foreach ($t in $acpiTemps) { $zoneRows += [pscustomobject]@{ Zone = $t.Zone; NowC = $t.TempC; MaxC = $t.TempC; MinPassive = $null; Reason = $null; Flat = $false } }
$realZones = @($zoneRows | Where-Object { $null -ne $_.MaxC -and -not $_.Flat })
$hottest = $null
if ($realZones.Count) { $hottest = $realZones | Sort-Object MaxC -Descending | Select-Object -First 1 }
$passiveHit = @($zoneRows | Where-Object { $null -ne $_.MinPassive -and $_.MinPassive -lt 100 })

if ($passiveHit.Count) {
    $worst = ($passiveHit | Sort-Object MinPassive | Select-Object -First 1)
    Add-Finding High ("Windows slowed the CPU to cool it during the sample: thermal zone {0} dropped to {1}% of full speed." -f $worst.Zone, $worst.MinPassive) 'The PC is overheating. Clean dust from vents and fans, keep a laptop on a hard surface or stand, and check that all fans spin.'
}
if ($hottest -and $hottest.MaxC -ge 95) {
    Add-Finding High ("Thermal zone {0} reached {1} C." -f $hottest.Zone, $hottest.MaxC) 'That is at or near the point where CPUs throttle hard. Clean the cooling, improve airflow, and on desktops check the CPU cooler is seated; old thermal paste may need replacing.'
} elseif ($hottest -and $hottest.MaxC -ge 85) {
    Add-Finding Medium ("Thermal zone {0} reached {1} C." -f $hottest.Zone, $hottest.MaxC) 'Running hot. Check vents and fans for dust and give the PC room to breathe.'
}
if ($limitEvents.Count) {
    $lvl = $(if ($limitDays -ge 3 -or $limitedSecs -ge 3600) { 'High' } elseif ($limitEvents.Count -ge 5) { 'Medium' } else { 'Low' })
    Add-Finding $lvl ("Firmware limited the CPU speed {0} time(s) on {1} day(s) in the last {2} days, about {3} minute(s) in total (last: {4})." -f $limitEvents.Count, $limitDays, $Days, [math]::Round($limitedSecs / 60), $lastLimit.ToString('yyyy-MM-dd HH:mm')) 'Usually heat or a weak power supply. Check cooling, use the original charger (a low-watt USB-C charger often triggers this), and update the BIOS/UEFI.'
}
if ($thermalEvents.Count) {
    Add-Finding High ("Windows logged {0} thermal warning(s) in the last {1} days (Kernel-Power)." -f $thermalEvents.Count, $Days) 'The PC hit a critical temperature. Fix cooling before heavy use; a thermal shutdown can lose unsaved work.'
}
if ($null -ne $busySpeed -and $busySpeed -lt 60) {
    Add-Finding Medium ("While busy the CPU ran at only {0}% of its rated speed (about {1} MHz of {2} MHz)." -f $busySpeed, [math]::Round($baseMHz * $busySpeed / 100), $baseMHz) 'Something is holding it back: heat, power settings or battery saver. See the other findings and the Power section.'
}
if ($null -ne $trendDrop -and $trendDrop -ge 15) {
    Add-Finding Medium ("CPU speed fell by {0} points of rated speed as the load went on." -f $trendDrop) 'Speed that drops after a minute of load is the classic sign of heat building up. Check cooling.'
}
if ($null -ne $maxAc -and $maxAc -lt 100) { Add-Finding Medium ("The power plan caps the CPU at {0}% when plugged in." -f $maxAc) 'Control Panel > Power Options > Change plan settings > Advanced > Processor power management > Maximum processor state, set to 100% (or run: powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100).' }
if ($null -ne $maxDc -and $maxDc -lt 100) { Add-Finding Low ("The power plan caps the CPU at {0}% on battery." -f $maxDc) 'Fine for battery life; raise it to 100% only if you need full speed unplugged.' }
if ($null -ne $minAc -and $minAc -ge 100) { Add-Finding Low 'The power plan keeps the CPU at 100% minimum speed when plugged in, so it never idles down and runs warmer.' 'Set Minimum processor state back to 5% unless you need it pinned for a reason.' }
if ($modeNow -eq 'Best power efficiency') { Add-Finding Low 'Windows power mode is set to Best power efficiency, which lowers CPU speed.' 'Settings > System > Power & battery > Power mode, choose Balanced or Best performance.' }
if ($onBattery) { Add-Finding Info ("Running on battery{0}; many laptops cut CPU speed unplugged." -f $(if ($null -ne $batteryPct) { " ($batteryPct%)" } else { '' })) 'Plug in and run again to compare.' }
foreach ($g in $gpus) {
    if ($null -ne $g.TempC -and $g.TempC -ge 87) { Add-Finding Medium ("GPU {0} is at {1} C." -f $g.Name, $g.TempC) 'Most NVIDIA GPUs start cutting clocks around here. Clean the GPU fans and improve case airflow.' }
}
if (-not $zoneRows.Count -and -not $gpus.Count) {
    Add-Finding Info 'This PC does not report any temperatures to Windows.' 'For real CPU core temperatures use a hardware monitor from your PC or motherboard maker; the speed and throttling numbers above still work.'
} elseif ($zoneRows.Count -and -not $realZones.Count) {
    Add-Finding Info 'The thermal zone temperatures never changed during the sample, so they are probably placeholders, not real readings.' 'Rely on the speed and throttling numbers, or use your PC maker''s hardware monitor for temperatures.'
}
if (-not $samples.Count) { Add-Finding Info ("Could not read CPU performance counters{0}." -f $(if ($counterError) { ": $counterError" } else { '' })) 'Performance counters may be disabled or corrupted. As admin, "lodctr /R" rebuilds them.' }
if (-not $Stress -and $null -ne $busyAvg -and $busyAvg -lt 30) {
    Add-Finding Info ("The CPU was mostly idle ({0}% busy), so throttling may not have shown up." -f $busyAvg) 'Run again during heavy work, or add -Stress to load every core.'
}
if (-not @($findings | Where-Object { $_.Level -ne 'Info' }).Count) {
    Add-Finding Info 'No signs of overheating or throttling.' ''
}

# -------------------------------------------------------------------- output
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted = @($findings | Sort-Object { $order[$_.Level] })
$highCount = @($findings | Where-Object Level -eq 'High').Count
$medCount = @($findings | Where-Object Level -eq 'Medium').Count

Write-Section 'Summary'
Write-Host ("  CPU              : {0} ({1} cores, {2} threads, rated {3} MHz)" -f $cpuName, (Format-Num $cores), (Format-Num $threads), (Format-Num $baseMHz))
Write-Host ("  Speed now        : {0} of rated on average (about {1})" -f (Format-Num $speedAvg '%'), (Format-Num $mhzAvg ' MHz'))
Write-Host ("  Hottest zone     : {0}" -f $(if ($hottest) { "$($hottest.MaxC) C ($($hottest.Zone))" } else { 'no real readings' }))
Write-Host ("  Throttle events  : {0} in the last {1} days" -f $limitEvents.Count, $Days)
Write-Host ("  Findings         : {0} high, {1} medium" -f $highCount, $medCount) -ForegroundColor $(if ($highCount) { 'Red' } elseif ($medCount) { 'Yellow' } else { 'Green' })

Write-Section ("CPU over {0} seconds{1}" -f $samples.Count, $(if ($Stress) { ' (under -Stress load)' } else { '' }))
if ($samples.Count) {
    Write-Host ("  Busy             : {0} average" -f (Format-Num $busyAvg '%'))
    Write-Host ("  % of rated speed : {0} average, {1} lowest, {2} highest (above 100% = turbo)" -f (Format-Num $speedAvg '%'), (Format-Num $speedMin '%'), (Format-Num $speedMax '%'))
    Write-Host ("  While busy (60%+): {0} of rated speed over {1} sample(s)" -f (Format-Num $busySpeed '%'), $busySamples.Count)
    if ($null -ne $trendDrop) { Write-Host ("  Trend under load : {0} points from first to last third" -f $(if ($trendDrop -ge 0) { "-$trendDrop" } else { "+$([math]::Abs($trendDrop))" })) }
} else { Write-Host '  No CPU samples.' -ForegroundColor DarkGray }

Write-Section ("Thermal zones ({0})" -f $zoneRows.Count)
if (-not $zoneRows.Count) { Write-Host ('  None reported{0}.' -f $(if (-not $isAdmin) { ' (run as administrator to also try MSAcpi_ThermalZoneTemperature)' } else { '' })) -ForegroundColor DarkGray }
foreach ($z in $zoneRows) {
    $note = @()
    if ($z.Flat) { $note += 'never changed, likely a placeholder' }
    if ($null -ne $z.MinPassive -and $z.MinPassive -lt 100) { $note += "throttling to $($z.MinPassive)%" }
    if ($z.Reason) { $note += "throttle reason code $($z.Reason)" }
    Write-Host ("  {0,-24} now {1,-8} max {2,-8} passive limit {3,-6} {4}" -f $z.Zone, (Format-Num $z.NowC ' C'), (Format-Num $z.MaxC ' C'), (Format-Num $z.MinPassive '%'), ($note -join '; '))
}

Write-Section ("Throttling history (last {0} days)" -f $Days)
Write-Host ("  Firmware speed limits (event 37) : {0}, about {1} min total{2}" -f $limitEvents.Count, [math]::Round($limitedSecs / 60), $(if ($lastLimit) { ", last $($lastLimit.ToString('yyyy-MM-dd HH:mm'))" } else { '' }))
Write-Host ("  Thermal warnings (Kernel-Power)  : {0}" -f $thermalEvents.Count)
if ($eventNote) { Write-Host "  Could not read the System log: $eventNote" -ForegroundColor DarkYellow }

Write-Section 'Power'
Write-Host ("  Power plan          : {0}" -f $planName)
Write-Host ("  Power mode          : plugged in {0}, on battery {1}" -f $(if ($modeAc) { $modeAc } else { 'n/a' }), $(if ($modeDc) { $modeDc } else { 'n/a' }))
Write-Host ("  Max processor state : plugged in {0}, on battery {1}" -f (Format-Num $maxAc '%'), (Format-Num $maxDc '%'))
Write-Host ("  Power source        : {0}" -f $(if ($onBattery) { "Battery ($batteryPct%)" } else { 'Plugged in / desktop' }))

if ($gpus.Count) {
    Write-Section 'NVIDIA GPU'
    foreach ($g in $gpus) { Write-Host ("  {0}: {1}, load {2}, clock {3} of {4}" -f $g.Name, (Format-Num $g.TempC ' C'), (Format-Num $g.LoadPct '%'), (Format-Num $g.MHz ' MHz'), (Format-Num $g.MaxMHz ' MHz')) }
}

Write-Section 'Findings'
$n = 0
foreach ($f in $sorted) {
    $n++
    $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Gray' } default { 'DarkGray' } }
    Write-Host ("  {0}. [{1}] {2}" -f $n, $f.Level, $f.Text) -ForegroundColor $color
    if ($f.Fix) { Write-Host ("     Fix: {0}" -f $f.Fix) -ForegroundColor DarkGray }
}

# ----------------------------------------------------------------------- CSV
if ($CsvPath) {
    Add-Row 'CPU' 'Name' $cpuName; Add-Row 'CPU' 'RatedMHz' $baseMHz; Add-Row 'CPU' 'Cores' $cores; Add-Row 'CPU' 'Threads' $threads
    foreach ($s in $samples) { Add-Row 'Sample' ("Second {0}" -f $s.Second) $s.SpeedPct ("busy {0}%, about {1} MHz" -f $s.BusyPct, $s.MHz) }
    foreach ($z in $zoneRows) { Add-Row 'ThermalZone' $z.Zone $z.MaxC ("now {0} C, min passive limit {1}, reason {2}, placeholder {3}" -f $z.NowC, $z.MinPassive, $z.Reason, $z.Flat) }
    Add-Row 'History' 'FirmwareLimitEvents' $limitEvents.Count ("about {0} min total over {1} day(s)" -f [math]::Round($limitedSecs / 60), $limitDays)
    Add-Row 'History' 'ThermalWarnings' $thermalEvents.Count
    Add-Row 'Power' 'Plan' $planName; Add-Row 'Power' 'ModeAC' $modeAc; Add-Row 'Power' 'ModeDC' $modeDc
    Add-Row 'Power' 'MaxProcessorStateAC' $maxAc; Add-Row 'Power' 'MaxProcessorStateDC' $maxDc; Add-Row 'Power' 'OnBattery' $onBattery
    foreach ($g in $gpus) { Add-Row 'GPU' $g.Name $g.TempC ("load {0}%, {1} of {2} MHz" -f $g.LoadPct, $g.MHz, $g.MaxMHz) }
    foreach ($f in $sorted) { Add-Row 'Finding' $f.Level $f.Text $f.Fix }
    try {
        $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host ''
        Write-Host ("Saved {0} row(s) to {1}" -f $rows.Count, $CsvPath) -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
Write-Host ''
Write-Host 'Nothing was changed. Fixes above are suggestions only.' -ForegroundColor DarkGray
