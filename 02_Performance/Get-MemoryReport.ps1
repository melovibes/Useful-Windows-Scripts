<#
.SYNOPSIS
    Get-MemoryReport.ps1 - Answers "Is my RAM enough, set up right, and
    healthy?" Lists each memory stick and slot, installed vs usable memory,
    what's using it now, the page file, the biggest apps and any memory
    problems Windows has logged, then says what to fix. Read-only.

.DESCRIPTION
    One report for the questions that come up before buying more RAM or
    after a "low memory" warning: how much is installed and in which slots,
    whether it runs at its rated speed and in dual channel, how close the
    PC gets to running out, and whether Windows has seen memory errors.

    Checks:
      Installed RAM    Each stick: slot, size, maker, part number, DDR type,
                       form factor, rated vs running speed. Slots used and
                       total, the most the board supports, a single- or
                       dual-channel hint and mismatched sticks. Serial
                       numbers are never read or printed.
      Usable RAM       Installed vs usable, and how much hardware reserves
                       (integrated graphics or an msconfig memory limit)
      Current use      In use, available, committed vs commit limit,
                       cached, the Memory Compression store, and whether
                       memory compression is on (admin)
      Page file        Automatic or set by hand, where it is, its size and
                       how much has been used now and at peak since boot
      Top apps         The apps holding the most memory right now (a quick
                       snapshot; Get-ResourceHogs.ps1 watches over time)
      Health history   Windows Memory Diagnostic results, low virtual
                       memory warnings (Resource-Exhaustion-Detector 2004)
                       with the apps that used the most, WHEA memory
                       errors and apps that crashed out of memory

    Ends with Findings: each problem in plain English with the fix to try.
    Blue screens are left to Get-CrashHistory.ps1.

    Safety level : READ-ONLY. Only reads WMI, performance counters, the
                   process list and event logs. Changes no settings, makes
                   no network calls and never starts the memory test; it
                   prints how to run mdsched.exe yourself. Writes a file
                   only if you pass -CsvPath.
    Admin        : Optional. Without it, the memory compression setting
                   shows as "Admin needed" and a few protected processes
                   may be left out of the top apps list.

.PARAMETER Days
    How many days of event logs to read for the health history, 1 to 3650
    (default 90).

.PARAMETER Top
    How many apps to show in the top memory list, 1 to 100 (default 10).

.PARAMETER All
    Also print every health event found (memory test results, low memory
    warnings, WHEA memory errors and out-of-memory crashes), newest first.

.PARAMETER CsvPath
    Export the sticks, top apps, health events, summary values and findings
    to this CSV file, one row set with a Section column.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MemoryReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MemoryReport.ps1 -Days 365 -All
    (run from an admin PowerShell to also see the memory compression setting)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MemoryReport.ps1 -Top 20 -CsvPath "$env:USERPROFILE\Desktop\memory.csv"
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)][int]$Days = 90,
    [ValidateRange(1, 100)][int]$Top = 10,
    [switch]$All,
    [string]$CsvPath
)

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1TB) { return '{0:N2} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N0} KB' -f ($Bytes / 1KB) }
    return '{0:N0} B' -f $Bytes
}

function Format-Maybe { param($Bytes) if ($null -eq $Bytes) { return 'n/a' } return (Format-Size ([double]$Bytes)) }

function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-Cim {
    param([string]$Class)
    try { return ,@(Get-CimInstance -ClassName $Class -ErrorAction Stop) } catch { return $null }
}

$since = (Get-Date).AddDays(-$Days)
$script:eventErrors = 0
function Get-Events {
    param([hashtable]$Filter, [int]$Max = 500, [switch]$AnyTime)
    if (-not $AnyTime) { $Filter['StartTime'] = $since }
    try { return ,@(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' -and $_.Exception.Message -notmatch 'No events were found') { $script:eventErrors++ }
        return ,@()
    }
}

function Get-FirstLine { param([string]$Text) if (-not $Text) { return '' } return (($Text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)) }

$rows = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]
$healthEvents = New-Object System.Collections.Generic.List[object]

function Add-Row {
    param([string]$Section, [string]$Item, [string]$Slot = '', $Bytes = $null, [string]$Type = '', [string]$Manufacturer = '', [string]$PartNumber = '',
          $RatedMTs = $null, $ConfiguredMTs = $null, $Count = $null, $PrivateBytes = $null, [string]$Text = '', [string]$Fix = '')
    $mb = $null; if ($null -ne $Bytes) { $mb = [Math]::Round([double]$Bytes / 1MB, 1) }
    $pmb = $null; if ($null -ne $PrivateBytes) { $pmb = [Math]::Round([double]$PrivateBytes / 1MB, 1) }
    $rows.Add([pscustomobject]@{ Section = $Section; Item = $Item; Slot = $Slot; SizeMB = $mb; Type = $Type; Manufacturer = $Manufacturer; PartNumber = $PartNumber
        RatedMTs = $RatedMTs; ConfiguredMTs = $ConfiguredMTs; Count = $Count; PrivateMB = $pmb; Text = $Text; Fix = $Fix })
}

function Add-Finding { param([string]$Text, [string]$Fix) $findings.Add([pscustomobject]@{ Text = $Text; Fix = $Fix }) }

# SMBIOS memory type codes (Win32_PhysicalMemory.SMBIOSMemoryType)
$memTypes = @{ 18 = 'DDR'; 19 = 'DDR2'; 20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR'; 28 = 'LPDDR2'
    29 = 'LPDDR3'; 30 = 'LPDDR4'; 32 = 'HBM'; 33 = 'HBM2'; 34 = 'DDR5'; 35 = 'LPDDR5'; 36 = 'HBM3' }
$formFactors = @{ 8 = 'DIMM'; 12 = 'SODIMM'; 13 = 'SRIMM'; 9 = 'TSOP'; 0 = 'Unknown'; 1 = 'Other' }
# JEDEC maker IDs some boards report instead of a name
$makers = @{ '80CE' = 'Samsung'; 'CE00' = 'Samsung'; '802C' = 'Micron'; '2C00' = 'Micron'; '80AD' = 'SK hynix'; 'AD00' = 'SK hynix'; '0198' = 'Kingston'
    '9801' = 'Kingston'; '04CD' = 'G.Skill'; 'CD04' = 'G.Skill'; '859B' = 'Crucial'; '9B85' = 'Crucial'; '029E' = 'Corsair'; '9E02' = 'Corsair'; '04CB' = 'ADATA'; 'CB04' = 'ADATA'
    '0443' = 'Ramaxel'; '8551' = 'Qimonda'; '05CB' = 'Crucial'; '0420' = 'Patriot'; '8C08' = 'Netac'; '1315' = 'Teamgroup'; '0B6E' = 'Teamgroup' }

$isAdmin = Test-IsAdmin
Write-Host ''
Write-Host 'Memory report (read-only, nothing is changed)' -ForegroundColor Cyan
if (-not $isAdmin) { Write-Host '[i] Not admin: the memory compression setting will show as "Admin needed".' -ForegroundColor DarkGray }

# ---------- Installed RAM ----------
Write-Section 'Installed RAM'
$sticks = New-Object System.Collections.Generic.List[object]
$pm = Get-Cim 'Win32_PhysicalMemory'
if ($null -eq $pm) { Write-Host 'Memory sticks: n/a (could not read Win32_PhysicalMemory)' -ForegroundColor DarkGray }
else {
    foreach ($m in $pm) {
        if (-not $m.Capacity) { continue }
        $slot = (@($m.DeviceLocator, $m.BankLabel) | Where-Object { $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() }) -join ' / '
        if (-not $slot) { $slot = 'n/a' }
        $maker = ''; if ($m.Manufacturer) { $maker = ([string]$m.Manufacturer).Trim() }
        $key = ($maker -replace '[^0-9A-Fa-f]', '').ToUpper()
        if ($key.Length -ge 4 -and $makers.ContainsKey($key.Substring(0, 4))) { $maker = $makers[$key.Substring(0, 4)] }
        if (-not $maker -or $maker -match '^(Unknown|Undefined|0+)$') { $maker = 'n/a' }
        $part = ''; if ($m.PartNumber) { $part = ([string]$m.PartNumber).Trim() }
        if (-not $part) { $part = 'n/a' }
        $type = 'n/a'; if ($null -ne $m.SMBIOSMemoryType -and $memTypes.ContainsKey([int]$m.SMBIOSMemoryType)) { $type = $memTypes[[int]$m.SMBIOSMemoryType] }
        $ff = 'n/a'; if ($null -ne $m.FormFactor -and $formFactors.ContainsKey([int]$m.FormFactor)) { $ff = $formFactors[[int]$m.FormFactor] }
        $rated = $null; if ($m.Speed) { $rated = [int]$m.Speed }
        $conf = $null; if ($m.ConfiguredClockSpeed) { $conf = [int]$m.ConfiguredClockSpeed }
        $channel = $null
        if ("$slot" -match 'CHANNEL\s*([A-H])\b') { $channel = $Matches[1].ToUpper() }
        elseif ("$slot" -match '\b(?:DIMM|CH)[_ -]?([A-H])\d\b') { $channel = $Matches[1].ToUpper() }
        $sticks.Add([pscustomobject]@{ Slot = $slot; Bytes = [double]$m.Capacity; Maker = $maker; Part = $part; Type = $type; FormFactor = $ff; Rated = $rated; Configured = $conf; Channel = $channel })
        Add-Row 'Stick' ("$type $ff") $slot ([double]$m.Capacity) $type $maker $part $rated $conf
    }
    if ($sticks.Count -gt 0) {
        $sticks | Format-Table @{ N = 'Slot'; E = { $_.Slot } },
            @{ N = 'Size'; E = { Format-Size $_.Bytes }; A = 'Right' },
            @{ N = 'Type'; E = { $_.Type } }, @{ N = 'Form'; E = { $_.FormFactor } },
            @{ N = 'Maker'; E = { $_.Maker } }, @{ N = 'Part number'; E = { $_.Part } },
            @{ N = 'Rated MT/s'; E = { if ($_.Rated) { $_.Rated } else { 'n/a' } }; A = 'Right' },
            @{ N = 'Running MT/s'; E = { if ($_.Configured) { $_.Configured } else { 'n/a' } }; A = 'Right' } -AutoSize | Out-String -Width 200 | Write-Host
    } else { Write-Host 'Memory sticks: n/a (Windows returned no stick details; common in virtual machines)' -ForegroundColor DarkGray }
}

$installed = $null
if ($sticks.Count -gt 0) { $installed = [double](($sticks | Measure-Object -Property Bytes -Sum).Sum) }

$slotsTotal = $null; $maxBytes = $null
$arr = Get-Cim 'Win32_PhysicalMemoryArray'
if ($arr) {
    $sys = @($arr | Where-Object { $_.Use -eq 3 })
    if ($sys.Count -eq 0) { $sys = @($arr) }
    $n = 0; $mx = [double]0
    foreach ($a in $sys) {
        if ($a.MemoryDevices) { $n += [int]$a.MemoryDevices }
        $kb = [double]0
        if ($a.MaxCapacityEx) { $kb = [double]$a.MaxCapacityEx } elseif ($a.MaxCapacity) { $kb = [double]$a.MaxCapacity }
        $mx += $kb * 1KB
    }
    if ($n -gt 0) { $slotsTotal = $n }
    if ($mx -gt 0) { $maxBytes = $mx }
}
$slotsUsed = $sticks.Count
$slotText = 'n/a'; if ($null -ne $slotsTotal) { $slotText = '{0} of {1} used' -f $slotsUsed, $slotsTotal }
Write-Host ('Slots          : {0}' -f $slotText)
Write-Host ('Most supported : {0}' -f (Format-Maybe $maxBytes))

$channelHint = 'n/a'
$sizes = @($sticks | ForEach-Object { $_.Bytes } | Sort-Object -Unique)
$chans = @($sticks | Where-Object { $_.Channel } | ForEach-Object { $_.Channel } | Sort-Object -Unique)
$isLp = @($sticks | Where-Object { $_.Type -like 'LPDDR*' }).Count -gt 0
if ($sticks.Count -eq 1) {
    if ($isLp) { $channelHint = 'Soldered LPDDR memory; channel layout is fixed by the maker' }
    elseif ($null -ne $slotsTotal -and $slotsTotal -le 1) { $channelHint = 'Single-channel (only one slot)' }
    else {
        $channelHint = 'Likely single-channel (one stick)'
        Add-Finding 'Only one memory stick is installed, so the memory is most likely running in single channel. That halves memory bandwidth, which hurts games and integrated graphics the most.' 'Add a second stick of the same size and speed (ideally the same kit) in the slot your motherboard or laptop manual names for dual channel (often A2 and B2 on 4-slot boards).'
    }
} elseif ($sticks.Count -gt 1) {
    if ($chans.Count -eq 1 -and @($sticks | Where-Object { -not $_.Channel }).Count -eq 0) {
        $channelHint = 'Likely single-channel (all sticks report channel ' + $chans[0] + ')'
        Add-Finding ('All {0} sticks report the same memory channel ({1}), so they are probably in slots that share one channel.' -f $sticks.Count, $chans[0]) 'Check the motherboard manual for the dual-channel slot pair (often A2 and B2) and move one stick there.'
    } elseif ($sizes.Count -gt 1) {
        $channelHint = 'Mixed sizes: partly dual-channel (flex mode)'
    } else { $channelHint = 'Likely dual-channel (matching sizes)' }
}
Write-Host ('Channel hint   : {0}' -f $channelHint)

if ($sticks.Count -gt 1) {
    $speeds = @($sticks | Where-Object { $_.Rated } | ForEach-Object { $_.Rated } | Sort-Object -Unique)
    $parts = @($sticks | ForEach-Object { $_.Maker + '|' + $_.Part } | Sort-Object -Unique)
    $why = @()
    if ($sizes.Count -gt 1) { $why += 'sizes (' + (($sizes | ForEach-Object { Format-Size $_ }) -join ', ') + ')' }
    if ($speeds.Count -gt 1) { $why += 'rated speeds (' + ($speeds -join ', ') + ' MT/s)' }
    if ($parts.Count -gt 1 -and $why.Count -eq 0) { $why += 'makers or part numbers' }
    if ($why.Count -gt 0) {
        Add-Finding ('The memory sticks don''t match: different ' + ($why -join ' and ') + '. Mixed sticks all run at the slowest one''s speed and timings, mixed sizes run partly in single channel, and mixed kits are a common cause of instability.') 'Fine if the PC is stable. When upgrading, replace them with one matched kit (same size, speed and part number). If you see crashes, test with only the matching sticks installed.'
    }
}

$slow = @($sticks | Where-Object { $_.Rated -and $_.Configured -and $_.Configured -lt ($_.Rated * 0.9) })
if ($slow.Count -gt 0) {
    $s = $slow[0]
    Add-Finding ('Memory runs at {0} MT/s but is rated for {1} MT/s ({2:N0}% of rated).' -f $s.Configured, $s.Rated, (100 * $s.Configured / $s.Rated)) 'In the BIOS/UEFI, turn on the memory profile (XMP on Intel boards, EXPO or DOCP on AMD boards) and update the BIOS first. If the PC becomes unstable, turn it back off. Laptops usually can''t change this.'
}

# ---------- Installed vs usable ----------
Write-Section 'Installed vs usable'
$cs = Get-Cim 'Win32_ComputerSystem'
$usable = $null; $autoPf = $null
if ($cs) { $c0 = $cs | Select-Object -First 1; if ($c0.TotalPhysicalMemory) { $usable = [double]$c0.TotalPhysicalMemory }; $autoPf = $c0.AutomaticManagedPagefile }
$reserved = $null
if ($null -ne $installed -and $null -ne $usable -and $installed -ge $usable) { $reserved = $installed - $usable }
Write-Host ('Installed      : {0}' -f (Format-Maybe $installed))
Write-Host ('Usable         : {0}' -f (Format-Maybe $usable))
Write-Host ('Hardware reserved: {0}' -f (Format-Maybe $reserved))
if ($null -ne $reserved -and ($reserved -ge 1.5GB -or ($installed -gt 0 -and $reserved / $installed -ge 0.10))) {
    Add-Finding ('{0} of the {1} installed is reserved by hardware and can''t be used by Windows or apps.' -f (Format-Size $reserved), (Format-Size $installed)) 'Usually integrated graphics: in the BIOS/UEFI, lower the iGPU or UMA frame buffer size if you use a separate graphics card. Also open msconfig > Boot > Advanced options and make sure "Maximum memory" is unticked.'
}
Add-Row 'Summary' 'Installed RAM' '' $installed
Add-Row 'Summary' 'Usable RAM' '' $usable
Add-Row 'Summary' 'Hardware reserved' '' $reserved
Add-Row 'Summary' 'Slots used / total' '' $null '' '' '' $null $null $slotsUsed $null $slotText
Add-Row 'Summary' 'Most supported' '' $maxBytes
Add-Row 'Summary' 'Channel hint' '' $null '' '' '' $null $null $null $null $channelHint

# ---------- Current use ----------
Write-Section 'Current use'
$os = Get-Cim 'Win32_OperatingSystem'
$perf = Get-Cim 'Win32_PerfFormattedData_PerfOS_Memory'
$avail = $null; $committed = $null; $commitLimit = $null; $cached = $null
if ($perf) {
    $p = $perf | Select-Object -First 1
    if ($null -ne $p.AvailableBytes) { $avail = [double]$p.AvailableBytes }
    if ($null -ne $p.CommittedBytes) { $committed = [double]$p.CommittedBytes }
    if ($null -ne $p.CommitLimit) { $commitLimit = [double]$p.CommitLimit }
    $c = [double]0; $any = $false
    foreach ($prop in 'StandbyCacheCoreBytes', 'StandbyCacheNormalPriorityBytes', 'StandbyCacheReserveBytes', 'ModifiedPageListBytes') {
        if ($null -ne $p.$prop) { $c += [double]$p.$prop; $any = $true }
    }
    if ($any) { $cached = $c }
}
if ($os) {
    $o = $os | Select-Object -First 1
    if ($null -eq $avail -and $null -ne $o.FreePhysicalMemory) { $avail = [double]$o.FreePhysicalMemory * 1KB }
    if ($null -eq $commitLimit -and $o.TotalVirtualMemorySize) { $commitLimit = [double]$o.TotalVirtualMemorySize * 1KB }
    if ($null -eq $committed -and $o.TotalVirtualMemorySize -and $null -ne $o.FreeVirtualMemory) { $committed = ([double]$o.TotalVirtualMemorySize - [double]$o.FreeVirtualMemory) * 1KB }
    if ($null -eq $usable -and $o.TotalVisibleMemorySize) { $usable = [double]$o.TotalVisibleMemorySize * 1KB }
}
$inUse = $null; if ($null -ne $usable -and $null -ne $avail) { $inUse = $usable - $avail }

$compressed = $null
try {
    $mc = Get-Process -Name 'Memory Compression' -ErrorAction Stop | Select-Object -First 1
    if ($mc -and $mc.WorkingSet64) { $compressed = [double]$mc.WorkingSet64 }
} catch { }
if ($null -eq $compressed) {
    try {
        $ctr = Get-Counter -Counter '\Process(Memory Compression)\Working Set' -ErrorAction Stop
        $v = $ctr.CounterSamples | Select-Object -First 1
        if ($v) { $compressed = [double]$v.CookedValue }
    } catch { }
}
$mcText = 'Admin needed'; $mcOn = $null
if ($isAdmin) {
    try { $mm = Get-MMAgent -ErrorAction Stop; $mcOn = [bool]$mm.MemoryCompression; if ($mcOn) { $mcText = 'On' } else { $mcText = 'Off' } } catch { $mcText = 'n/a' }
} elseif ($null -ne $compressed -and $compressed -gt 0) { $mcText = 'On (Memory Compression process is running)' }

$pct = { param($a, $b) if ($null -eq $a -or $null -eq $b -or $b -le 0) { return '' } return (' ({0:N0}%)' -f (100 * $a / $b)) }
Write-Host ('In use         : {0}{1}' -f (Format-Maybe $inUse), (& $pct $inUse $usable))
Write-Host ('Available      : {0}' -f (Format-Maybe $avail))
Write-Host ('Committed      : {0} of {1} commit limit{2}' -f (Format-Maybe $committed), (Format-Maybe $commitLimit), (& $pct $committed $commitLimit))
Write-Host ('Cached         : {0}' -f (Format-Maybe $cached))
Write-Host ('Compressed store: {0}' -f (Format-Maybe $compressed))
Write-Host ('Memory compression: {0}' -f $mcText)
Add-Row 'Summary' 'In use' '' $inUse
Add-Row 'Summary' 'Available' '' $avail
Add-Row 'Summary' 'Committed' '' $committed
Add-Row 'Summary' 'Commit limit' '' $commitLimit
Add-Row 'Summary' 'Cached' '' $cached
Add-Row 'Summary' 'Memory Compression store' '' $compressed
Add-Row 'Summary' 'Memory compression' '' $null '' '' '' $null $null $null $null $mcText

$ramBase = $installed; if ($null -eq $ramBase) { $ramBase = $usable }
if ($null -ne $ramBase -and $ramBase -le 8GB -and $null -ne $committed -and $null -ne $usable -and $committed -ge 0.8 * $usable) {
    Add-Finding ('This PC has {0} of RAM and apps have committed {1}, so Windows is leaning on the page file and will feel slow.' -f (Format-Size $ramBase), (Format-Size $committed)) 'Upgrade to at least 16 GB if the PC allows it (see the slots above). Until then, close browser tabs and apps you aren''t using and check startup apps with Get-StartupImpact.ps1.'
}
if ($null -ne $committed -and $null -ne $commitLimit -and $commitLimit -gt 0 -and $committed / $commitLimit -ge 0.85) {
    Add-Finding ('Committed memory is at {0:N0}% of the commit limit ({1} of {2}). When it reaches 100%, apps crash or Windows warns about low memory.' -f (100 * $committed / $commitLimit), (Format-Size $committed), (Format-Size $commitLimit)) 'Close the biggest apps below, let Windows manage the page file size (see Page file), and add RAM if this happens often.'
}
if ($null -ne $avail -and $null -ne $usable -and $usable -gt 0 -and $avail / $usable -lt 0.10) {
    Add-Finding ('Only {0} of memory is available right now ({1:N0}%).' -f (Format-Size $avail), (100 * $avail / $usable)) 'Close apps you aren''t using. Run Get-ResourceHogs.ps1 to watch which app keeps growing.'
}
if ($mcOn -eq $false) {
    Add-Finding 'Memory compression is turned off. Windows 11 uses it to fit more in RAM before using the slower page file.' 'As admin: Enable-MMAgent -MemoryCompression, then restart. (Some tuning guides turn it off; on most PCs it helps.)'
}

# ---------- Page file ----------
Write-Section 'Page file'
$pfUse = Get-Cim 'Win32_PageFileUsage'
$pfSet = Get-Cim 'Win32_PageFileSetting'
$pfFix = 'Settings > System > About > Advanced system settings > Performance Settings > Advanced > Virtual memory > Change: tick "Automatically manage paging file size for all drives".'
$mode = 'n/a'
if ($autoPf -eq $true) { $mode = 'Automatic (Windows manages the size on all drives)' }
elseif ($autoPf -eq $false) { $mode = 'Set by hand' }
Write-Host ('Mode           : {0}' -f $mode)
$pfAlloc = [double]0; $pfPeak = [double]0
if ($null -eq $pfUse) { Write-Host 'Page files     : n/a (could not read Win32_PageFileUsage)' -ForegroundColor DarkGray }
elseif ($pfUse.Count -eq 0) { Write-Host 'Page files     : none (paging is turned off)' }
else {
    foreach ($u in $pfUse) {
        $setText = ''
        $st = $null; if ($pfSet) { $st = $pfSet | Where-Object { $_.Name -eq $u.Name } | Select-Object -First 1 }
        if ($autoPf -ne $true -and $st) {
            if (-not $st.InitialSize -and -not $st.MaximumSize) { $setText = ', system managed size' }
            else { $setText = ', custom {0} to {1}' -f (Format-Size ([double]$st.InitialSize * 1MB)), (Format-Size ([double]$st.MaximumSize * 1MB)) }
        }
        $a = [double]$u.AllocatedBaseSize * 1MB; $cu = [double]$u.CurrentUsage * 1MB; $pk = [double]$u.PeakUsage * 1MB
        $pfAlloc += $a; $pfPeak += $pk
        Write-Host ('{0}: size {1}, in use {2}, peak since boot {3}{4}' -f $u.Name, (Format-Size $a), (Format-Size $cu), (Format-Size $pk), $setText)
        Add-Row 'PageFile' ([string]$u.Name) '' $a '' '' '' $null $null $null $null ('In use {0}, peak {1}{2}' -f (Format-Size $cu), (Format-Size $pk), $setText)
    }
}
if ($null -ne $pfUse -and $pfUse.Count -eq 0 -and $autoPf -ne $true) {
    Add-Finding 'The page file is turned off. Without it, apps crash with out-of-memory errors as soon as RAM fills up, and Windows can''t save crash dumps.' $pfFix
} elseif ($null -ne $pfUse -and $pfUse.Count -gt 0) {
    if ($autoPf -ne $true -and $null -ne $ramBase -and $ramBase -le 16GB -and $pfAlloc -lt 2GB) {
        Add-Finding ('The page file is set by hand to only {0} on a PC with {1} of RAM.' -f (Format-Size $pfAlloc), (Format-Size $ramBase)) $pfFix
    }
    if ($pfAlloc -gt 0 -and $pfPeak -ge 0.8 * $pfAlloc) {
        Add-Finding ('The page file has been up to {0:N0}% full since boot ({1} of {2}).' -f (100 * $pfPeak / $pfAlloc), (Format-Size $pfPeak), (Format-Size $pfAlloc)) ('Memory is regularly running short. ' + $pfFix + ' Adding RAM is the real fix.')
    }
}

# ---------- Top apps ----------
Write-Section ('Top {0} apps by memory' -f $Top)
Write-Host 'A quick snapshot. To watch CPU, memory and disk over time, run Get-ResourceHogs.ps1.' -ForegroundColor DarkGray
$procs = $null
try { $procs = @(Get-Process -ErrorAction Stop) } catch { }
if ($null -eq $procs) { Write-Host 'Processes: n/a' -ForegroundColor DarkGray }
else {
    $grp = foreach ($g in ($procs | Where-Object { $_.ProcessName -and $_.ProcessName -ne 'Idle' -and $_.ProcessName -ne 'Memory Compression' } | Group-Object ProcessName)) {
        [pscustomobject]@{ Name = $g.Name; Count = $g.Count
            WS = [double](($g.Group | Measure-Object -Property WorkingSet64 -Sum).Sum)
            Private = [double](($g.Group | Measure-Object -Property PrivateMemorySize64 -Sum).Sum) }
    }
    $topList = @($grp | Sort-Object WS -Descending | Select-Object -First $Top)
    $topList | Format-Table @{ N = 'App'; E = { $_.Name } }, @{ N = 'Processes'; E = { $_.Count }; A = 'Right' },
        @{ N = 'In RAM (working set)'; E = { Format-Size $_.WS }; A = 'Right' },
        @{ N = 'Private'; E = { Format-Size $_.Private }; A = 'Right' } -AutoSize | Out-String -Width 200 | Write-Host
    foreach ($t in $topList) { Add-Row 'Process' $t.Name '' $t.WS '' '' '' $null $null $t.Count $t.Private }
}

# ---------- Health history ----------
Write-Section ('Health history (last {0} days)' -f $Days)
Write-Host 'Blue screens are covered by Get-CrashHistory.ps1.' -ForegroundColor DarkGray
$mdsched = 'Save your work, press Win+R, run mdsched.exe and pick "Restart now and check for problems". The test takes 10-30 minutes; the result shows after you sign in and in this report next time.'

# Windows Memory Diagnostic
$errBefore = $script:eventErrors
$mdAll = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-MemoryDiagnostics-Results' } 20 -AnyTime
$mdFail = @(); $mdLast = $null; $mdLastBad = $false
foreach ($e in $mdAll) {
    $msg = Get-FirstLine $e.Message
    $bad = $false
    if ($msg -match 'no errors') { $bad = $false } elseif ($msg -match 'error') { $bad = $true } elseif ($e.Id -eq 1102) { $bad = $true }
    if (-not $mdLast -or $e.TimeCreated -gt $mdLast.TimeCreated) { $mdLast = $e; $mdLastBad = $bad }
    $res = 'No errors'; if ($bad) { $res = 'Errors found' }
    if ($e.TimeCreated -ge $since) {
        if ($bad) { $mdFail += $e }
        $healthEvents.Add([pscustomobject]@{ Time = $e.TimeCreated; Type = 'Memory Diagnostic'; Source = "MemoryDiagnostics-Results $($e.Id)"; Detail = $res + '. ' + $msg })
    }
}
if ($mdLast) {
    $lastRes = 'no errors'; if ($mdLastBad) { $lastRes = 'ERRORS FOUND' }
    Write-Host ('Memory Diagnostic : last run {0}, {1}' -f $mdLast.TimeCreated.ToString('yyyy-MM-dd'), $lastRes)
} elseif ($script:eventErrors -gt $errBefore) { Write-Host 'Memory Diagnostic : n/a (could not read the System log)' }
else { Write-Host 'Memory Diagnostic : no results on record' }
if ($mdFail.Count -gt 0) {
    Add-Finding ('Windows Memory Diagnostic found hardware errors {0} time(s) in the last {1} days (last on {2}). Faulty RAM causes random crashes and corrupted files.' -f $mdFail.Count, $Days, (($mdFail | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated.ToString('yyyy-MM-dd'))) 'Turn off XMP/EXPO and test again. If errors remain, test one stick at a time (run mdsched.exe with only that stick installed) and replace the one that fails. Most RAM has a lifetime warranty.'
} elseif (-not $mdLast -and $script:eventErrors -eq $errBefore) {
    Add-Finding 'Windows Memory Diagnostic has never been run on this PC (or its results were cleared). Worth one run if you see random crashes, freezes or WHEA errors.' $mdsched
}

# Low virtual memory warnings
$lowMem = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Resource-Exhaustion-Detector'; Id = 2004 } 500
$culprits = @{}
foreach ($e in $lowMem) {
    $names = @()
    if ($e.Message) {
        foreach ($mm in [regex]::Matches($e.Message, '([^\s,:;()][^,:;()]*?\.exe)\s*\((\d+)\)\s*consumed\s*(\d+)\s*bytes')) {
            $nm = ($mm.Groups[1].Value.Trim() -replace '^and\s+', '')
            if ($names -contains $nm) { continue }
            $names += $nm
            if (-not $culprits.ContainsKey($nm)) { $culprits[$nm] = [pscustomobject]@{ Name = $nm; Times = 0; MaxBytes = [double]0 } }
            $culprits[$nm].Times++
            if ([double]$mm.Groups[3].Value -gt $culprits[$nm].MaxBytes) { $culprits[$nm].MaxBytes = [double]$mm.Groups[3].Value }
        }
    }
    $d = 'Low virtual memory'; if ($names.Count -gt 0) { $d += '. Top users: ' + (($names | Select-Object -First 3) -join ', ') }
    $healthEvents.Add([pscustomobject]@{ Time = $e.TimeCreated; Type = 'Low memory'; Source = 'Resource-Exhaustion-Detector 2004'; Detail = $d })
}
Write-Host ('Low memory warnings (2004): {0}' -f $lowMem.Count)
$topCulprits = @($culprits.Values | Sort-Object @{ E = { $_.Times } }, @{ E = { $_.MaxBytes } } -Descending | Select-Object -First 5)
foreach ($c in $topCulprits) { Write-Host ('   {0}: named in {1} warning(s), up to {2}' -f $c.Name, $c.Times, (Format-Size $c.MaxBytes)) }
if ($lowMem.Count -gt 0) {
    $who = ''
    if ($topCulprits.Count -gt 0) { $who = ' The apps using the most each time: ' + (($topCulprits | ForEach-Object { $_.Name }) -join ', ') + '.' }
    $last = ($lowMem | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated
    Add-Finding ('Windows warned about low virtual memory {0} time(s) in the last {1} days (last on {2}).{3}' -f $lowMem.Count, $Days, $last.ToString('yyyy-MM-dd'), $who) ('Restart or update the app named most often (it may have a memory leak), ' + 'let Windows manage the page file size, and add RAM if it keeps happening. Get-ResourceHogs.ps1 shows which app grows over time.')
}

# WHEA memory errors
$whea = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' } 500
$wheaMem = @($whea | Where-Object { $_.Id -eq 47 -or ($_.Message -and $_.Message -match 'memory|DIMM|DRAM') })
foreach ($e in $wheaMem) {
    $healthEvents.Add([pscustomobject]@{ Time = $e.TimeCreated; Type = 'WHEA memory'; Source = "WHEA-Logger $($e.Id)"; Detail = (Get-FirstLine $e.Message) })
}
Write-Host ('WHEA memory errors: {0}' -f $wheaMem.Count)
if ($wheaMem.Count -gt 0) {
    Add-Finding ('{0} WHEA hardware error(s) mention memory in the last {1} days. These come from the RAM or memory controller, not from software.' -f $wheaMem.Count, $Days) ('Turn off XMP/EXPO or any memory overclock, reseat the sticks, update the BIOS, then run Windows Memory Diagnostic: ' + $mdsched)
}

# Apps that crashed out of memory
$oom = @()
foreach ($e in (Get-Events @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000 } 1000)) {
    if ($e.Message -and $e.Message -match '0xc0000017|0xe0000008') { $oom += $e }
}
foreach ($e in (Get-Events @{ LogName = 'Application'; ProviderName = '.NET Runtime'; Id = 1026 } 500)) {
    if ($e.Message -and $e.Message -match 'OutOfMemoryException') { $oom += $e }
}
foreach ($e in $oom) {
    $app = ''; if ($e.Message -match '(?:Faulting application name|Application):\s*([^\s,]+)') { $app = $Matches[1] }
    $healthEvents.Add([pscustomobject]@{ Time = $e.TimeCreated; Type = 'Out-of-memory crash'; Source = "$($e.ProviderName) $($e.Id)"; Detail = $app })
}
Write-Host ('Out-of-memory app crashes: {0}' -f $oom.Count)
if ($oom.Count -gt 0) {
    Add-Finding ('{0} app crash(es) in the last {1} days were caused by running out of memory.' -f $oom.Count, $Days) 'Check that the page file is on and managed by Windows, close other apps before heavy work, and add RAM if it keeps happening.'
}
if ($script:eventErrors -gt 0) { Write-Host ('[i] {0} event log query(s) could not be read and show as 0 (n/a).' -f $script:eventErrors) -ForegroundColor DarkGray }

if ($All -and $healthEvents.Count -gt 0) {
    Write-Host ''
    $healthEvents | Sort-Object Time -Descending | Format-Table @{ N = 'Time'; E = { $_.Time.ToString('yyyy-MM-dd HH:mm') } }, Type, Source, Detail -AutoSize -Wrap | Out-String -Width 200 | Write-Host
}
foreach ($h in $healthEvents) { Add-Row 'Event' $h.Type '' $null '' '' '' $null $null $null $null ($h.Time.ToString('yyyy-MM-dd HH:mm') + ' ' + $h.Source + ': ' + $h.Detail) }

# Upgrade room (added last so it lists after the problems)
if ($null -ne $slotsTotal -and $slotsUsed -gt 0 -and $slotsUsed -lt $slotsTotal -and $null -ne $installed -and $installed -lt 32GB) {
    $maxText = ''; if ($null -ne $maxBytes) { $maxText = (' The board reports it supports up to {0} in total.' -f (Format-Size $maxBytes)) }
    Add-Finding ('{0} of {1} memory slots are free, so you can add RAM without removing any.{2}' -f ($slotsTotal - $slotsUsed), $slotsTotal, $maxText) 'Buy sticks matching the ones above (same type, form factor, size and speed; ideally the same part number). Check the motherboard or laptop manual for the slot order. Some laptops list slots that are soldered or not fitted.'
}

# ---------- Findings ----------
Write-Section 'Findings'
if ($findings.Count -eq 0) { Write-Host 'Memory looks fine: enough for what''s running, set up as expected and no memory errors logged.' -ForegroundColor Green }
else {
    $i = 0
    foreach ($f in $findings) {
        $i++
        Write-Host ("$i. " + $f.Text)
        if ($f.Fix) { Write-Host ('   Fix: ' + $f.Fix) -ForegroundColor DarkCyan }
        Add-Row 'Finding' ("Finding $i") '' $null '' '' '' $null $null $null $null $f.Text $f.Fix
    }
}
Write-Host ''
Write-Host 'Nothing was changed. To test the RAM itself, run mdsched.exe (Windows Memory Diagnostic). Blue screens are covered by Get-CrashHistory.ps1.' -ForegroundColor DarkGray

if ($CsvPath) {
    try {
        $rows | Select-Object Section, Item, Slot, SizeMB, Type, Manufacturer, PartNumber, RatedMTs, ConfiguredMTs, Count, PrivateMB, Text, Fix |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}
