<#
.SYNOPSIS
    Get-UsbHistory.ps1 - Shows which USB drives, phones, cameras and keyboards
    have been plugged into this PC, when each was first installed, last
    plugged in and last removed, which are connected right now, keyboards
    that could be a "BadUSB" gadget, and how AutoPlay and USB storage
    policies are set, with plain-English findings. Read-only.

.DESCRIPTION
    Answers "what has been plugged into this PC?" Windows remembers every USB
    drive and phone it has ever set up, with the date it first saw it and
    when it was last plugged in and pulled out. This script reads that
    record and puts it in one report:

      Summary      Counts of storage devices, phones and cameras and
                   keyboards, what is connected now, what is new in the last
                   -Days days, and whether USB storage is allowed here
      Storage      Every USB drive, external disk (USB and UASP), card
                   reader and USB CD/DVD drive ever set up: name, vendor and
                   product, serial (last 4 only), size, first installed,
                   last plugged in, last removed, connected now and drive
                   letter
      Phones       Phones, cameras and media players that connected over
                   USB (MTP/PTP)
      Input        Keyboards and mice: built-in, USB, Bluetooth or virtual,
                   first installed and connected now. A USB keyboard that
                   is new, shares hardware with a USB drive, or more
                   keyboards than usual can be a keystroke-injection
                   ("BadUSB", Rubber Ducky style) device
      Timeline     Device arrivals, setups and removals from the event logs
                   in the last -Days days (best effort; older entries roll
                   off as the logs fill up)
      Policies     AutoRun and AutoPlay for removable drives, removable
                   storage deny policies, device installation restrictions,
                   the USB storage driver, BitLocker To Go write
                   requirement and write protection
      Findings     Numbered list of what to look at, with what to do

    Sources (all local): Get-PnpDevice and Get-PnpDeviceProperty (device
    list, first install, last arrival and last removal dates), the registry
    under HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR and \SCSI, Win32_DiskDrive
    (drive letters and size), and the Kernel-PnP/Configuration,
    DriverFrameworks-UserMode/Operational and Partition/Diagnostic event logs.

    Safety level : READ-ONLY. Changes no settings, never ejects, blocks or
                   removes a device, makes no network calls and writes
                   nothing unless you pass -CsvPath. Serial numbers show only
                   their last 4 characters, device IDs are never shown, and
                   personal names in device names ("Alex's phone") and any
                   MAC or IP addresses are masked, unless you pass
                   -ShowSerials. Fixes are printed as suggestions only.

    Admin        : Not required. Without admin a few logs (usually
                   Partition/Diagnostic) may be unreadable; the script says
                   what it could not read, and running as administrator
                   includes it.

.PARAMETER Days
    What counts as "recent": devices first installed or plugged in within
    this many days are marked new, and the timeline covers this window
    (1-365). Default: 30.

.PARAMETER Top
    How many devices to list per section and how many timeline entries to
    show. Default: 25. The CSV still holds everything.

.PARAMETER ShowSerials
    Show full serial numbers and device names exactly as Windows stores
    them. Leave it off when you plan to share the output.

.PARAMETER CsvPath
    Save every device, timeline entry and policy setting to this CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Get-UsbHistory.ps1
    Every USB storage device, phone and keyboard this PC remembers, with
    the last 30 days marked as recent.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Get-UsbHistory.ps1 -Days 7 -Top 50
    Mark only the last week as recent and list up to 50 devices per section.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Get-UsbHistory.ps1 -CsvPath "$env:USERPROFILE\Desktop\usb-history.csv"
    Same report, plus a CSV of every device, event and policy setting.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 30,
    [ValidateRange(0, 1000)][int]$Top = 25,
    [switch]$ShowSerials,
    [string]$CsvPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$now            = Get-Date
$since          = $now.AddDays(-$Days)
$usualKeyboards = 2          # built-in plus one external is normal
$maxEvents      = 20000
$enumRoot       = 'HKLM:\SYSTEM\CurrentControlSet\Enum'
$nullContainer  = '{00000000-0000-0000-ffff-ffffffffffff}'
$findings       = New-Object System.Collections.Generic.List[object]
$missing        = New-Object System.Collections.Generic.List[string]
$rows           = New-Object System.Collections.Generic.List[object]
$timeline       = New-Object System.Collections.Generic.List[object]
$policyRows     = New-Object System.Collections.Generic.List[object]

$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Level, [string]$Text, [string]$Fix = '')
    $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text; Fix = $Fix })
}
function Add-Missing([string]$What) { if (-not $missing.Contains($What)) { $missing.Add($What) } }
function Write-Section([string]$Title) { Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Cyan }

# Safe property read: StrictMode throws on a missing property.
function Get-Prop {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [hashtable]) { return $Obj[$Name] }
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-RegSubKeys([string]$Path) {
    try { @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop | ForEach-Object { [string]$_.PSChildName }) }
    catch {
        if ($_.Exception -is [System.Security.SecurityException] -or [string]$_.Exception.Message -match 'denied|not allowed') {
            Add-Missing ("registry key {0} (access denied)" -f ($Path -replace '^HKLM:\\', 'HKLM\'))
        }
    }
}
function Get-RegValue([string]$Path, [string]$Name) {
    try { Get-Prop (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop) $Name } catch { $null }
}

function Format-Time($T) { if ($null -eq $T) { '-' } else { ([datetime]$T).ToString('yyyy-MM-dd HH:mm') } }

function ConvertTo-LocalTime($Value) {
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    try {
        $d = [datetime]$Value
        if ($d.Kind -eq [DateTimeKind]::Utc) { $d = $d.ToLocalTime() }
        if ($d.Year -lt 1990) { return $null }
        return $d
    } catch { return $null }
}

# Serial numbers: last 4 characters only unless -ShowSerials. IDs whose second
# character is '&' were made up by Windows because the device has no serial.
function Format-Serial([string]$Raw) {
    if (-not $Raw) { return '(none)' }
    if ($Raw -match '^.&') { return '(no serial)' }
    $s = $Raw -replace '&\d+$', ''
    if ($ShowSerials) { return $s }
    if ($s.Length -le 4) { return '****' }
    return ('...' + $s.Substring($s.Length - 4))
}

# Masks personal names ("Alex's iPhone"), e-mail, MAC and IP addresses in a device name.
function Protect-Name([string]$Text) {
    if (-not $Text) { return '' }
    $s = $Text.Trim()
    if ($ShowSerials) { return $s }
    $s = $s -replace '[\w.+-]+@[\w-]+\.[\w.-]+', '<email>'
    $s = $s -replace '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '<MAC>'
    $s = $s -replace '\b\d{1,3}(?:\.\d{1,3}){3}\b', '<IP>'
    $s = $s -replace "\b[\p{L}][\p{L}\p{N}._-]*['\u2019]s\b", "<name>'s"
    $s
}

# ------------------------------------------------------------------ PnP helpers
$hasPnp = [bool](Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) -and [bool](Get-Command Get-PnpDeviceProperty -ErrorAction SilentlyContinue)
if (-not $hasPnp) { Add-Missing 'Get-PnpDevice (PnpDevice module): plug-in and removal dates and "connected now" are unknown' }

function Get-PnpList([string]$Class) {
    if (-not $hasPnp) { return }
    try { @(Get-PnpDevice -Class $Class -ErrorAction Stop) }
    catch {
        if ([string]$_.Exception.Message -notmatch 'No matching|not found') { Add-Missing ("device list for class {0}" -f $Class) }
    }
}

$propKeys = @('DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_LastRemovalDate',
              'DEVPKEY_Device_ContainerId', 'DEVPKEY_Device_Parent')
function Get-DevProps([string]$InstanceId) {
    $h = @{}
    if (-not $hasPnp) { return $h }
    try {
        foreach ($p in @(Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $propKeys -ErrorAction Stop)) {
            $h[([string](Get-Prop $p 'KeyName')) -replace '^DEVPKEY_Device_', ''] = Get-Prop $p 'Data'
        }
    } catch { }
    $h
}

function New-Device {
    param([string]$Kind, [string]$InstanceId, [string]$Name, $Pnp)
    $props = Get-DevProps $InstanceId
    $parts = $InstanceId -split '\\'
    $hw  = if ($parts.Count -ge 2) { $parts[1] } else { '' }
    $raw = if ($parts.Count -ge 3) { $parts[$parts.Count - 1] } else { '' }
    $vendor = ''; $product = ''; $vidPid = ''
    if ($hw -match 'Ven_([^&]*)')  { $vendor  = ($matches[1] -replace '_', ' ').Trim() }
    if ($hw -match 'Prod_([^&]*)') { $product = ($matches[1] -replace '_', ' ').Trim() }
    if ($InstanceId -match 'VID[_&](?:0002)?([0-9A-Fa-f]{4})[&_]PID[_&]([0-9A-Fa-f]{4})') { $vidPid = ('{0}:{1}' -f $matches[1], $matches[2]).ToUpper() }
    if (-not $Name) { $Name = (@($vendor, $product) | Where-Object { $_ }) -join ' ' }
    if (-not $Name) { $Name = '(unnamed device)' }
    $present = $null
    if ($Pnp) {
        $pp = Get-Prop $Pnp 'Present'
        if ($null -ne $pp) { $present = [bool]$pp } else { $present = ([string](Get-Prop $Pnp 'Status') -eq 'OK') }
    }
    $container = [string]$props['ContainerId']
    if (-not $container) { $container = [string](Get-RegValue "$enumRoot\$InstanceId" 'ContainerID') }
    [pscustomobject]@{
        Kind = $Kind; Type = ''; InstanceId = $InstanceId; Name = (Protect-Name $Name)
        Vendor = $vendor; Product = $product; VidPid = $vidPid; SerialRaw = ($raw -replace '&\d+$', ''); Serial = (Format-Serial $raw)
        FirstInstall = (ConvertTo-LocalTime $props['FirstInstallDate']); LastArrival = (ConvertTo-LocalTime $props['LastArrivalDate'])
        LastRemoval = (ConvertTo-LocalTime $props['LastRemovalDate']); Present = $present
        Container = $container.ToLower(); Parent = [string]$props['Parent']; DriveLetter = ''; SizeGB = $null; Bus = ''
    }
}

function Test-Recent($Dev) { [bool](($Dev.FirstInstall -and $Dev.FirstInstall -ge $since) -or ($Dev.LastArrival -and $Dev.LastArrival -ge $since)) }
function Test-New($Dev) { [bool]($Dev.FirstInstall -and $Dev.FirstInstall -ge $since) }
function Get-SortTime($Dev) {
    foreach ($t in @($Dev.LastArrival, $Dev.FirstInstall)) { if ($t) { return $t } }
    [datetime]::MinValue
}

Write-Host ("USB device history: {0} (recent = last {1} day(s), since {2})" -f (Format-Time $now), $Days, (Format-Time $since))

# ------------------------------------------------------------- drive letters
$diskInfo = @{}
$letters  = @{}
try {
    foreach ($d in @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop)) {
        $id = [string](Get-Prop $d 'PNPDeviceID'); if ($id) { $diskInfo[$id.ToUpper()] = $d }
    }
    foreach ($l in @(Get-CimInstance -ClassName Win32_LogicalDiskToPartition -ErrorAction Stop)) {
        $a  = [string](Get-Prop (Get-Prop $l 'Antecedent') 'DeviceID')
        $dl = [string](Get-Prop (Get-Prop $l 'Dependent') 'DeviceID')
        if ($a -match 'Disk #(\d+)' -and $dl) {
            $k = [int]$matches[1]
            if (-not $letters.ContainsKey($k)) { $letters[$k] = New-Object System.Collections.Generic.List[string] }
            if (-not $letters[$k].Contains($dl)) { $letters[$k].Add($dl) }
        }
    }
} catch { Add-Missing 'drive letters and sizes (Win32_DiskDrive)' }

# --------------------------------------------------------------- USB storage
$pnpById = @{}
foreach ($d in @(Get-PnpList 'DiskDrive') + @(Get-PnpList 'CDROM')) { $id = [string](Get-Prop $d 'InstanceId'); if ($id) { $pnpById[$id.ToUpper()] = $d } }

$ids = New-Object System.Collections.Generic.List[string]
foreach ($m in @(Get-RegSubKeys "$enumRoot\USBSTOR")) {
    foreach ($i in @(Get-RegSubKeys "$enumRoot\USBSTOR\$m")) { $ids.Add("USBSTOR\$m\$i") }
}
foreach ($m in @(Get-RegSubKeys "$enumRoot\SCSI")) {
    if ($m -notmatch '^Disk') { continue }
    foreach ($i in @(Get-RegSubKeys "$enumRoot\SCSI\$m")) { $ids.Add("SCSI\$m\$i") }
}
foreach ($k in $pnpById.Keys) { $id = [string](Get-Prop $pnpById[$k] 'InstanceId'); if ($id -match '^(USBSTOR|SCSI)\\') { $ids.Add($id) } }

$storage = New-Object System.Collections.Generic.List[object]
$seenIds = @{}
foreach ($id in $ids) {
    if ($seenIds.ContainsKey($id.ToUpper())) { continue }
    $seenIds[$id.ToUpper()] = $true
    $pnp  = $pnpById[$id.ToUpper()]
    $name = [string](Get-Prop $pnp 'FriendlyName')
    if (-not $name) { $name = [string](Get-RegValue "$enumRoot\$id" 'FriendlyName') }
    $dev = New-Device 'Storage' $id $name $pnp
    if ($id -match '^SCSI\\') {
        # SCSI also holds internal SATA/NVMe disks; keep only UASP disks behind USB.
        $isUsb = if ($dev.Parent) { $dev.Parent -match '^USB' } else { [bool]($dev.Container -and $dev.Container -ne $nullContainer) }
        if (-not $isUsb) { continue }
        $dev.Type = 'External disk (UASP)'
        if ($dev.Serial -eq '(no serial)' -and $dev.Parent -match '\\([^\\]+)$') { $dev.SerialRaw = $matches[1] -replace '&\d+$', ''; $dev.Serial = Format-Serial $matches[1] }
        if (-not $dev.VidPid -and $dev.Parent -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') { $dev.VidPid = ('{0}:{1}' -f $matches[1], $matches[2]).ToUpper() }
    } elseif ($id -match '^USBSTOR\\CdRom') { $dev.Type = 'USB CD/DVD drive' }
    elseif ($dev.Name -match '\b(SD|SDHC|SDXC|MMC|CF|MS)\b|Card|Reader') { $dev.Type = 'Card reader' }
    else { $dev.Type = 'USB drive' }
    $di = $diskInfo[$id.ToUpper()]
    if ($di) {
        if ($null -eq $dev.Present) { $dev.Present = $true }
        $size = Get-Prop $di 'Size'; if ($size) { $dev.SizeGB = [math]::Round([double]$size / 1GB, 1) }
        $idx = Get-Prop $di 'Index'
        if ($null -ne $idx -and $letters.ContainsKey([int]$idx)) { $dev.DriveLetter = ($letters[[int]$idx] | Sort-Object) -join ' ' }
    }
    $storage.Add($dev)
}

# ------------------------------------------------------------ phones/cameras
$wpd = New-Object System.Collections.Generic.List[object]
foreach ($w in @(Get-PnpList 'WPD')) {
    $id = [string](Get-Prop $w 'InstanceId')
    if ($id -notmatch '^USB\\VID_') { continue }     # SWD\WPDBUSENUM entries are drive volumes, already listed
    $dev = New-Device 'Phone/camera' $id ([string](Get-Prop $w 'FriendlyName')) $w
    $dev.Type = 'Phone, camera or player'
    $wpd.Add($dev)
}

# ------------------------------------------------------------- keyboards/mice
$inputs = New-Object System.Collections.Generic.List[object]
foreach ($cls in 'Keyboard', 'Mouse') {
    foreach ($k in @(Get-PnpList $cls)) {
        $id = [string](Get-Prop $k 'InstanceId')
        if (-not $id) { continue }
        $dev = New-Device $cls $id ([string](Get-Prop $k 'FriendlyName')) $k
        $dev.Bus = if ($id -match '^(ROOT|SWD|TERMINPUT_BUS)\\|RDP_|VMBUS|VIRTUAL') { 'Virtual' }
                   elseif ($id -match '00001124-0000-1000-8000-00805f9b34fb|BTHENUM|BTHLE') { 'Bluetooth' }
                   elseif ($id -match 'VID_[0-9A-Fa-f]{4}') { 'USB' }
                   elseif ($id -match '^ACPI\\|PNP0303|PNP0F13|CONVERTEDDEVICE|^HID\\[^\\]*ACPI') { 'Built-in' }
                   else { 'Other' }
        $dev.Type = '{0} {1}' -f $dev.Bus, $cls.ToLower()
        $inputs.Add($dev)
    }
}
$keyboards = @($inputs | Where-Object { $_.Kind -eq 'Keyboard' })

# ------------------------------------------------------------------- events
$byId = @{}
foreach ($d in $storage.ToArray() + $wpd.ToArray() + $inputs.ToArray()) {
    $byId[$d.InstanceId.ToUpper()] = $d
    if ($d.Parent -and $d.Kind -eq 'Storage' -and -not $byId.ContainsKey($d.Parent.ToUpper())) { $byId[$d.Parent.ToUpper()] = $d }
}

function Get-Events {
    param([string]$LogName, [int[]]$Id)
    try { Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id; StartTime = $since } -MaxEvents $maxEvents -ErrorAction Stop }
    catch {
        $m = [string]$_.Exception.Message
        if ($m -notmatch 'No events were found|no events|not found any|The specified providers? (is|are) not|There is not an event log') {
            Add-Missing ("event log {0}" -f $LogName)
        }
    }
}
function Get-EventData($Evt) {
    $h = @{}
    try {
        $raw = [string]$Evt.ToXml(); $h['_xml'] = $raw
        [xml]$x = $raw
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($d -is [System.Xml.XmlElement] -and $d.GetAttribute('Name')) { $h[$d.GetAttribute('Name')] = [string]$d.InnerText }
        }
    } catch { }
    $h
}
function Get-DevLabel($D) {
    if ($D.Kind -in 'Keyboard', 'Mouse') { if ($D.VidPid) { return ('{0} (USB ID {1})' -f $D.Name, $D.VidPid) } else { return $D.Name } }
    if ($D.Serial -like '(*') { return ('{0}, {1}' -f $D.Name, $D.Serial.Trim('(', ')')) }
    return ('{0}, serial {1}' -f $D.Name, $D.Serial)
}
function Get-LabelForId([string]$Id) {
    $d = $byId[$Id.ToUpper()]
    if ($d) { return (Get-DevLabel $d) }
    if ($Id -match '^USBSTOR\\') {
        $p = $Id -split '\\'
        return (Get-DevLabel (New-Device 'Storage' $Id '' $null))
    }
    return $null
}
function Add-Event([datetime]$Time, [string]$Event, [string]$Device, [string]$Source) {
    foreach ($e in $timeline) {
        if ($e.Device -eq $Device -and (($e.Event -match 'Unplugged|Removed') -eq ($Event -match 'Unplugged|Removed')) -and [math]::Abs(($e.Time - $Time).TotalSeconds) -le 120) { return }
    }
    $timeline.Add([pscustomobject]@{ Time = $Time; Event = $Event; Device = $Device; Source = $Source })
}

foreach ($e in @(Get-Events -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -Id 400, 410, 420)) {
    $d = Get-EventData $e
    $label = if ($d['DeviceInstanceId']) { Get-LabelForId $d['DeviceInstanceId'] } else { $null }
    if (-not $label) { continue }
    $dv = $byId[([string]$d['DeviceInstanceId']).ToUpper()]
    $first = $dv -and $dv.FirstInstall -and [math]::Abs(($dv.FirstInstall - $e.TimeCreated).TotalSeconds) -le 120
    $what = switch ($e.Id) { 400 { if ($first) { 'First installed' } else { 'Set up (driver installed)' } } 410 { 'Started (plugged in or at boot)' } default { 'Removed from Windows' } }
    Add-Event $e.TimeCreated $what $label 'Kernel-PnP'
}
foreach ($e in @(Get-Events -LogName 'Microsoft-Windows-DriverFrameworks-UserMode/Operational' -Id 2003, 2100, 2102)) {
    $d = Get-EventData $e
    $label = $null
    foreach ($m in [regex]::Matches([string]$d['_xml'], '(?:USBSTOR|SCSI|USB|HID)[\\#][^<"''\s]+')) {
        $segs = @(($m.Value -replace '#', '\') -split '\\')
        if ($segs.Count -gt 3) { $segs = $segs[0..2] }
        $label = Get-LabelForId ($segs -join '\'); if ($label) { break }
    }
    if (-not $label) { continue }
    if ($e.Id -eq 2003) { Add-Event $e.TimeCreated 'Plugged in' $label 'DriverFrameworks' }
    elseif ([string]$d['_xml'] + [string]$e.Message -match '\(27,\s*(23|2)\)|surprise|remov') { Add-Event $e.TimeCreated 'Unplugged' $label 'DriverFrameworks' }
}
$capacityBySerial = @{}
foreach ($e in @(Get-Events -LogName 'Microsoft-Windows-Partition/Diagnostic' -Id 1006)) {
    $d = Get-EventData $e
    if (-not ([string]$d['BusType'] -eq '7' -or [string]$d['ParentId'] -match '^USB')) { continue }
    $serial = ([string]$d['SerialNumber']).Trim()
    $cap = 0.0; [void][double]::TryParse([string]$d['Capacity'], [ref]$cap)
    $dev = $null
    if ($d['ParentId']) { $dev = $byId[([string]$d['ParentId']).ToUpper()] }
    if (-not $dev -and $serial) { $dev = @($storage | Where-Object { $_.SerialRaw -and $_.SerialRaw -eq $serial })[0] }
    if ($cap -gt 0 -and $serial) { $capacityBySerial[$serial] = [math]::Round($cap / 1GB, 1) }
    if ($dev -and $cap -gt 0 -and -not $dev.SizeGB) { $dev.SizeGB = [math]::Round($cap / 1GB, 1) }
    $label = if ($dev) { Get-DevLabel $dev } else { '{0}, serial {1}' -f (Protect-Name ((@([string]$d['Manufacturer'], [string]$d['Model']) | Where-Object { $_.Trim() }) -join ' ')), (Format-Serial $serial) }
    Add-Event $e.TimeCreated $(if ($cap -gt 0) { 'Plugged in' } else { 'Unplugged' }) $label 'Partition'
}
# Arrival and removal dates the device itself reports fill gaps in the logs.
foreach ($d in $storage.ToArray() + $wpd.ToArray()) {
    $label = Get-DevLabel $d
    if ($d.FirstInstall -and $d.FirstInstall -ge $since) { Add-Event $d.FirstInstall 'First installed' $label 'Device record' }
    if ($d.LastArrival  -and $d.LastArrival  -ge $since) { Add-Event $d.LastArrival 'Plugged in' $label 'Device record' }
    if ($d.LastRemoval  -and $d.LastRemoval  -ge $since) { Add-Event $d.LastRemoval 'Unplugged' $label 'Device record' }
}

# ----------------------------------------------------------------- policies
function Add-Policy([string]$Setting, [string]$Value, [string]$Meaning) {
    $policyRows.Add([pscustomobject]@{ Setting = $Setting; Value = $Value; Meaning = $Meaning })
}
$expl = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$ndt = $null; $ndtWhere = ''
foreach ($hive in 'HKLM', 'HKCU') {
    $v = Get-RegValue "${hive}:\$expl" 'NoDriveTypeAutoRun'
    if ($null -ne $v -and $null -eq $ndt) { $ndt = [int]$v; $ndtWhere = $hive }
}
$noAutorun = $null
foreach ($hive in 'HKLM', 'HKCU') { $v = Get-RegValue "${hive}:\$expl" 'NoAutorun'; if ($null -ne $v -and $null -eq $noAutorun) { $noAutorun = [int]$v } }
$autorunOff = ($noAutorun -eq 1) -or ($null -ne $ndt -and ($ndt -band 0x04))
Add-Policy 'NoDriveTypeAutoRun' $(if ($null -ne $ndt) { '0x{0:X2} ({1})' -f $ndt, $ndtWhere } else { 'not set' }) $(if ($null -ne $ndt -and ($ndt -band 0x04)) { 'AutoRun off for removable drives' } elseif ($null -ne $ndt) { 'AutoRun not turned off for removable drives' } else { 'Windows default' })
Add-Policy 'NoAutorun' $(if ($null -ne $noAutorun) { [string]$noAutorun } else { 'not set' }) $(if ($noAutorun -eq 1) { 'autorun.inf ignored on every drive' } else { 'Windows default' })

$apKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers'
$disableAutoplay = Get-RegValue $apKey 'DisableAutoplay'
$autoplayOn = -not ($disableAutoplay -eq 1)
$onArrival = [string](Get-RegValue "$apKey\UserChosenExecuteHandlers" 'StorageOnArrival')
$arrivalText = switch ($onArrival) {
    ''                 { 'Windows default (show a notification)' }
    'MSTakeNoAction'   { 'Take no action' }
    'MSPromptEachTime' { 'Ask me every time' }
    'MSOpenFolder'     { 'Open folder to view files' }
    'MSStorageSense'   { 'Configure storage settings' }
    default            { "Run an app ($onArrival)" }
}
Add-Policy 'AutoPlay' $(if ($autoplayOn) { 'On' } else { 'Off' }) 'Settings > Bluetooth & devices > AutoPlay'
Add-Policy 'AutoPlay for removable drives' $arrivalText 'What happens when a USB drive is plugged in'

$rsdNames = [ordered]@{
    '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}' = 'Removable disks'
    '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}' = 'CD and DVD'
    '{6AC27878-A6FA-4155-BA85-F98F491D4F33}' = 'Phones and cameras (WPD)'
    '{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}' = 'Phones and cameras (WPD)'
}
$denyAll = $false; $denyRead = $false; $denyWrite = $false; $denyExec = $false
foreach ($hive in 'HKLM', 'HKCU') {
    $base = "${hive}:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
    if ((Get-RegValue $base 'Deny_All') -eq 1) { $denyAll = $true; Add-Policy "All removable storage ($hive)" 'Deny_All = 1' 'All removable storage classes are blocked' }
    foreach ($g in $rsdNames.Keys) {
        $set = @()
        foreach ($n in 'Deny_Read', 'Deny_Write', 'Deny_Execute') { if ((Get-RegValue "$base\$g" $n) -eq 1) { $set += $n } }
        if ($set.Count) {
            if ($g -eq '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}') {
                if ($set -contains 'Deny_Read') { $denyRead = $true }; if ($set -contains 'Deny_Write') { $denyWrite = $true }; if ($set -contains 'Deny_Execute') { $denyExec = $true }
            }
            Add-Policy ("{0} ({1})" -f $rsdNames[$g], $hive) ($set -join ', ') 'Removable storage access policy'
        }
    }
}
$usbstorStart = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start'
Add-Policy 'USB storage driver (USBSTOR)' $(if ($null -eq $usbstorStart) { 'unknown' } elseif ($usbstorStart -eq 4) { 'Disabled (Start = 4)' } else { "Enabled (Start = $usbstorStart)" }) 'Start = 4 stops USB drives from working'
$denyRemovableInstall = (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions' 'DenyRemovableDevices') -eq 1
if ($denyRemovableInstall) { Add-Policy 'Device installation' 'DenyRemovableDevices = 1' 'New removable devices cannot be installed' }
$rdvDeny = $false
foreach ($k in 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FVE', 'HKLM:\SOFTWARE\Policies\Microsoft\FVE') { if ((Get-RegValue $k 'RDVDenyWriteAccess') -eq 1) { $rdvDeny = $true } }
Add-Policy 'BitLocker To Go required to write' $(if ($rdvDeny) { 'Yes (RDVDenyWriteAccess = 1)' } else { 'No' }) 'Drives not protected by BitLocker are read-only'
$writeProtect = (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies' 'WriteProtect') -eq 1
Add-Policy 'Write protection (StorageDevicePolicies)' $(if ($writeProtect) { 'On (WriteProtect = 1)' } else { 'Off' }) 'On makes every USB drive read-only'

$usbState = if ($denyAll -or $denyRead -or $usbstorStart -eq 4) { 'Blocked' }
            elseif ($writeProtect -or $denyWrite) { 'Read-only' }
            elseif ($rdvDeny) { 'Read-only unless BitLocker-encrypted' }
            else { 'Allowed (read and write)' }

# ------------------------------------------------------------------ findings
$recentStorage = @($storage | Where-Object { Test-Recent $_ } | Sort-Object { Get-SortTime $_ } -Descending)
$newStorage    = @($storage | Where-Object { Test-New $_ })
$usbKeyboards  = @($keyboards | Where-Object { $_.Bus -eq 'USB' })

foreach ($k in $usbKeyboards) {
    if (-not $k.Container -or $k.Container -eq $nullContainer) { continue }
    $twin = @($storage.ToArray() + $wpd.ToArray() | Where-Object { $_.Container -eq $k.Container })
    if ($twin.Count) {
        Add-Finding 'High' ('The keyboard "{0}" (USB {1}, first installed {2}) is part of the same physical device as the drive "{3}". A USB stick that also types is how keystroke-injection gadgets (Rubber Ducky, BadUSB) work, unless this is a keyboard with a built-in card reader.' -f $k.Name, $k.VidPid, (Format-Time $k.FirstInstall), $twin[0].Name) 'If you do not recognize it: unplug it, do not plug it in again, and run a full Defender scan. Check Get-SignInHistory.ps1 and Find-SuspiciousStartup.ps1 for anything it may have done.'
    }
}
foreach ($k in @($usbKeyboards | Where-Object { Test-New $_ })) {
    Add-Finding 'Medium' ('A new USB keyboard was first installed {0}: "{1}" (USB {2}, {3}). If nobody here plugged in a new keyboard, mouse receiver or gadget then, treat it as suspicious.' -f (Format-Time $k.FirstInstall), $k.Name, $k.VidPid, $(if ($k.Present) { 'connected now' } else { 'not connected now' })) 'Match the time with who was at the PC. Unknown? Unplug it and look up the USB ID (vendor:product) above.'
}
$presentKb = @($keyboards | Where-Object { $_.Present -and $_.Bus -ne 'Virtual' })
$kbGroups = @($presentKb | Group-Object { if ($_.Bus -eq 'Built-in') { 'builtin' } elseif ($_.Container -and $_.Container -ne $nullContainer) { $_.Container } elseif ($_.VidPid) { $_.VidPid } else { $_.InstanceId } })
if ($kbGroups.Count -gt $usualKeyboards) {
    Add-Finding 'Medium' ('{0} separate keyboards are connected right now ({1}); {2} is usual. One you cannot account for may be a gadget pretending to be a keyboard.' -f $kbGroups.Count, (($kbGroups | ForEach-Object { Get-DevLabel $_.Group[0] }) -join '; '), $usualKeyboards) 'Unplug devices one at a time and watch which keyboard disappears from the Input list. Wireless receivers and gaming keyboards can count once each.'
}
if ($newStorage.Count) {
    $names = ($newStorage | Sort-Object FirstInstall -Descending | Select-Object -First 5 | ForEach-Object { '"{0}" ({1})' -f $_.Name, (Format-Time $_.FirstInstall) }) -join ', '
    Add-Finding 'Low' ('{0} USB storage device(s) were plugged into this PC for the first time in the last {1} days: {2}.' -f $newStorage.Count, $Days, $names) 'If you do not recognize one, ask who used the PC at that time; files may have been copied to or from it.'
}
if ($recentStorage.Count) {
    $last = $recentStorage[0]
    Add-Finding 'Info' ('{0} USB storage device(s) were used in the last {1} days. Most recent: "{2}", plugged in {3}.' -f $recentStorage.Count, $Days, $last.Name, (Format-Time (Get-SortTime $last)))
}
if (-not $autorunOff) {
    Add-Finding 'Low' 'AutoRun is not turned off by policy for removable drives. Windows 11 already ignores autorun.inf on USB sticks, but CDs and USB sticks that pretend to be a CD can still auto-start a program.' 'Optional, as admin: reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f'
}
if ($autoplayOn -and $onArrival -notin 'MSTakeNoAction', 'MSPromptEachTime') {
    Add-Finding 'Low' ("AutoPlay is on and set to `"{0}`" for removable drives, so plugging in a drive acts on it straight away." -f $arrivalText) 'Settings > Bluetooth & devices > AutoPlay > Removable drive: Take no action (or turn AutoPlay off).'
}
if ($usbState -eq 'Allowed (read and write)') {
    Add-Finding 'Info' 'Any USB drive can be read and written on this PC (no removable storage policy, no BitLocker To Go requirement, no write protection). Normal for a home PC.' 'For a PC with sensitive files: Group Policy > Computer Configuration > Administrative Templates > System > Removable Storage Access, or require BitLocker To Go for writing.'
} else {
    Add-Finding 'Info' ("USB storage on this PC is: {0}." -f $usbState)
}
foreach ($m in $missing) { Add-Finding 'Info' ("Could not read {0}." -f $m) 'Run PowerShell as administrator to include it.' }

$order  = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
$sorted = @($findings | Sort-Object { $order[$_.Level] })

# ------------------------------------------------------------------- summary
Write-Section 'Summary'
$presentStorage = @($storage | Where-Object { $_.Present })
$timelineIn = @($timeline | Where-Object { $_.Time -ge $since })
Write-Host ("  {0,-34}: {1} ({2} connected now, {3} used in the last {4} days, {5} new)" -f 'USB storage devices ever seen', $storage.Count, $presentStorage.Count, $recentStorage.Count, $Days, $newStorage.Count)
Write-Host ("  {0,-34}: {1} ({2} connected now)" -f 'Phones and cameras', $wpd.Count, @($wpd | Where-Object { $_.Present }).Count)
Write-Host ("  {0,-34}: {1} connected now, {2} new USB keyboard(s) in the last {3} days" -f 'Keyboards', $kbGroups.Count, @($usbKeyboards | Where-Object { Test-New $_ }).Count, $Days)
Write-Host ("  {0,-34}: {1}" -f 'Timeline entries in window', $timelineIn.Count)
Write-Host ("  {0,-34}: {1}" -f 'USB storage on this PC', $usbState) -ForegroundColor $(if ($usbState -like 'Allowed*') { 'Gray' } else { 'Green' })
Write-Host ("  {0,-34}: {1}, removable drives: {2}" -f 'AutoPlay', $(if ($autoplayOn) { 'On' } else { 'Off' }), $arrivalText)
$counts = ($order.Keys | Sort-Object { $order[$_] } | ForEach-Object { $lv = $_; '{0} {1}' -f @($findings | Where-Object { $_.Level -eq $lv }).Count, $lv }) -join ', '
Write-Host ("  {0,-34}: {1}" -f 'Findings', $counts)
if ($missing.Count) { Write-Host ("  Not readable: {0}" -f ($missing -join '; ')) -ForegroundColor DarkYellow }

# ------------------------------------------------------------ device listings
function Write-DeviceList([object[]]$List, [string]$Empty) {
    if (-not $List.Count) { Write-Host "  $Empty" -ForegroundColor DarkGray; return }
    $shown = @($List | Sort-Object @{ e = { [bool]$_.Present }; Descending = $true }, @{ e = { Get-SortTime $_ }; Descending = $true } | Select-Object -First $Top)
    foreach ($d in $shown) {
        $state = if ($d.Present) { if ($d.DriveLetter) { "CONNECTED ($($d.DriveLetter))" } else { 'CONNECTED' } } elseif ($d.Present -eq $false) { 'not connected' } else { 'connected: unknown' }
        $color = if (Test-New $d) { 'Yellow' } elseif ($d.Present) { 'Green' } else { 'Gray' }
        $tag = if (Test-New $d) { '  [new]' } else { '' }
        Write-Host ("  {0}  - {1}{2}" -f $d.Name, $state, $tag) -ForegroundColor $color
        $bits = @($d.Type)
        $vp = (@($d.Vendor, $d.Product) | Where-Object { $_ }) -join ' / '
        if ($vp) { $bits += $vp }
        if ($d.VidPid) { $bits += "USB ID $($d.VidPid)" }
        if ($d.Kind -ne 'Keyboard' -and $d.Kind -ne 'Mouse') { $bits += "serial $($d.Serial)" }
        if ($d.SizeGB) { $bits += ('{0} GB' -f $d.SizeGB) }
        Write-Host ("      {0}" -f ($bits -join ' | ')) -ForegroundColor DarkGray
        Write-Host ("      First installed {0}   Last plugged in {1}   Last removed {2}" -f (Format-Time $d.FirstInstall), (Format-Time $d.LastArrival), (Format-Time $d.LastRemoval)) -ForegroundColor DarkGray
    }
    if ($List.Count -gt $shown.Count) { Write-Host ("  ... and {0} more (raise -Top or use -CsvPath to see all)." -f ($List.Count - $shown.Count)) -ForegroundColor DarkGray }
}

Write-Section ("USB storage ever connected ({0})" -f $storage.Count)
Write-DeviceList $storage.ToArray() 'No USB drives found in the device record.'
Write-Section ("Phones and cameras ({0})" -f $wpd.Count)
Write-DeviceList $wpd.ToArray() 'No phones or cameras have connected over USB.'
$inputShown = @($inputs | Where-Object { $_.Bus -ne 'Virtual' -or $_.Present })
Write-Section ("Keyboards and mice ({0})" -f $inputShown.Count)
Write-DeviceList $inputShown 'No keyboards or mice found.'

Write-Section ("Timeline (last {0} days, newest first)" -f $Days)
if (-not $timelineIn.Count) {
    Write-Host '  No USB arrivals or removals found in the window.' -ForegroundColor DarkGray
} else {
    foreach ($t in @($timelineIn | Sort-Object Time -Descending | Select-Object -First $Top)) {
        Write-Host ("  {0}  {1,-32} {2}  ({3})" -f (Format-Time $t.Time), $t.Event, $t.Device, $t.Source)
    }
    if ($timelineIn.Count -gt $Top) { Write-Host ("  ... and {0} more." -f ($timelineIn.Count - $Top)) -ForegroundColor DarkGray }
}

Write-Section 'AutoPlay and USB policies'
foreach ($p in $policyRows) { Write-Host ("  {0,-40}: {1,-34} {2}" -f $p.Setting, $p.Value, $p.Meaning) }

# ------------------------------------------------------------------ findings
Write-Section 'Findings'
$i = 0
foreach ($f in $sorted) {
    $i++
    $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Gray' } default { 'DarkGray' } }
    Write-Host ("  {0}. [{1}] {2}" -f $i, $f.Level, $f.Text) -ForegroundColor $color
    if ($f.Fix) { Write-Host ("     Fix: {0}" -f $f.Fix) -ForegroundColor DarkGray }
}
if (-not $isAdmin) {
    Write-Host ''
    Write-Host '  Not admin: some event logs may be hidden. Run as administrator for the fullest timeline.' -ForegroundColor DarkYellow
}

# ----------------------------------------------------------------------- CSV
if ($CsvPath) {
    foreach ($d in $storage.ToArray() + $wpd.ToArray() + $inputs.ToArray()) {
        $rows.Add([pscustomobject]@{
            Type = $d.Type; Time = ''; Name = $d.Name; Vendor = $d.Vendor; Product = $d.Product; VidPid = $d.VidPid; Serial = $d.Serial
            FirstInstall = (Format-Time $d.FirstInstall); LastArrival = (Format-Time $d.LastArrival); LastRemoval = (Format-Time $d.LastRemoval)
            ConnectedNow = $d.Present; DriveLetter = $d.DriveLetter; SizeGB = $d.SizeGB; Detail = $(if (Test-New $d) { 'new' } else { '' })
        })
    }
    foreach ($t in @($timelineIn | Sort-Object Time)) {
        $rows.Add([pscustomobject]@{ Type = 'Event'; Time = (Format-Time $t.Time); Name = $t.Device; Vendor = ''; Product = ''; VidPid = ''; Serial = ''
            FirstInstall = ''; LastArrival = ''; LastRemoval = ''; ConnectedNow = ''; DriveLetter = ''; SizeGB = ''; Detail = ('{0} ({1})' -f $t.Event, $t.Source) })
    }
    foreach ($p in $policyRows) {
        $rows.Add([pscustomobject]@{ Type = 'Policy'; Time = ''; Name = $p.Setting; Vendor = ''; Product = ''; VidPid = ''; Serial = ''
            FirstInstall = ''; LastArrival = ''; LastRemoval = ''; ConnectedNow = ''; DriveLetter = ''; SizeGB = ''; Detail = ('{0} - {1}' -f $p.Value, $p.Meaning) })
    }
    try {
        $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host ''
        Write-Host ("Saved {0} row(s) to {1}" -f $rows.Count, $CsvPath) -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
Write-Host ''
Write-Host 'Nothing was changed. Fixes above are suggestions only.' -ForegroundColor DarkGray
