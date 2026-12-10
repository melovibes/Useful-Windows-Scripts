<#
.SYNOPSIS
    Export-DriverBackup.ps1 - Back up the third-party drivers on this PC
    (network, graphics, audio, storage, Bluetooth, chipset and more) so you
    can put them back after a Windows reset, a clean install or on a new
    drive. Without -Destination it only shows what would be backed up.

.DESCRIPTION
    Windows brings its own drivers for most hardware, but the ones that came
    from the PC maker, Windows Update or a vendor download (Wi-Fi and
    Ethernet, graphics, audio, storage controllers, Bluetooth, chipset,
    card readers, printers, cameras) live in the driver store as oemNN.inf
    packages. After a reset or clean install they are gone, and without the
    network driver you may not even get online to download them again.

    Default run (preview, writes nothing) lists every third-party driver
    package in the driver store:
      Package          oemNN.inf name Windows gave it, and the original INF
                       name from the vendor
      Details          Class, provider, version, date and signer (when
                       Windows reports one)
      In use           Whether a device that is plugged in right now uses it,
                       and that device's name
      Size             Size of its folder in DriverStore\FileRepository
      Key class        Flags the ones that matter most after a reinstall:
                       network, graphics, audio, storage controllers,
                       Bluetooth, chipset/system, USB, printers and cameras
    and shows how many packages would be exported and roughly how much
    space they need.

    With -Destination (needs admin) it makes a new folder
    <Destination>\<PC name>_Drivers_<yyyy-MM-dd_HHmm> and exports each
    package with "pnputil /export-driver" into its own subfolder named by
    class, provider and original INF (for example Net_Intel_netwtw10). If
    pnputil can't export one, it copies that package's driver store folder
    instead, or falls back to Export-WindowsDriver -Online. It also writes:
      drivers.csv      The inventory (no device IDs or serial numbers)
      RESTORE.txt      Plain-English steps to reinstall them: pnputil
                       /add-driver, Device Manager, Windows setup "Load
                       driver" and the recovery environment (DISM)
      summary.txt      What was exported and anything that failed

    It warns when the destination is on the same disk as Windows (a backup
    on the drive you are about to wipe is not a backup) and stops before
    copying if there isn't enough free space. It never overwrites an
    existing folder or zip.

    Safety level : Preview by default: reads the driver list and writes
                   nothing. With -Destination it only creates the new backup
                   folder (and the optional zip). Never installs, removes
                   or changes drivers, deletes nothing and makes no network
                   calls.
    Admin        : Not needed for the preview (run as admin for the exact
                   package folders from Get-WindowsDriver). Required for
                   -Destination; without it the script says so and stops.
    Privacy      : Lists driver and device names only. Device instance IDs
                   and hardware IDs (which can hold serial numbers) are
                   never shown or saved. The backup folder name holds your
                   PC name.

.PARAMETER Destination
    Folder to export into, ideally a USB drive, another disk or a NAS share
    (for example E:\Backups). A new <PC name>_Drivers_<date> folder is made
    inside it. Without this parameter nothing is written (preview only).

.PARAMETER Zip
    Also pack the backup folder into a .zip next to it (with -Destination).

.PARAMETER InUseOnly
    Only include packages used by a device that is present right now. Skips
    old versions and drivers for devices that are not plugged in.

.PARAMETER Class
    Only include these driver classes, for example Net, Display, Media,
    SCSIAdapter, HDC, Bluetooth, System, USB, Printer, Camera. Wildcards
    work, and the friendly names Network, Graphics, Audio, Storage, Webcam
    and Chipset are understood.

.PARAMETER CsvPath
    Save the driver inventory to this CSV file (works in preview mode too).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Export-DriverBackup.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Export-DriverBackup.ps1 -CsvPath "$env:USERPROFILE\Desktop\drivers.csv"

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Export-DriverBackup.ps1 -Destination E:\Backups -Zip

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Export-DriverBackup.ps1 -Destination E:\Backups -InUseOnly -Class Network,Storage
#>
[CmdletBinding()]
param(
    [string]$Destination,
    [switch]$Zip,
    [switch]$InUseOnly,
    [string[]]$Class,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Defined only if not already present, so a mock test can supply its own.
if (-not (Test-Path Function:\Test-DriverBackupAdmin)) {
    function Test-DriverBackupAdmin {
        try {
            return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
        } catch { return $false }
    }
}

function Get-Prop($Obj, [string]$Name) {
    if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name]) { return $Obj.$Name }
    return $null
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    return ('{0:N0} KB' -f ($Bytes / 1KB))
}

function Get-SafeName([string]$Text) {
    $t = ($Text -replace '[\\/:*?"<>|]', '' -replace '\s+', '' -replace '[^\w\.\-]', '')
    if ($t.Length -gt 40) { $t = $t.Substring(0, 40) }
    if (-not $t) { $t = 'Unknown' }
    return $t
}

# Driver store folder leaf "netwtw10.inf_amd64_1a2b3c" -> "netwtw10.inf"
function Get-OriginalInfFromFolder([string]$Leaf) {
    if (-not $Leaf) { return '' }
    return ($Leaf -replace '_(amd64|x86|arm64|arm|ia64)_[0-9a-fA-F]+$', '')
}

$keyClasses = [ordered]@{
    'Net'         = 'Network (Wi-Fi/Ethernet)'
    'Display'     = 'Graphics'
    'Media'       = 'Audio/media'
    'SCSIAdapter' = 'Storage controller'
    'HDC'         = 'Storage controller'
    'Bluetooth'   = 'Bluetooth'
    'System'      = 'Chipset/system'
    'USB'         = 'USB'
    'Printer'     = 'Printer'
    'Camera'      = 'Camera'
    'Image'       = 'Camera/scanner'
}
$classAliases = @{
    'network' = @('Net'); 'wifi' = @('Net'); 'ethernet' = @('Net')
    'graphics' = @('Display'); 'gpu' = @('Display'); 'video' = @('Display')
    'audio' = @('Media'); 'sound' = @('Media')
    'storage' = @('SCSIAdapter', 'HDC'); 'chipset' = @('System')
    'webcam' = @('Camera', 'Image'); 'printers' = @('Printer')
}

$isAdmin  = [bool](Test-DriverBackupAdmin)
$sysRoot  = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
$infDir   = Join-Path $sysRoot 'INF'
$storeDir = Join-Path (Join-Path (Join-Path $sysRoot 'System32') 'DriverStore') 'FileRepository'
$pcName   = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'PC' }
$notes    = New-Object System.Collections.Generic.List[string]

# Stop early (before any reading) if an export was asked for without admin.
if ($Destination -and -not $isAdmin) {
    Write-Host ''
    Write-Host 'Exporting drivers needs administrator rights.' -ForegroundColor Yellow
    Write-Host '  Open Terminal as administrator (right-click Start > Terminal (Admin)) and run the same command again.'
    Write-Host '  Run it without -Destination to preview what would be backed up; that works without admin.'
    Write-Host '  Nothing was written.' -ForegroundColor DarkGray
    exit 1
}

# --- Collect packages --------------------------------------------------------
$pkgs = @{}   # key: oemNN.inf (lower case)
function Get-Pkg([string]$Oem) {
    $k = $Oem.ToLowerInvariant()
    if (-not $pkgs.ContainsKey($k)) {
        $pkgs[$k] = [pscustomobject]@{
            Package = $Oem; OriginalInf = ''; Provider = ''; Class = ''; Version = ''; Date = ''
            Signer = ''; InUse = 'No'; Devices = (New-Object System.Collections.Generic.List[string])
            StoreFolder = ''; SizeBytes = [double]0; KeyClass = ''; InfPath = ''
        }
    }
    return $pkgs[$k]
}

# 1) Get-WindowsDriver -Online (admin only): exact driver store folder per package.
$usedDism = $false
if ($isAdmin -and (Get-Command Get-WindowsDriver -ErrorAction SilentlyContinue)) {
    try {
        foreach ($d in @(Get-WindowsDriver -Online -ErrorAction Stop)) {
            if (Get-Prop $d 'Inbox') { continue }
            $oem = [string](Get-Prop $d 'Driver')
            if ($oem -notmatch '^oem\d+\.inf$') { continue }
            $p = Get-Pkg $oem
            $orig = [string](Get-Prop $d 'OriginalFileName')
            if ($orig) {
                $p.StoreFolder = Split-Path -Parent $orig
                $p.OriginalInf = Split-Path -Leaf $orig
            }
            $p.Provider = [string](Get-Prop $d 'ProviderName')
            $p.Class    = [string](Get-Prop $d 'ClassName')
            $p.Version  = [string](Get-Prop $d 'Version')
            $dt = Get-Prop $d 'Date'
            if ($dt -is [datetime]) { $p.Date = $dt.ToString('yyyy-MM-dd') } elseif ($dt) { $p.Date = [string]$dt }
        }
        $usedDism = $true
    } catch { $notes.Add('Get-WindowsDriver failed (' + $_.Exception.Message + '); used the INF folder instead.') }
}

# 2) Without admin (or if that failed): the oemNN.inf files in the INF folder.
if (-not $usedDism) {
    $infFiles = @()
    try { $infFiles = @(Get-ChildItem -LiteralPath $infDir -Filter 'oem*.inf' -File -ErrorAction Stop | Where-Object { $_.Name -match '^oem\d+\.inf$' }) }
    catch { $notes.Add('Could not read ' + $infDir + ': ' + $_.Exception.Message) }
    foreach ($f in $infFiles) {
        $p = Get-Pkg $f.Name
        $p.InfPath = $f.FullName
        $ver = @{}; $str = @{}; $section = ''
        try {
            foreach ($line in (Get-Content -LiteralPath $f.FullName -ErrorAction Stop)) {
                $l = ($line -replace ';.*$', '').Trim()
                if (-not $l) { continue }
                if ($l -match '^\[(.+)\]$') { $section = $Matches[1].Trim().ToLowerInvariant(); continue }
                if ($l -match '^([^=]+?)\s*=\s*(.*)$') {
                    $k = $Matches[1].Trim().ToLowerInvariant(); $v = $Matches[2].Trim().Trim('"')
                    if ($section -eq 'version') { $ver[$k] = $v }
                    elseif ($section -eq 'strings' -and -not $str.ContainsKey($k)) { $str[$k] = $v }
                }
            }
        } catch { continue }
        $resolve = {
            param($v)
            if ($v -match '^%(.+)%$' -and $str.ContainsKey($Matches[1].ToLowerInvariant())) { return $str[$Matches[1].ToLowerInvariant()] }
            return $v
        }
        if ($ver.ContainsKey('provider')) { $p.Provider = [string](& $resolve $ver['provider']) }
        if ($ver.ContainsKey('class'))    { $p.Class    = [string](& $resolve $ver['class']) }
        if ($ver.ContainsKey('driverver') -and $ver['driverver'] -match '^\s*(\d{1,2})/(\d{1,2})/(\d{4})\s*(?:,\s*(.+))?$') {
            $p.Date = '{0}-{1:D2}-{2:D2}' -f $Matches[3], [int]$Matches[1], [int]$Matches[2]
            if ($Matches[4]) { $p.Version = $Matches[4].Trim() }
        }
        # Which driver store folder belongs to it (registry is readable without admin).
        try {
            $reg = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\DriverDatabase\DriverInfFiles\' + $f.Name) -ErrorAction Stop
            $active = [string](Get-Prop $reg 'Active')
            if (-not $active) { $active = [string](@(Get-Prop $reg '(default)') | Select-Object -Last 1) }
            if ($active) { $p.StoreFolder = Join-Path $storeDir $active }
        } catch { }
    }
}

# 3) Devices using each package (works without admin). Device IDs are only used
#    to match presence and are never shown or saved (they can hold serial numbers).
$present = @{}
$presenceKnown = $false
try {
    foreach ($e in @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop)) {
        $id = [string](Get-Prop $e 'PNPDeviceID'); if (-not $id) { $id = [string](Get-Prop $e 'DeviceID') }
        $pr = Get-Prop $e 'Present'
        if ($id) { $present[$id.ToUpperInvariant()] = ($null -eq $pr -or [bool]$pr) }
    }
    $presenceKnown = $true
} catch { $notes.Add('Could not read the device list (Win32_PnPEntity); "in use" is based on driver records only.') }

try {
    foreach ($s in @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop)) {
        $oem = [string](Get-Prop $s 'InfName')
        if ($oem -notmatch '^oem\d+\.inf$') { continue }
        $p = Get-Pkg $oem
        $id = [string](Get-Prop $s 'DeviceID')
        $isPresent = $true
        if ($presenceKnown) { $isPresent = ($id -and $present.ContainsKey($id.ToUpperInvariant()) -and $present[$id.ToUpperInvariant()]) }
        if ($isPresent) {
            $p.InUse = 'Yes'
            $dn = [string](Get-Prop $s 'DeviceName'); if (-not $dn) { $dn = [string](Get-Prop $s 'FriendlyName') }
            if ($dn -and -not $p.Devices.Contains($dn)) { $p.Devices.Add($dn) }
        }
        if (-not $p.Provider) { $p.Provider = [string](Get-Prop $s 'DriverProviderName') }
        if (-not $p.Class)    { $p.Class    = [string](Get-Prop $s 'DeviceClass') }
        if (-not $p.Version)  { $p.Version  = [string](Get-Prop $s 'DriverVersion') }
        if (-not $p.Date) {
            $dt = Get-Prop $s 'DriverDate'
            if ($dt -is [datetime]) { $p.Date = $dt.ToString('yyyy-MM-dd') }
        }
        $sg = [string](Get-Prop $s 'Signer'); if ($sg -and -not $p.Signer) { $p.Signer = $sg }
    }
} catch { $notes.Add('Could not read Win32_PnPSignedDriver: ' + $_.Exception.Message) }

# 4) Driver store folder and size.
$storeFolders = @()
try { $storeFolders = @(Get-ChildItem -LiteralPath $storeDir -Directory -ErrorAction Stop) } catch { }
$storeInfs = $null
foreach ($p in $pkgs.Values) {
    if ($p.StoreFolder -and -not (Test-Path -LiteralPath $p.StoreFolder)) { $p.StoreFolder = '' }
    # oemNN.inf is a byte-for-byte copy of the original INF in its driver store
    # folder, so match by size and hash when nothing else said which folder it is.
    if (-not $p.StoreFolder -and -not $p.OriginalInf -and $p.InfPath -and $storeFolders.Count -gt 0) {
        if ($null -eq $storeInfs) {
            $storeInfs = @{}
            foreach ($sf in $storeFolders) {
                foreach ($fi in @(Get-ChildItem -LiteralPath $sf.FullName -Filter '*.inf' -File -ErrorAction SilentlyContinue)) {
                    $k = [string]$fi.Length
                    if (-not $storeInfs.ContainsKey($k)) { $storeInfs[$k] = New-Object System.Collections.Generic.List[object] }
                    $storeInfs[$k].Add($fi)
                }
            }
        }
        try {
            $me = Get-Item -LiteralPath $p.InfPath -ErrorAction Stop
            $k = [string]$me.Length
            if ($storeInfs.ContainsKey($k)) {
                $myHash = (Get-FileHash -LiteralPath $me.FullName -Algorithm SHA256).Hash
                foreach ($cand in ($storeInfs[$k] | Sort-Object LastWriteTime -Descending)) {
                    if ((Get-FileHash -LiteralPath $cand.FullName -Algorithm SHA256).Hash -eq $myHash) {
                        $p.StoreFolder = $cand.DirectoryName; $p.OriginalInf = $cand.Name; break
                    }
                }
            }
        } catch { }
    }
    if (-not $p.StoreFolder -and $p.OriginalInf) {
        $m = @($storeFolders | Where-Object { $_.Name -like ($p.OriginalInf + '_*') } | Sort-Object LastWriteTime -Descending)
        if ($m.Count -gt 0) { $p.StoreFolder = $m[0].FullName }
    }
    if (-not $p.OriginalInf -and $p.StoreFolder) { $p.OriginalInf = Get-OriginalInfFromFolder (Split-Path -Leaf $p.StoreFolder) }
    if ($p.StoreFolder) {
        try {
            $sum = [double]0
            foreach ($fi in @(Get-ChildItem -LiteralPath $p.StoreFolder -Recurse -File -Force -ErrorAction Stop)) { $sum += $fi.Length }
            $p.SizeBytes = $sum
        } catch { }
    }
    if (-not $p.Class) { $p.Class = 'Unknown' }
    foreach ($kc in $keyClasses.Keys) { if ($p.Class -eq $kc) { $p.KeyClass = $keyClasses[$kc] } }
}

$all = @($pkgs.Values | Sort-Object @{ Expression = { if ($_.KeyClass) { 0 } else { 1 } } }, Class, Provider, OriginalInf)

# --- Filters --------------------------------------------------------------------
$selected = $all
if ($InUseOnly) { $selected = @($selected | Where-Object { $_.InUse -eq 'Yes' }) }
if ($Class) {
    $want = New-Object System.Collections.Generic.List[string]
    foreach ($c in $Class) {
        foreach ($part in ($c -split ',')) {
            $t = $part.Trim(); if (-not $t) { continue }
            if ($classAliases.ContainsKey($t.ToLowerInvariant())) { foreach ($a in $classAliases[$t.ToLowerInvariant()]) { $want.Add($a) } }
            else { $want.Add($t) }
        }
    }
    $selected = @($selected | Where-Object { $cls = $_.Class; @($want | Where-Object { $cls -like $_ }).Count -gt 0 })
}
$selBytes = [double]0; foreach ($p in $selected) { $selBytes += $p.SizeBytes }
$allBytes = [double]0; foreach ($p in $all) { $allBytes += $p.SizeBytes }
$filtered = [bool]($InUseOnly -or $Class)

function ConvertTo-Row($p, [string]$Folder, [string]$Status) {
    [pscustomobject]@{
        Package = $p.Package; OriginalInf = $p.OriginalInf; Class = $p.Class; KeyClass = $p.KeyClass
        Provider = $p.Provider; Version = $p.Version; Date = $p.Date; Signer = $p.Signer
        InUse = $p.InUse; Devices = ($p.Devices -join '; '); SizeMB = [math]::Round($p.SizeBytes / 1MB, 1)
        BackupFolder = $Folder; Status = $Status
    }
}

# --- Report ---------------------------------------------------------------------
Write-Host ''
Write-Host "Third-party driver packages on this PC  (admin: $isAdmin)" -ForegroundColor Cyan
if ($all.Count -eq 0) {
    Write-Host '  None found. This PC is using only the drivers that come with Windows, so there is nothing to back up.' -ForegroundColor Green
    foreach ($n in $notes) { Write-Host "  Note: $n" -ForegroundColor DarkYellow }
    if ($notes.Count -gt 0) { Write-Host '  Some sources could not be read, so run it again as administrator to be sure.' -ForegroundColor DarkYellow }
    exit 0
}

$all | ForEach-Object {
    $dev = ''
    if ($_.Devices.Count -gt 0) { $dev = $_.Devices[0]; if ($_.Devices.Count -gt 1) { $dev += " (+$($_.Devices.Count - 1))" } }
    $row = [ordered]@{
        Package = $_.Package; Original = $_.OriginalInf; Class = $_.Class; Key = $_.KeyClass; Provider = $_.Provider
        Version = $_.Version; Date = $_.Date; InUse = $_.InUse; Size = $(if ($_.SizeBytes -gt 0) { Format-Size $_.SizeBytes } else { '?' })
    }
    if ($filtered) { $row['Export'] = $(if ($selected -contains $_) { 'Yes' } else { '-' }) }
    $row['Device'] = $dev
    [pscustomobject]$row
} | Format-Table -Property * -AutoSize | Out-String -Width 260 | Write-Host

$signed = @($all | Where-Object { $_.Signer })
if ($signed.Count -gt 0) {
    Write-Host 'Signers' -ForegroundColor Cyan
    $signed | Group-Object Signer | Sort-Object Count -Descending | ForEach-Object { Write-Host ('  {0,-50} {1} package(s)' -f $_.Name, $_.Count) }
    Write-Host ''
}

Write-Host ('Total: {0} package(s), {1} in the driver store.' -f $all.Count, (Format-Size $allBytes))
Write-Host ('Would export: {0} package(s), about {1}.' -f $selected.Count, (Format-Size $selBytes)) -ForegroundColor Cyan
foreach ($n in $notes) { Write-Host "Note: $n" -ForegroundColor DarkYellow }

if ($CsvPath) {
    try {
        @($selected | ForEach-Object { ConvertTo-Row $_ '' 'Preview' }) | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "Saved the inventory ($($selected.Count) rows) to $CsvPath" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}

# --- Findings (plain English) -----------------------------------------------------
$findings = New-Object System.Collections.Generic.List[string]
$net  = @($all | Where-Object { $_.Class -eq 'Net' })
$stor = @($all | Where-Object { $_.Class -eq 'SCSIAdapter' -or $_.Class -eq 'HDC' })
$gpu  = @($all | Where-Object { $_.Class -eq 'Display' })
$idle = @($all | Where-Object { $_.InUse -ne 'Yes' })
$nosz = @($all | Where-Object { $_.SizeBytes -le 0 })
if ($net.Count)  { $findings.Add("$($net.Count) network driver package(s). Keep these in the backup: after a clean install Windows may have no Wi-Fi or Ethernet without them, so you can't download anything else.") }
if ($stor.Count) { $findings.Add("$($stor.Count) storage controller package(s). If Windows setup can't see your drive, choose 'Load driver' in setup and browse to these folders in the backup.") }
if ($gpu.Count)  { $findings.Add("$($gpu.Count) graphics package(s). The backup gets the display working again; the vendor's control panel app is not included, so download that afterwards if you use it.") }
if ($idle.Count) { $findings.Add("$($idle.Count) package(s) aren't used by any device plugged in now (older versions or unplugged devices like printers or docks). -InUseOnly leaves them out.") }
if ($nosz.Count) { $findings.Add("$($nosz.Count) package(s) have no driver store folder that could be measured, so the size estimate is low." + $(if (-not $isAdmin) { ' Running as administrator gives exact folders.' } else { '' })) }

if (-not $Destination) {
    Write-Host ''
    Write-Host 'Findings' -ForegroundColor Cyan
    $i = 0
    foreach ($f in $findings) { $i++; Write-Host ("  $i. $f") }
    $i++
    Write-Host ("  $i. Next step: open Terminal as administrator and run this script with -Destination pointing at a USB drive or another disk, for example -Destination E:\Backups. Add -Zip for a single file.")
    Write-Host ''
    Write-Host 'Preview only: nothing was written or changed.' -ForegroundColor DarkGray
    exit 0
}

# --- Export -----------------------------------------------------------------------
if ($selected.Count -eq 0) {
    Write-Host ''
    Write-Host 'No packages match the filters, so nothing was exported.' -ForegroundColor Yellow
    exit 0
}

try {
    if (-not (Test-Path -LiteralPath $Destination)) { New-Item -ItemType Directory -Path $Destination -ErrorAction Stop | Out-Null }
    $destFull = (Resolve-Path -LiteralPath $Destination -ErrorAction Stop).ProviderPath
} catch {
    Write-Host ('Could not open or create ' + $Destination + ': ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}

$stamp     = Get-Date -Format 'yyyy-MM-dd_HHmm'
$backupDir = Join-Path $destFull ('{0}_Drivers_{1}' -f $pcName, $stamp)
if (Test-Path -LiteralPath $backupDir) {
    Write-Host ''
    Write-Host "$backupDir already exists. It was left alone; wait a minute and run again, or pick another -Destination." -ForegroundColor Yellow
    exit 1
}

# Same disk as Windows? (a backup on the drive you're about to wipe is not a backup)
try {
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $q = Split-Path -Qualifier $destFull -ErrorAction Stop
    $same = ($q -eq $sysDrive)
    if (-not $same -and (Get-Command Get-Partition -ErrorAction SilentlyContinue)) {
        $dDisk = (Get-Partition -DriveLetter $q.TrimEnd(':') -ErrorAction Stop).DiskNumber
        $sDisk = (Get-Partition -DriveLetter $sysDrive.TrimEnd(':') -ErrorAction Stop).DiskNumber
        $same = ($dDisk -eq $sDisk)
    }
    if ($same) {
        Write-Host ''
        Write-Host "Warning: $destFull is on the same disk as Windows ($sysDrive). If you reset Windows or replace this drive, this backup goes with it. Copy it to a USB drive, another disk or cloud storage afterwards." -ForegroundColor Yellow
    }
} catch { }

# Free space check.
try {
    $root = [System.IO.Path]::GetPathRoot($destFull)
    if ($root -and -not $root.StartsWith('\\')) {
        $free = [double]([System.IO.DriveInfo]::new($root).AvailableFreeSpace)
        $need = $selBytes * 1.1 + 50MB
        if ($Zip) { $need += $selBytes }
        if ($free -lt $need) {
            Write-Host ''
            Write-Host ('Not enough free space on {0}: about {1} needed, {2} free. Nothing was copied.' -f $root, (Format-Size $need), (Format-Size $free)) -ForegroundColor Red
            exit 1
        }
    }
} catch { }

New-Item -ItemType Directory -Path $backupDir -ErrorAction Stop | Out-Null
Write-Host ''
Write-Host "Exporting $($selected.Count) package(s) to $backupDir" -ForegroundColor Cyan

$hasPnputil = [bool](Get-Command pnputil -ErrorAction SilentlyContinue)
$rows = New-Object System.Collections.Generic.List[object]
$usedNames = @{}
$needDism = New-Object System.Collections.Generic.List[object]
foreach ($p in $selected) {
    $base = '{0}_{1}_{2}' -f (Get-SafeName $p.Class), (Get-SafeName $p.Provider), (Get-SafeName ([System.IO.Path]::GetFileNameWithoutExtension($(if ($p.OriginalInf) { $p.OriginalInf } else { $p.Package }))))
    $name = $base
    if ($usedNames.ContainsKey($name.ToLowerInvariant())) { $name = $base + '_' + [System.IO.Path]::GetFileNameWithoutExtension($p.Package) }
    $usedNames[$name.ToLowerInvariant()] = $true
    $target = Join-Path $backupDir $name
    New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null

    $status = ''
    if ($hasPnputil) {
        $eap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'   # pnputil text on stderr must not stop the script (PowerShell 5.1)
            $global:LASTEXITCODE = 0
            $null = & pnputil /export-driver $p.Package $target 2>&1
            if ($LASTEXITCODE -eq 0 -and @(Get-ChildItem -LiteralPath $target -Filter '*.inf' -File -Recurse -ErrorAction SilentlyContinue).Count -gt 0) { $status = 'Exported (pnputil)' }
        } catch { } finally { $ErrorActionPreference = $eap }
    }
    if (-not $status -and $p.StoreFolder -and (Test-Path -LiteralPath $p.StoreFolder)) {
        try {
            Get-ChildItem -LiteralPath $p.StoreFolder -Force -ErrorAction Stop | Copy-Item -Destination $target -Recurse -Force -ErrorAction Stop
            $status = 'Copied from driver store'
        } catch { }
    }
    if (-not $status) { $status = 'Failed'; $needDism.Add($p) }
    $color = if ($status -eq 'Failed') { 'Red' } else { 'Gray' }
    Write-Host ('  {0,-12} {1,-60} {2}' -f $p.Package, $name, $status) -ForegroundColor $color
    $rows.Add((ConvertTo-Row $p $name $status))
}

# Last resort for anything pnputil and the copy couldn't handle.
if ($needDism.Count -gt 0 -and (Get-Command Export-WindowsDriver -ErrorAction SilentlyContinue)) {
    $allDir = Join-Path $backupDir 'AllThirdPartyDrivers'
    try {
        New-Item -ItemType Directory -Path $allDir -ErrorAction Stop | Out-Null
        Export-WindowsDriver -Online -Destination $allDir -ErrorAction Stop | Out-Null
        foreach ($r in $rows) { if ($r.Status -eq 'Failed') { $r.Status = 'In AllThirdPartyDrivers (Export-WindowsDriver)'; $r.BackupFolder = 'AllThirdPartyDrivers' } }
        Write-Host "  Export-WindowsDriver saved every third-party driver to $allDir for the $($needDism.Count) package(s) that failed." -ForegroundColor Yellow
    } catch { Write-Host ('  Export-WindowsDriver also failed: ' + $_.Exception.Message) -ForegroundColor Red }
}

$rows | Export-Csv -LiteralPath (Join-Path $backupDir 'drivers.csv') -NoTypeInformation -Encoding UTF8
if ($CsvPath) { try { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop } catch { Write-Host ('Could not write ' + $CsvPath) -ForegroundColor Red } }

$restore = @"
How to put these drivers back
=============================
Made by Export-DriverBackup.ps1 on $(Get-Date -Format 'yyyy-MM-dd HH:mm') from $pcName.
Each subfolder is one driver package, named Class_Provider_OriginalInf.
drivers.csv lists what each one is for. Only use them on this PC or the same model.

1. After Windows is installed or reset, plug in the drive that holds this
   folder (or copy the folder to the PC, for example to C:\DriverBackup).

2. Install all of them at once: open Terminal as administrator
   (right-click Start > Terminal (Admin)) and run:
       pnputil /add-driver "$backupDir\*.inf" /subdirs /install
   If the drive letter changed, use the new one. Windows only installs a
   driver where it fits a device, so it is safe to add them all. Restart
   when it finishes.

3. Just one device: Device Manager > right-click the device > Update driver
   > Browse my computer for drivers > pick this folder (or one subfolder),
   tick "Include subfolders" > Next.

4. Windows setup can't see your drive: on the "Where do you want to install
   Windows?" screen choose "Load driver", browse to the SCSIAdapter_ or
   HDC_ subfolder here, pick the driver, and your drive appears.

5. From the recovery environment (Advanced options > Command Prompt), for an
   installed Windows that won't start because of a missing storage driver:
       dir C:\  and  dir D:\   (find which letter is Windows and which is this drive)
       dism /Image:C:\ /Add-Driver /Driver:"<this folder>" /Recurse
   To use a storage driver in the recovery session itself:  drvload "<path to .inf>"

6. Do the network driver (Net_ folders) first so Windows Update can fetch
   anything else. Vendor control panel apps (graphics, audio) are not part
   of a driver package: install them from the vendor or the Microsoft Store.
"@
$restore | Set-Content -LiteralPath (Join-Path $backupDir 'RESTORE.txt') -Encoding UTF8

$ok     = @($rows | Where-Object { $_.Status -ne 'Failed' })
$failed = @($rows | Where-Object { $_.Status -eq 'Failed' })
$outBytes = [double]0
foreach ($fi in @(Get-ChildItem -LiteralPath $backupDir -Recurse -File -Force -ErrorAction SilentlyContinue)) { $outBytes += $fi.Length }
$summaryLines = New-Object System.Collections.Generic.List[string]
$summaryLines.Add("Driver backup of $pcName, $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
$summaryLines.Add("Packages selected : $($rows.Count)")
$summaryLines.Add("Exported          : $($ok.Count)")
$summaryLines.Add("Failed            : $($failed.Count)")
$summaryLines.Add("Backup size       : $(Format-Size $outBytes)")
foreach ($g in ($rows | Group-Object Class | Sort-Object Name)) { $summaryLines.Add(('  {0,-14} {1}' -f $g.Name, $g.Count)) }
foreach ($r in $failed) { $summaryLines.Add("Failed: $($r.Package) ($($r.OriginalInf), $($r.Class))") }
$summaryLines | Set-Content -LiteralPath (Join-Path $backupDir 'summary.txt') -Encoding UTF8

if ($Zip) {
    $zipPath = "$backupDir.zip"
    if (Test-Path -LiteralPath $zipPath) { Write-Host "$zipPath already exists; not overwriting it." -ForegroundColor Yellow }
    else {
        try {
            Compress-Archive -Path (Join-Path $backupDir '*') -DestinationPath $zipPath -ErrorAction Stop
            Write-Host "Zipped to $zipPath" -ForegroundColor Green
        } catch { Write-Host ('Could not zip (the folder is still complete): ' + $_.Exception.Message) -ForegroundColor Yellow }
    }
}

Write-Host ''
$summaryLines | ForEach-Object { Write-Host $_ }
Write-Host ''
Write-Host 'Findings' -ForegroundColor Cyan
$i = 0
foreach ($f in $findings) { $i++; Write-Host ("  $i. $f") }
if ($failed.Count) { $i++; Write-Host ("  $i. $($failed.Count) package(s) could not be exported. They may be in use by a protected driver; Windows Update or the vendor's site can supply them after a reinstall.") -ForegroundColor Yellow }
$i++; Write-Host ("  $i. Next step: keep this folder off the Windows drive (USB drive, another disk or cloud storage). RESTORE.txt inside it explains how to put the drivers back.")
Write-Host ''
Write-Host "Done. Backup folder: $backupDir" -ForegroundColor Green
Write-Host 'Installed drivers were not changed. The backup holds driver and device names and your PC name, nothing else.' -ForegroundColor DarkGray
