<#
.SYNOPSIS
    Get-HiddenSpaceReport.ps1 - Find the space on your system drive that
    File Explorer doesn't show you: the hibernation and page files, System
    Restore, old Windows installs, the component store, the search index,
    WSL and Docker virtual disks, iPhone backups, Outlook's mail cache and
    developer and AI model caches. Says how to shrink each one. Read-only.

.DESCRIPTION
    "My C: drive is full but I can't see what's using it" usually comes down
    to a handful of hidden places. This script measures them and explains
    each one in plain English, with the safe way to get the space back.

    Checks:
      System files     hiberfil.sys (and whether hibernation and Fast
                       Startup are on), pagefile.sys with how much of it
                       has been used since boot, swapfile.sys
      System Restore   Space used and allowed for restore points (admin)
      Upgrade leftovers Windows.old, $Windows.~BT, $Windows.~WS, ESD and
                       other folders a Windows upgrade or reset leaves
      Windows folders  Component store (WinSxS, with -AnalyzeComponentStore
                       as admin), Installer cache, driver store, search
                       index, LiveKernelReports dumps, Windows logs,
                       reserved storage state (admin)
      Recycle Bin      Your Recycle Bin on every fixed drive
      Virtual disks    WSL distros, Docker Desktop, Hyper-V, VirtualBox,
                       VMware and Android emulator disks (these grow but
                       never shrink on their own)
      Phone backups    iPhone and iPad backups from iTunes or Apple Devices
      Mail and chat    Outlook .ost mail caches, Teams caches
      Dev and AI       npm, pip, Yarn, pnpm, NuGet, Gradle, Maven, Cargo, Go,
                       conda, Hugging Face, Ollama and LM Studio caches

    Ends with Findings: each place worth shrinking, how much it uses and
    the exact setting or command to shrink it. Temp folders, browser caches,
    crash dumps, Delivery Optimization and the Windows Update cache are
    left to Clear-TempAndCache.ps1.

    Safety level : READ-ONLY. Only reads file sizes, registry values and
                   WMI. Deletes nothing, changes no settings, makes no
                   network calls. The fixes are printed for you to run
                   yourself. Writes a file only if you pass -CsvPath.
    Admin        : Optional. Without it, System Restore, reserved storage,
                   the component store and a few Windows folders show as
                   "Admin needed" or partly measured.

.PARAMETER Drive
    Drive to check for system files, restore points and upgrade leftovers.
    Default: the Windows drive (usually C:).

.PARAMETER MinMB
    Hide rows smaller than this many MB in the table (default 100).

.PARAMETER All
    Show every row, including small ones and places not found on this PC.

.PARAMETER AnalyzeComponentStore
    As admin, also run "DISM /AnalyzeComponentStore" (read-only, takes a
    minute or two) to see the real size of WinSxS and whether a cleanup
    would help.

.PARAMETER CsvPath
    Export every row (group, item, path, size, files, status, note and fix)
    to this CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-HiddenSpaceReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-HiddenSpaceReport.ps1 -AnalyzeComponentStore
    (run from an admin PowerShell)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-HiddenSpaceReport.ps1 -All -CsvPath "$env:USERPROFILE\Desktop\hidden-space.csv"
#>
[CmdletBinding()]
param(
    [string]$Drive = $env:SystemDrive,
    [ValidateRange(0, 1000000)][int]$MinMB = 100,
    [switch]$All,
    [switch]$AnalyzeComponentStore,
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

function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $p.$Name
    } catch { return $null }
}

# Walks a folder without following junctions or symlinks and without
# counting OneDrive cloud-only placeholders. Notes when parts can't be read.
function Measure-Folder {
    param([string]$Path)
    $r = [pscustomobject]@{ Exists = $false; Bytes = [double]0; Files = 0; Denied = $false; Newest = $null; Oldest = $null }
    if (-not $Path) { return $r }
    try { if (-not (Test-Path -LiteralPath $Path -PathType Container -ErrorAction Stop)) { return $r } } catch { $r.Exists = $true; $r.Denied = $true; return $r }
    $r.Exists = $true
    $stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
    $stack.Push((New-Object System.IO.DirectoryInfo $Path))
    $reparse = [int][System.IO.FileAttributes]::ReparsePoint
    $offline = [int][System.IO.FileAttributes]::Offline -bor 0x400000 -bor 0x40000   # Offline, RecallOnDataAccess, RecallOnOpen
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        try { $entries = $d.GetFileSystemInfos() } catch { $r.Denied = $true; continue }
        foreach ($e in $entries) {
            $attr = [int]$e.Attributes
            if ($e -is [System.IO.DirectoryInfo]) {
                if (($attr -band $reparse) -eq 0) { $stack.Push($e) }
            } elseif (($attr -band $offline) -eq 0) {
                $r.Bytes += $e.Length; $r.Files++
                if (-not $r.Newest -or $e.LastWriteTime -gt $r.Newest) { $r.Newest = $e.LastWriteTime }
                if (-not $r.Oldest -or $e.LastWriteTime -lt $r.Oldest) { $r.Oldest = $e.LastWriteTime }
            }
        }
    }
    return $r
}

function ConvertFrom-SizeText {
    param([string]$Text)
    if ($Text -match '([\d.,]+)\s*(TB|GB|MB|KB|bytes)') {
        $n = [double]($Matches[1] -replace ',', '')
        switch ($Matches[2]) { 'TB' { return $n * 1TB } 'GB' { return $n * 1GB } 'MB' { return $n * 1MB } 'KB' { return $n * 1KB } default { return $n } }
    }
    return $null
}

$rows = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]

function Add-Row {
    param([string]$Group, [string]$Item, [string]$Path, $Bytes, [int]$Files = 0, [string]$Status = 'OK', [string]$Note = '', [string]$Fix = '')
    $b = $null; if ($null -ne $Bytes) { $b = [double]$Bytes }
    $rows.Add([pscustomobject]@{ Group = $Group; Item = $Item; Path = $Path; Bytes = $b; Files = $Files; Status = $Status; Note = $Note; Fix = $Fix })
}

function Add-FolderRow {
    param([string]$Group, [string]$Item, [string[]]$Paths, [string]$Note = '', [string]$Fix = '', [switch]$AdminToRead)
    $total = [double]0; $files = 0; $found = @(); $denied = $false
    foreach ($p in $Paths) {
        if (-not $p) { continue }
        $m = Measure-Folder $p
        if ($m.Exists) { $found += $p; $total += $m.Bytes; $files += $m.Files; if ($m.Denied) { $denied = $true } }
    }
    if (-not $found) { Add-Row $Group $Item (($Paths | Where-Object { $_ }) -join '; ') 0 0 'Not found' $Note $Fix; return $null }
    $status = 'OK'
    if ($denied) { if ($AdminToRead -and -not $isAdmin) { $status = 'Partial (admin needed)' } else { $status = 'Partial' } }
    Add-Row $Group $Item ($found -join '; ') $total $files $status $Note $Fix
    return $rows[$rows.Count - 1]
}

function Add-Finding { param([string]$Text, [string]$Fix) $findings.Add([pscustomobject]@{ Text = $Text; Fix = $Fix }) }

$isAdmin = Test-IsAdmin
if (-not $Drive) { $Drive = 'C:' }
if ($Drive -match '^[A-Za-z]:?\\?$') { $letter = $Drive.Substring(0, 1).ToUpper(); $root = $letter + ':\'; $driveId = $letter + ':' }
else { $root = $Drive; $driveId = $Drive }   # a folder path (used by the self-test)
$sysRoot = $env:SystemRoot; if (-not $sysRoot) { $sysRoot = Join-Path $root 'Windows' }
$progData = $env:ProgramData; if (-not $progData) { $progData = Join-Path $root 'ProgramData' }
$local = $env:LOCALAPPDATA; $roaming = $env:APPDATA; $userHome = $env:USERPROFILE

Write-Host ''
Write-Host "Hidden space report for $driveId (read-only, nothing is changed)" -ForegroundColor Cyan
if (-not $isAdmin) { Write-Host '[i] Not admin: System Restore, reserved storage and some Windows folders will be skipped or partly measured.' -ForegroundColor DarkGray }

$disk = $null
try { $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$driveId'" -ErrorAction Stop | Select-Object -First 1 } catch { }
if ($disk -and $disk.Size) {
    $usedPct = 100 * ($disk.Size - $disk.FreeSpace) / $disk.Size
    Write-Host ('{0} {1} total, {2} free ({3:N0}% used)' -f $driveId, (Format-Size $disk.Size), (Format-Size $disk.FreeSpace), $usedPct)
    if ($disk.FreeSpace / $disk.Size -lt 0.10) { Add-Finding ('{0} has only {1} free ({2:N0}%). Windows updates need roughly 10-20 GB free and the PC slows down when the drive is nearly full.' -f $driveId, (Format-Size $disk.FreeSpace), (100 * $disk.FreeSpace / $disk.Size)) 'Start with the biggest rows below.' }
}
Write-Host 'Measuring folders. This can take a minute on a big drive...' -ForegroundColor DarkGray

# ---------- System files ----------
$rootFiles = @{}
try { foreach ($f in (New-Object System.IO.DirectoryInfo $root).GetFiles('*.sys')) { $rootFiles[$f.Name.ToLower()] = $f } } catch { }

$hibEnabled = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled'
$hibType = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HiberFileType'
$fastStartup = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled'
$hib = $rootFiles['hiberfil.sys']
$hibNote = 'Saves memory to disk for Hibernate and Fast Startup.'
if ($hibEnabled -eq 0) { $hibNote += ' Hibernation is turned off.' }
if ($fastStartup -eq 1) { $hibNote += ' Fast Startup is on.' } elseif ($fastStartup -eq 0) { $hibNote += ' Fast Startup is off.' }
if ($hibType -eq 1) { $hibNote += ' Size type: reduced.' } elseif ($hibType -eq 2) { $hibNote += ' Size type: full.' }
$hibFix = 'As admin: powercfg /h /type reduced (keeps Fast Startup, about half the size) or powercfg /h off (no Hibernate or Fast Startup)'
if ($hib) {
    Add-Row 'System files' 'Hibernation file (hiberfil.sys)' $hib.FullName $hib.Length 1 'OK' $hibNote $hibFix
    if ($hib.Length -ge 4GB -and $hibType -ne 1) { Add-Finding ('The hibernation file uses {0}.' -f (Format-Size $hib.Length)) ('If you never use Hibernate: ' + $hibFix + '.') }
} else { Add-Row 'System files' 'Hibernation file (hiberfil.sys)' (Join-Path $root 'hiberfil.sys') 0 0 'Not found' 'Hibernation is off.' '' }

$pf = $rootFiles['pagefile.sys']
$pfUse = $null; $autoPf = $null
try { $pfUse = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop) } catch { }
try { $autoPf = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).AutomaticManagedPagefile } catch { }
if ($pf) {
    $peakMB = $null
    $u = $pfUse | Where-Object { $_.Name -and $_.Name -like "$driveId*" } | Select-Object -First 1
    if ($u) { $peakMB = [double]$u.PeakUsage }
    $note = 'Extra memory on disk. Leave it on.'
    if ($null -ne $peakMB) { $note += (' Most used since boot: {0}.' -f (Format-Size ($peakMB * 1MB))) }
    if ($autoPf -eq $true) { $note += ' Size managed by Windows.' } elseif ($autoPf -eq $false) { $note += ' Size set by hand.' }
    $pfFix = 'Settings > System > About > Advanced system settings > Performance Settings > Advanced > Virtual memory > Change: pick "System managed size". Don''t turn it off.'
    Add-Row 'System files' 'Page file (pagefile.sys)' $pf.FullName $pf.Length 1 'OK' $note $pfFix
    if ($autoPf -eq $false -and $pf.Length -ge 16GB -and $null -ne $peakMB -and ($peakMB * 1MB * 3) -lt $pf.Length) {
        Add-Finding ('The page file is set by hand to {0}, but no more than {1} of it has been used since boot.' -f (Format-Size $pf.Length), (Format-Size ($peakMB * 1MB))) $pfFix
    }
}
$sw = $rootFiles['swapfile.sys']
if ($sw) { Add-Row 'System files' 'Swap file (swapfile.sys)' $sw.FullName $sw.Length 1 'OK' 'Used by Store apps. Windows manages it; leave it alone.' '' }

# ---------- System Restore ----------
$srFix = 'Control Panel > System > System protection > Configure > lower "Max Usage", or "Delete" old restore points. As admin: vssadmin resize shadowstorage /for=' + $driveId + ' /on=' + $driveId + ' /maxsize=5%'
if ($isAdmin) {
    try {
        $vol = Get-CimInstance -ClassName Win32_Volume -Filter "DriveLetter='$driveId'" -ErrorAction Stop | Select-Object -First 1
        $guid = $null; if ($vol -and $vol.DeviceID -match '\{[0-9A-Fa-f-]+\}') { $guid = $Matches[0] }
        $ss = @(Get-CimInstance -ClassName Win32_ShadowStorage -ErrorAction Stop | Where-Object { $guid -and ("$($_.Volume)" -like "*$guid*") })
        $copies = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $vol -and $_.VolumeName -eq $vol.DeviceID })
        if ($ss) {
            $used = [double](($ss | Measure-Object -Property UsedSpace -Sum).Sum)
            $max = [double](($ss | Measure-Object -Property MaxSpace -Sum).Sum)
            $maxText = Format-Size $max
            if ($disk -and $disk.Size -and $max -ge $disk.Size) { $maxText = 'no limit' }
            Add-Row 'System Restore' 'Restore points and shadow copies' 'System Volume Information' $used $copies.Count 'OK' ('{0} restore point(s) or shadow copies. Allowed to grow to {1}.' -f $copies.Count, $maxText) $srFix
            if ($used -ge 10GB -or ($disk -and $disk.Size -and $max -ge 0.15 * $disk.Size)) {
                Add-Finding ('System Restore uses {0} and may grow to {1}.' -f (Format-Size $used), $maxText) $srFix
            }
        } else { Add-Row 'System Restore' 'Restore points and shadow copies' 'System Volume Information' 0 0 'OK' 'System protection is off or has no restore points on this drive.' '' }
    } catch { Add-Row 'System Restore' 'Restore points and shadow copies' 'System Volume Information' $null 0 'Could not read' '' $srFix }
} else { Add-Row 'System Restore' 'Restore points and shadow copies' 'System Volume Information' $null 0 'Admin needed' 'Run as admin to measure.' $srFix }

# ---------- Upgrade leftovers ----------
$upFix = 'Settings > System > Storage > Temporary files: tick "Previous Windows installation(s)" and "Windows upgrade log files". Or Disk Cleanup > Clean up system files.'
$up = Add-FolderRow 'Upgrade leftovers' 'Previous Windows install (Windows.old)' @((Join-Path $root 'Windows.old')) 'Lets you roll back a recent upgrade. Windows removes it after about 10 days.' $upFix -AdminToRead
if ($up -and $up.Bytes -ge 1GB) { Add-Finding ('Windows.old uses {0}. Once you''re happy with the current Windows version you don''t need it (you lose the option to go back).' -f (Format-Size $up.Bytes)) $upFix }
$tmpPaths = @('$Windows.~BT', '$Windows.~WS', '$WINDOWS.~Q', '$GetCurrent', '$SysReset', 'ESD') | ForEach-Object { Join-Path $root $_ }
$up2 = Add-FolderRow 'Upgrade leftovers' 'Upgrade and reset temp folders ($Windows.~BT, ~WS, ESD...)' $tmpPaths 'Setup files from a Windows upgrade, reset or Media Creation Tool.' $upFix -AdminToRead
if ($up2 -and $up2.Bytes -ge 1GB) { Add-Finding ('Windows upgrade and reset temp folders use {0}.' -f (Format-Size $up2.Bytes)) $upFix }

# ---------- Windows folders ----------
$csFix = 'As admin: Dism /Online /Cleanup-Image /StartComponentCleanup'
if ($AnalyzeComponentStore -and $isAdmin) {
    Write-Host 'Running DISM /AnalyzeComponentStore (read-only)...' -ForegroundColor DarkGray
    $out = & dism.exe /English /Online /Cleanup-Image /AnalyzeComponentStore 2>&1 | Out-String
    $actual = $null; $backups = $null; $cache = $null; $recommend = $null; $reclaim = $null
    foreach ($line in ($out -split "\r?\n")) {
        if ($line -match 'Actual Size of Component Store\s*:\s*(.+)$') { $actual = ConvertFrom-SizeText $Matches[1] }
        elseif ($line -match 'Backups and Disabled Features\s*:\s*(.+)$') { $backups = ConvertFrom-SizeText $Matches[1] }
        elseif ($line -match 'Cache and Temporary Data\s*:\s*(.+)$') { $cache = ConvertFrom-SizeText $Matches[1] }
        elseif ($line -match 'Number of Reclaimable Packages\s*:\s*(\d+)') { $reclaim = [int]$Matches[1] }
        elseif ($line -match 'Component Store Cleanup Recommended\s*:\s*(\w+)') { $recommend = $Matches[1] }
    }
    if ($null -ne $actual) {
        Add-Row 'Windows folders' 'Component store (WinSxS)' (Join-Path $sysRoot 'WinSxS') $actual 0 'OK' ('Real size (Explorer over-counts it). Backups and disabled features: {0}; cache: {1}; reclaimable packages: {2}; cleanup recommended: {3}.' -f (Format-Size ([double]$backups)), (Format-Size ([double]$cache)), $reclaim, $recommend) $csFix
        if ($recommend -eq 'Yes') { Add-Finding ('Windows says a component store cleanup would help ({0} reclaimable package(s)).' -f $reclaim) $csFix }
    } else { Add-Row 'Windows folders' 'Component store (WinSxS)' (Join-Path $sysRoot 'WinSxS') $null 0 'Could not read' 'DISM did not report a size.' $csFix }
} else {
    $st = 'Not measured'; if (-not $isAdmin) { $st = 'Admin needed' }
    Add-Row 'Windows folders' 'Component store (WinSxS)' (Join-Path $sysRoot 'WinSxS') $null 0 $st 'Run as admin with -AnalyzeComponentStore to see its real size. Never delete files from it by hand.' $csFix
}

$inst = Add-FolderRow 'Windows folders' 'Windows Installer cache' @((Join-Path $sysRoot 'Installer')) 'Copies of installers needed to repair, update or uninstall apps.' 'Never delete files here by hand; uninstall apps you no longer use instead.'
if ($inst -and $inst.Bytes -ge 10GB) { Add-Finding ('The Windows Installer cache uses {0}. Deleting from it breaks updates and uninstalls.' -f (Format-Size $inst.Bytes)) 'Uninstall apps you no longer use (Settings > Apps > Installed apps); old Office and Visual Studio versions are the usual culprits.' }
[void](Add-FolderRow 'Windows folders' 'Driver store' @((Join-Path $sysRoot 'System32\DriverStore\FileRepository')) 'Every driver ever installed, including old versions. Shares some space with Windows through hard links.' 'Run Get-DriverReport.ps1 to see old driver packages a newer one replaced.')
$idxFix = 'Settings > Privacy & security > Searching Windows > Advanced indexing options: remove big folders you never search, then Advanced > Rebuild.'
$idx = Add-FolderRow 'Windows folders' 'Windows Search index' @((Join-Path $progData 'Microsoft\Search\Data')) 'Lets Start and Explorer search find files fast.' $idxFix -AdminToRead
if ($idx -and $idx.Bytes -ge 2GB) { Add-Finding ('The search index uses {0}, which is large; it often grows from indexing mail or big code and media folders.' -f (Format-Size $idx.Bytes)) $idxFix }
$lkrPath = Join-Path $sysRoot 'LiveKernelReports'
$lkrFix = 'Look at Get-CrashHistory.ps1 first, then as admin delete the .dmp files in ' + $lkrPath + '.'
$lkr = Add-FolderRow 'Windows folders' 'Live kernel reports (hang and driver dumps)' @($lkrPath) 'Memory dumps Windows saves after a driver or graphics hang.' $lkrFix -AdminToRead
if ($lkr -and $lkr.Bytes -ge 500MB) { Add-Finding ('Live kernel reports use {0}. These dumps are only useful for troubleshooting a past hang.' -f (Format-Size $lkr.Bytes)) $lkrFix }
$logFix = 'As admin, delete old .log and .cab files in ' + (Join-Path $sysRoot 'Logs\CBS') + ' (the newest CBS.log is in use and will be skipped).'
$logs = Add-FolderRow 'Windows folders' 'Windows logs (CBS, DISM, setup)' @((Join-Path $sysRoot 'Logs')) 'Logs from updates and repairs.' $logFix -AdminToRead
if ($logs -and $logs.Bytes -ge 1GB) { Add-Finding ('Windows logs use {0}; a runaway CBS log is the usual cause.' -f (Format-Size $logs.Bytes)) $logFix }

if ($isAdmin -and (Get-Command -Name Get-WindowsReservedStorageState -ErrorAction SilentlyContinue)) {
    $rs = $null; try { $rs = (Get-WindowsReservedStorageState -ErrorAction Stop).ReservedStorageState } catch { }
    if ($rs) { Add-Row 'Windows folders' 'Reserved storage' '(hidden)' $null 0 'OK' "State: $rs. Space Windows keeps for updates, usually about 7 GB. Worth keeping on." 'Leave on. To turn off as admin: DISM /Online /Set-ReservedStorageState /State:Disabled' }
}

# ---------- Recycle Bin ----------
$sid = $null; try { $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
if ($sid) {
    $fixed = @(); try { $fixed = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object DeviceID) } catch { $fixed = @($driveId) }
    foreach ($d in $fixed) {
        $rbPath = $d + '\$Recycle.Bin\' + $sid
        $rb = Add-FolderRow 'Recycle Bin' ('Recycle Bin on ' + $d) @($rbPath) 'Deleted files still taking up space.' ('Empty the Recycle Bin, or in PowerShell: Clear-RecycleBin -DriveLetter ' + $d.Substring(0, 1))
        if ($rb -and $rb.Bytes -ge 1GB) { Add-Finding ('Your Recycle Bin on {0} holds {1}.' -f $d, (Format-Size $rb.Bytes)) 'Empty it, or turn on Storage Sense (Settings > System > Storage) to empty it automatically.' }
    }
}

# ---------- Virtual disks ----------
$vdisks = New-Object System.Collections.Generic.List[object]
function Add-Vdisk { param([string]$Kind, [string]$Name, [string]$Path) if ($Path -and -not ($vdisks | Where-Object { $_.Path -eq $Path })) { $vdisks.Add([pscustomobject]@{ Kind = $Kind; Name = $Name; Path = $Path }) } }
# WSL distros registered for this user
try {
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction Stop)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if ($p -and $p.BasePath) {
            $bp = ($p.BasePath -replace '^\\\\\?\\', '')
            $vhd = Join-Path $bp 'ext4.vhdx'
            if (Test-Path -LiteralPath $vhd) { Add-Vdisk 'WSL' $p.DistributionName $vhd }
        }
    }
} catch { }
if ($local) {
    foreach ($base in @((Join-Path $local 'Packages'), (Join-Path $local 'wsl'))) {
        if (Test-Path -LiteralPath $base) {
            foreach ($d in @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue)) {
                foreach ($cand in @((Join-Path $d.FullName 'LocalState\ext4.vhdx'), (Join-Path $d.FullName 'ext4.vhdx'))) {
                    if (Test-Path -LiteralPath $cand) { Add-Vdisk 'WSL' $d.Name ((Resolve-Path -LiteralPath $cand).ProviderPath) }
                }
            }
        }
    }
}
$vmFolders = @(
    @{ Kind = 'Docker Desktop'; Path = $(if ($local) { Join-Path $local 'Docker\wsl' }) },
    @{ Kind = 'Hyper-V'; Path = $(if ($env:PUBLIC) { Join-Path $env:PUBLIC 'Documents\Hyper-V\Virtual hard disks' }) },
    @{ Kind = 'Hyper-V'; Path = (Join-Path $progData 'Microsoft\Windows\Virtual Hard Disks') },
    @{ Kind = 'VirtualBox'; Path = $(if ($userHome) { Join-Path $userHome 'VirtualBox VMs' }) },
    @{ Kind = 'VMware'; Path = $(if ($userHome) { Join-Path $userHome 'Documents\Virtual Machines' }) },
    @{ Kind = 'Android emulator'; Path = $(if ($userHome) { Join-Path $userHome '.android\avd' }) }
)
foreach ($vf in $vmFolders) {
    if ($vf.Path -and (Test-Path -LiteralPath $vf.Path)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $vf.Path -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(vhdx?|vdi|vmdk|avhdx|qcow2|img)$' })) {
            Add-Vdisk $vf.Kind $f.Directory.Name $f.FullName
        }
    }
}
$vdFix = @{
    'WSL'              = 'wsl --shutdown, then wsl --manage <distro> --set-sparse true (newer WSL) so it gives space back on its own; or as admin with Hyper-V: Optimize-VHD -Path <file> -Mode Full. Delete distros you no longer use with wsl --unregister <distro> (this erases it).'
    'Docker Desktop'   = 'docker system prune (removes stopped containers, unused networks and dangling images), then Docker Desktop > Troubleshoot > Clean / Purge data if it is still big.'
    'Hyper-V'          = 'Shut down the VM, then as admin: Optimize-VHD -Path <file> -Mode Full. Delete VMs and checkpoints you no longer need in Hyper-V Manager.'
    'VirtualBox'       = 'Delete VMs you no longer need in VirtualBox (Remove > Delete all files). To shrink one, zero free space inside the guest, then VBoxManage modifymedium disk <file> --compact.'
    'VMware'           = 'Delete VMs you no longer need; to shrink one, VM > Manage > Clean Up Disks or Settings > Hard Disk > Compact.'
    'Android emulator' = 'Android Studio > Device Manager: delete emulators you no longer use or Wipe Data.'
}
foreach ($v in $vdisks) {
    $len = [double]0; try { $len = (Get-Item -LiteralPath $v.Path -Force -ErrorAction Stop).Length } catch { }
    Add-Row 'Virtual disks' ('{0}: {1}' -f $v.Kind, $v.Name) $v.Path $len 1 'OK' 'Virtual disks grow as you add files but don''t shrink when you delete them.' $vdFix[$v.Kind]
    if ($len -ge 10GB) { Add-Finding ('{0} disk "{1}" is {2}. It may hold much less than that after deletes.' -f $v.Kind, $v.Name, (Format-Size $len)) $vdFix[$v.Kind] }
}

# ---------- Phone backups ----------
$pbPaths = @()
if ($roaming) { $pbPaths += (Join-Path $roaming 'Apple Computer\MobileSync\Backup') }
if ($userHome) { $pbPaths += (Join-Path $userHome 'Apple\MobileSync\Backup') }
$pbFix = 'Apple Devices app > your device > Manage Backups (or iTunes > Edit > Preferences > Devices): delete backups of old phones. Keep the newest backup of the phone you use.'
foreach ($p in $pbPaths) {
    if (Test-Path -LiteralPath $p) {
        foreach ($b in @(Get-ChildItem -LiteralPath $p -Directory -ErrorAction SilentlyContinue)) {
            $m = Measure-Folder $b.FullName
            $age = ''; if ($m.Newest) { $age = ' Last updated {0:yyyy-MM-dd}.' -f $m.Newest }
            Add-Row 'Phone backups' ('iPhone/iPad backup ' + $b.Name.Substring(0, [Math]::Min(8, $b.Name.Length)) + '...') $b.FullName $m.Bytes $m.Files 'OK' ('A full device backup.' + $age) $pbFix
            if ($m.Bytes -ge 2GB -and $m.Newest -and $m.Newest -lt (Get-Date).AddDays(-180)) { Add-Finding ('An iPhone/iPad backup of {0} hasn''t been updated since {1:yyyy-MM-dd}; it may be from an old device.' -f (Format-Size $m.Bytes), $m.Newest) $pbFix }
        }
    }
}

# ---------- Mail and chat ----------
if ($local) {
    $ostDir = Join-Path $local 'Microsoft\Outlook'
    $ostFix = 'Outlook > File > Account Settings > Account Settings > your account > Change: move the "Download email for the past" slider to 3-12 months. New Outlook doesn''t use .ost files; remove leftovers only after you stop using classic Outlook.'
    $n = 0
    foreach ($o in @(Get-ChildItem -LiteralPath $ostDir -Filter '*.ost' -File -ErrorAction SilentlyContinue)) {
        $n++
        $label = 'Outlook mail cache #' + $n   # .ost file names are usually the email address, so the name isn't printed
        Add-Row 'Mail and chat' $label $ostDir $o.Length 1 'OK' ('Offline copy of a mailbox. Last used {0:yyyy-MM-dd}.' -f $o.LastWriteTime) $ostFix
        if ($o.Length -ge 10GB) { Add-Finding ('{0} is {1}.' -f $label, (Format-Size $o.Length)) $ostFix }
        elseif ($o.LastWriteTime -lt (Get-Date).AddDays(-180) -and $o.Length -ge 1GB) { Add-Finding ('{0} ({1}) hasn''t been used since {2:yyyy-MM-dd}; it may belong to an account you removed.' -f $label, (Format-Size $o.Length), $o.LastWriteTime) ('If that account is gone from Outlook, close Outlook and delete that .ost file in ' + $ostDir + '. Outlook rebuilds it if the account is still there.') }
    }
    $teams = @((Join-Path $local 'Packages\MSTeams_8wekyb3d8bbwe\LocalCache'))
    if ($roaming) { $teams += (Join-Path $roaming 'Microsoft\Teams') }
    [void](Add-FolderRow 'Mail and chat' 'Microsoft Teams cache' $teams 'Teams downloads, images and app data.' 'Settings > Apps > Installed apps > Microsoft Teams > Advanced options > Reset (signs you out). The classic Teams folder can go if you only use new Teams.')
}

# ---------- Developer and AI caches ----------
$dev = @(
    @{ Item = 'npm cache';           Base = $local;    Rel = @('npm-cache');                               Fix = 'npm cache clean --force' },
    @{ Item = 'pip cache';           Base = $local;    Rel = @('pip\Cache');                               Fix = 'pip cache purge' },
    @{ Item = 'Yarn cache';          Base = $local;    Rel = @('Yarn\Cache');                              Fix = 'yarn cache clean' },
    @{ Item = 'pnpm store';          Base = $local;    Rel = @('pnpm\store');                              Fix = 'pnpm store prune' },
    @{ Item = 'Go build cache';      Base = $local;    Rel = @('go-build');                                Fix = 'go clean -cache' },
    @{ Item = 'NuGet packages';      Base = $userHome; Rel = @('.nuget\packages');                         Fix = 'dotnet nuget locals all --clear' },
    @{ Item = 'Gradle caches';       Base = $userHome; Rel = @('.gradle\caches');                          Fix = 'Close IDEs, then delete the folder; Gradle downloads what it needs again.' },
    @{ Item = 'Maven repository';    Base = $userHome; Rel = @('.m2\repository');                          Fix = 'Delete the folder when not building; Maven downloads what it needs again.' },
    @{ Item = 'Cargo registry';      Base = $userHome; Rel = @('.cargo\registry');                         Fix = 'cargo install cargo-cache, then cargo cache --autoclean' },
    @{ Item = 'conda packages';      Base = $userHome; Rel = @('anaconda3\pkgs', 'miniconda3\pkgs');       Fix = 'conda clean --all' },
    @{ Item = 'Hugging Face models'; Base = $userHome; Rel = @('.cache\huggingface');                      Fix = 'huggingface-cli delete-cache (pick models to remove)' },
    @{ Item = 'Ollama models';       Base = $userHome; Rel = @('.ollama\models');                          Fix = 'ollama list, then ollama rm <model> for ones you don''t use' },
    @{ Item = 'LM Studio models';    Base = $userHome; Rel = @('.lmstudio\models', '.cache\lm-studio\models'); Fix = 'LM Studio > My Models: delete models you don''t use' }
)
foreach ($c in $dev) {
    if (-not $c.Base) { continue }
    $paths = @($c.Rel | ForEach-Object { Join-Path $c.Base $_ })
    $r = Add-FolderRow 'Dev and AI' $c.Item $paths 'Downloaded packages or models; safe to clear, they come back when needed.' $c.Fix
    if ($r -and $r.Bytes -ge 2GB) { Add-Finding ('Space used by {0}: {1}.' -f $c.Item, (Format-Size $r.Bytes)) $c.Fix }
}

# ---------- Report ----------
$min = [double]$MinMB * 1MB
$show = @($rows | Where-Object { $All -or (($_.Status -ne 'Not found') -and ($null -eq $_.Bytes -or $_.Bytes -ge $min)) })
$measured = [double](($rows | Where-Object { $null -ne $_.Bytes } | Measure-Object -Property Bytes -Sum).Sum)

foreach ($g in ($show | Group-Object Group)) {
    Write-Section $g.Name
    $g.Group | Sort-Object @{ E = { if ($null -eq $_.Bytes) { -1 } else { $_.Bytes } } } -Descending |
        Format-Table @{ N = 'Item'; E = { $_.Item } },
            @{ N = 'Size'; E = { if ($null -eq $_.Bytes) { '-' } else { Format-Size $_.Bytes } }; A = 'Right' },
            @{ N = 'Status'; E = { $_.Status } },
            @{ N = 'Note'; E = { $_.Note } } -AutoSize -Wrap | Out-String -Width 200 | Write-Host
}

Write-Host ''
Write-Host ('Total measured in these places: {0}' -f (Format-Size $measured)) -ForegroundColor Green
$hidden = @($rows | Where-Object { $_.Status -ne 'Not found' -and $null -ne $_.Bytes -and $_.Bytes -lt $min }).Count
if ($hidden -gt 0 -and -not $All) { Write-Host "($hidden smaller item(s) hidden; use -All to show them.)" -ForegroundColor DarkGray }

Write-Section 'Findings'
if ($findings.Count -eq 0) { Write-Host 'Nothing big stood out in the hidden places this script checks. For a full folder-by-folder view, try Survey-Drive.ps1.' -ForegroundColor Green }
else {
    $i = 0
    foreach ($f in $findings) {
        $i++
        Write-Host ("$i. " + $f.Text)
        if ($f.Fix) { Write-Host ('   Fix: ' + $f.Fix) -ForegroundColor DarkCyan }
    }
}
Write-Host ''
Write-Host 'Nothing was changed. Temp files, browser caches and the Windows Update cache are covered by Clear-TempAndCache.ps1.' -ForegroundColor DarkGray

if ($CsvPath) {
    try {
        $rows | Select-Object Group, Item, Path, @{ N = 'SizeMB'; E = { if ($null -eq $_.Bytes) { $null } else { [Math]::Round($_.Bytes / 1MB, 1) } } }, Files, Status, Note, Fix |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}
