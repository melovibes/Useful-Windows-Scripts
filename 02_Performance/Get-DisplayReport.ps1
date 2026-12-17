<#
.SYNOPSIS
    Get-DisplayReport.ps1 - Answers "Is my screen and graphics card set up
    right?" Shows every monitor's resolution and refresh rate next to the
    best it supports, the cable type, scaling, your graphics cards and
    their drivers, and the Windows graphics and gaming settings that cost
    speed, then says what to fix. Read-only.

.DESCRIPTION
    A common, invisible slowdown: a 144 Hz monitor left at 60 Hz after a
    driver update or a new cable, a screen running below its native
    resolution (blurry text), or a PC on "Microsoft Basic Display Adapter"
    because the graphics driver never installed. This report shows each
    of those on one screen.

    Checks:
      Displays       Each active monitor: name, size, cable (HDMI,
                     DisplayPort, built-in ...), current resolution,
                     refresh rate and colour depth, the highest resolution
                     and refresh rate it offers, and Windows scaling
      Graphics       Each graphics card: dedicated memory, driver version
                     and date, and any Device Manager error
      Settings       Hardware-accelerated GPU scheduling, Game Mode,
                     background recording ("Record what happened"),
                     variable refresh rate and windowed-game optimisations,
                     Auto HDR, transparency and visual effects
      Per-app GPU    Apps you set to "Power saving" or "High performance"
                     in Settings > System > Display > Graphics, flagging
                     entries whose app no longer exists

    Ends with Findings: each problem in plain English with the fix to try.
    Driver ages for all devices are covered by Get-DriverReport.ps1.

    Safety level : READ-ONLY. Reads display modes through Windows' own
                   display API, WMI and the registry. Changes no setting
                   and makes no network calls. Writes a file only with
                   -CsvPath. -OpenSettings only opens the Settings app.
    Admin        : Not needed.

.PARAMETER All
    List every resolution and refresh rate each monitor supports.

.PARAMETER CsvPath
    Export displays, graphics cards, settings and findings to this CSV.
    Your user folder is written as %USERPROFILE%.

.PARAMETER DriverAgeDays
    Flag graphics drivers older than this many days, 90 to 3650
    (default 730).

.PARAMETER OpenSettings
    Open Settings > System > Display > Advanced display after the report.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-DisplayReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-DisplayReport.ps1 -All -CsvPath "$env:USERPROFILE\Desktop\display.csv"

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-DisplayReport.ps1 -OpenSettings
#>
[CmdletBinding()]
param(
    [switch]$All,
    [string]$CsvPath,
    [ValidateRange(90, 3650)][int]$DriverAgeDays = 730,
    [switch]$OpenSettings
)

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}
function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }
function Get-RegValues {
    param([string]$Path)
    try { return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop) } catch { return $null }
}
function Hide-Profile {
    param([string]$Text)
    if ($env:USERPROFILE -and $Text) { return ($Text -ireplace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%') }
    return $Text
}
function ConvertFrom-WmiChars {
    param($Chars)
    if (-not $Chars) { return '' }
    return (-join ($Chars | Where-Object { $_ -ne 0 } | ForEach-Object { [char][int]$_ })).Trim()
}

$rows = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]
function Add-Row { param($Section, $Item, $Value, $Detail = '') $rows.Add([pscustomobject]@{ Section = $Section; Item = (Hide-Profile "$Item"); Value = (Hide-Profile "$Value"); Detail = (Hide-Profile "$Detail") }) }
function Add-Finding { param([string]$Text, [string]$Fix) $findings.Add([pscustomobject]@{ Text = $Text; Fix = $Fix }) }
function Show { param([string]$Label, $Value) Write-Host ('  {0,-22} {1}' -f $Label, $Value) }

# Windows display API (EnumDisplayDevices / EnumDisplaySettings / GetDpiForMonitor).
if (-not ('UWS.DisplayNative' -as [type])) {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace UWS {
    public class DisplayMode { public int Width; public int Height; public int Hz; public int Bpp; }
    public class DisplayInfo {
        public string Device; public string Adapter; public string Monitor; public string MonitorPath; public bool Primary;
        public int Width; public int Height; public int Hz; public int Bpp; public int X; public int Y; public int Dpi;
        public DisplayMode[] Modes;
    }
    public static class DisplayNative {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DISPLAY_DEVICE {
            public int cb;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
            public int StateFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DEVMODE {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
            public short dmSpecVersion; public short dmDriverVersion; public short dmSize; public short dmDriverExtra; public int dmFields;
            public int dmPositionX; public int dmPositionY; public int dmDisplayOrientation; public int dmDisplayFixedOutput;
            public short dmColor; public short dmDuplex; public short dmYResolution; public short dmTTOption; public short dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
            public short dmLogPixels; public int dmBitsPerPel; public int dmPelsWidth; public int dmPelsHeight; public int dmDisplayFlags; public int dmDisplayFrequency;
            public int dmICMMethod; public int dmICMIntent; public int dmMediaType; public int dmDitherType; public int dmReserved1; public int dmReserved2; public int dmPanningWidth; public int dmPanningHeight;
        }
        [StructLayout(LayoutKind.Sequential)] struct POINT { public int X; public int Y; }
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplayDevices(string lpDevice, uint iDevNum, ref DISPLAY_DEVICE lpDisplayDevice, uint dwFlags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettings(string deviceName, int modeNum, ref DEVMODE devMode);
        [DllImport("user32.dll")] static extern IntPtr MonitorFromPoint(POINT pt, uint dwFlags);
        [DllImport("shcore.dll")] static extern int SetProcessDpiAwareness(int value);
        [DllImport("shcore.dll")] static extern int GetProcessDpiAwareness(IntPtr hProcess, out int value);
        [DllImport("shcore.dll")] static extern int GetDpiForMonitor(IntPtr hMonitor, int dpiType, out uint dpiX, out uint dpiY);

        public static DisplayInfo[] GetDisplays() {
            bool aware = false;
            try { SetProcessDpiAwareness(2); int v; if (GetProcessDpiAwareness(IntPtr.Zero, out v) == 0) { aware = v != 0; } } catch { }
            var list = new List<DisplayInfo>();
            for (uint i = 0; i < 64; i++) {
                var d = new DISPLAY_DEVICE(); d.cb = Marshal.SizeOf(d);
                if (!EnumDisplayDevices(null, i, ref d, 0)) { break; }
                if ((d.StateFlags & 1) == 0) { continue; }
                var info = new DisplayInfo();
                info.Device = d.DeviceName; info.Adapter = d.DeviceString; info.Primary = (d.StateFlags & 4) != 0;
                var m = new DISPLAY_DEVICE(); m.cb = Marshal.SizeOf(m);
                if (EnumDisplayDevices(d.DeviceName, 0, ref m, 1)) { info.Monitor = m.DeviceString; info.MonitorPath = m.DeviceID; }
                var cur = new DEVMODE(); cur.dmSize = (short)Marshal.SizeOf(cur);
                if (EnumDisplaySettings(d.DeviceName, -1, ref cur)) {
                    info.Width = cur.dmPelsWidth; info.Height = cur.dmPelsHeight; info.Hz = cur.dmDisplayFrequency;
                    info.Bpp = cur.dmBitsPerPel; info.X = cur.dmPositionX; info.Y = cur.dmPositionY;
                }
                var modes = new List<DisplayMode>();
                for (int n = 0; n < 10000; n++) {
                    var x = new DEVMODE(); x.dmSize = (short)Marshal.SizeOf(x);
                    if (!EnumDisplaySettings(d.DeviceName, n, ref x)) { break; }
                    modes.Add(new DisplayMode { Width = x.dmPelsWidth, Height = x.dmPelsHeight, Hz = x.dmDisplayFrequency, Bpp = x.dmBitsPerPel });
                }
                info.Modes = modes.ToArray();
                if (aware) {
                    try {
                        var pt = new POINT { X = info.X, Y = info.Y };
                        IntPtr h = MonitorFromPoint(pt, 0);
                        uint dx, dy;
                        if (h != IntPtr.Zero && GetDpiForMonitor(h, 0, out dx, out dy) == 0) { info.Dpi = (int)dx; }
                    } catch { }
                }
                list.Add(info);
            }
            return list.ToArray();
        }
    }
}
'@
}

$now = Get-Date
Write-Host 'Display and graphics report' -ForegroundColor Cyan
Write-Host ('{0:yyyy-MM-dd HH:mm}' -f $now) -ForegroundColor DarkGray

# ---------- Monitor details from WMI (name, size, cable) ----------
$wmiId = @{}; $wmiConn = @{}; $wmiSize = @{}
function Get-MonitorKey { param([string]$Instance) return (($Instance -replace '_\d+$', '').ToUpperInvariant()) }
try { foreach ($m in @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop)) { $wmiId[(Get-MonitorKey $m.InstanceName)] = $m } } catch { }
try { foreach ($m in @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction Stop)) { $wmiConn[(Get-MonitorKey $m.InstanceName)] = $m } } catch { }
try { foreach ($m in @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorBasicDisplayParams -ErrorAction Stop)) { $wmiSize[(Get-MonitorKey $m.InstanceName)] = $m } } catch { }

function Get-ConnectionName {
    param($Tech)
    if ($null -eq $Tech) { return 'unknown' }
    $t = [int64]$Tech
    if ($t -lt 0) { $t += 4294967296 }
    switch ($t) {
        0 { 'VGA' } 1 { 'S-Video' } 2 { 'Composite' } 3 { 'Component' } 4 { 'DVI' } 5 { 'HDMI' }
        6 { 'Built-in (LVDS)' } 8 { 'D-Jpn' } 9 { 'SDI' } 10 { 'DisplayPort' } 11 { 'Built-in (eDP)' }
        12 { 'UDI' } 13 { 'Built-in (UDI)' } 14 { 'TV dongle' } 15 { 'Miracast (wireless)' } 16 { 'Indirect (USB/virtual)' }
        2147483648 { 'Built-in' } default { "other ($t)" }
    }
}

# ---------- Displays ----------
Write-Section 'Displays'
$displays = @()
try { $displays = @([UWS.DisplayNative]::GetDisplays()) } catch { Write-Host ('  Could not read display modes: ' + $_.Exception.Message) -ForegroundColor DarkYellow }
if ($displays.Count -eq 0) { Write-Host '  No active displays found (remote session or headless PC?).' -ForegroundColor DarkGray }

$idx = 0
foreach ($d in $displays) {
    $idx++
    $key = ''
    if ($d.MonitorPath -match '^\\\\\?\\(.+?)#\{') { $key = ($Matches[1] -replace '#', '\').ToUpperInvariant() }
    $name = $null; $year = $null; $sizeText = ''; $conn = 'unknown'; $builtIn = $false
    if ($key -and $wmiId.ContainsKey($key)) {
        $name = ConvertFrom-WmiChars $wmiId[$key].UserFriendlyName
        if (-not $name) { $name = (ConvertFrom-WmiChars $wmiId[$key].ManufacturerName) + ' ' + (ConvertFrom-WmiChars $wmiId[$key].ProductCodeID) }
        if ($wmiId[$key].YearOfManufacture -gt 1990) { $year = $wmiId[$key].YearOfManufacture }
    }
    if ($key -and $wmiConn.ContainsKey($key)) {
        $conn = Get-ConnectionName $wmiConn[$key].VideoOutputTechnology
        $builtIn = $conn -like 'Built-in*'
    }
    if ($key -and $wmiSize.ContainsKey($key)) {
        $w = [double]$wmiSize[$key].MaxHorizontalImageSize; $h = [double]$wmiSize[$key].MaxVerticalImageSize
        if ($w -gt 0 -and $h -gt 0) { $sizeText = '{0:N0}"' -f ([math]::Sqrt($w * $w + $h * $h) / 2.54) }
    }
    if (-not $name) { $name = if ($d.Monitor) { $d.Monitor } else { 'Display' } }
    $label = "Display $idx" + $(if ($d.Primary) { ' (main)' } else { '' })

    $modes = @($d.Modes | Where-Object { $_.Hz -gt 1 -and $_.Width -gt 0 })
    $atRes = @($modes | Where-Object { $_.Width -eq $d.Width -and $_.Height -eq $d.Height })
    $maxHzHere = if ($atRes) { ($atRes | Measure-Object Hz -Maximum).Maximum } else { $d.Hz }
    $maxHzAny = if ($modes) { ($modes | Measure-Object Hz -Maximum).Maximum } else { $d.Hz }
    $top = $modes | Sort-Object @{ Expression = { $_.Width * $_.Height } }, Hz -Descending | Select-Object -First 1
    $maxW = if ($top) { $top.Width } else { $d.Width }; $maxH = if ($top) { $top.Height } else { $d.Height }
    $maxHzAtMax = if ($top) { ($modes | Where-Object { $_.Width -eq $maxW -and $_.Height -eq $maxH } | Measure-Object Hz -Maximum).Maximum } else { $d.Hz }
    $scale = if ($d.Dpi -gt 0) { '{0}%' -f [math]::Round($d.Dpi / 96 * 100) } else { 'unknown' }

    Write-Host ''
    Write-Host ("  $label  $name" + $(if ($sizeText) { "  $sizeText" } else { '' })) -ForegroundColor White
    Show 'Connection' ($conn + $(if ($year) { "  (made $year)" } else { '' }))
    Show 'Graphics card' $d.Adapter
    Show 'Resolution' ('{0} x {1}  (highest: {2} x {3})' -f $d.Width, $d.Height, $maxW, $maxH)
    Show 'Refresh rate' (('{0} Hz  (highest at this resolution: {1} Hz' -f $d.Hz, $maxHzHere) + $(if ($maxHzAny -gt $maxHzHere) { "; $maxHzAny Hz at a lower resolution)" } else { ')' }))
    Show 'Colour depth' ('{0}-bit' -f $d.Bpp)
    Show 'Scaling' $scale
    Add-Row 'Display' $label $name ('{0}; {1}x{2} @ {3} Hz (max {4}x{5}, {6} Hz here, {7} Hz any); {8}-bit; scaling {9}; card {10}' -f $conn, $d.Width, $d.Height, $d.Hz, $maxW, $maxH, $maxHzHere, $maxHzAny, $d.Bpp, $scale, $d.Adapter)

    if ($All -and $modes) {
        Write-Host '  Supported modes:' -ForegroundColor DarkGray
        $modes | Group-Object { '{0} x {1}' -f $_.Width, $_.Height } | Sort-Object { $_.Group[0].Width * $_.Group[0].Height } -Descending | ForEach-Object {
            $hz = ($_.Group | Select-Object -ExpandProperty Hz -Unique | Sort-Object -Descending) -join ', '
            Write-Host ('    {0,-14} {1} Hz' -f $_.Name, $hz) -ForegroundColor DarkGray
            Add-Row 'Mode' $label $_.Name "$hz Hz"
        }
    }

    if ($maxHzHere -ge ($d.Hz + 5)) {
        Add-Finding ("$label ($name) runs at $($d.Hz) Hz but supports $maxHzHere Hz at this resolution. Motion, scrolling and the mouse will feel smoother at the higher rate.") 'Settings > System > Display > Advanced display > Choose a refresh rate (or run with -OpenSettings).'
    }
    if (($maxW * $maxH) -gt ($d.Width * $d.Height)) {
        Add-Finding ("$label ($name) runs at $($d.Width) x $($d.Height) but its highest resolution is $maxW x $maxH. Text and images can look soft when a screen runs below its native resolution.") 'Settings > System > Display > Display resolution: pick the one marked (Recommended), then set Scale if things look too small.'
    }
    if ($maxHzAny -gt $maxHzHere -and $maxHzAtMax -lt $maxHzAny) {
        Add-Finding ("$label ($name) can reach $maxHzAny Hz, but only at a lower resolution; at full resolution it tops out at $maxHzAtMax Hz over $conn. The cable, port or adapter may be the limit.") 'Use DisplayPort or a certified high-speed HDMI 2.0/2.1 cable plugged straight into the graphics card, and avoid passive adapters or docks.'
    }
    if ($d.Bpp -gt 0 -and $d.Bpp -lt 24) { Add-Finding ("$label ($name) is using $($d.Bpp)-bit colour, which shows banding.") 'Install the graphics driver, then check Settings > System > Display > Advanced display.' }
}

# ---------- Graphics cards ----------
Write-Section 'Graphics cards'
$gpus = @()
try { $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop) } catch { Write-Host '  Could not read graphics cards.' -ForegroundColor DarkYellow }
$classKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
$classInfo = @()
try {
    $classInfo = @(Get-ChildItem -LiteralPath $classKey -ErrorAction Stop | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object { Get-RegValues $_.PSPath } | Where-Object { $_ })
} catch { }
foreach ($g in $gpus) {
    $vram = $null
    $ci = $classInfo | Where-Object { $_.DriverDesc -eq $g.Name } | Select-Object -First 1
    if ($ci) {
        $q = $ci.'HardwareInformation.qwMemorySize'
        $m = $ci.'HardwareInformation.MemorySize'
        if ($q) { $vram = [double]$q }
        elseif ($m -is [byte[]] -and $m.Length -ge 4) { $vram = [double][BitConverter]::ToUInt32($m, 0) }
        elseif ($m) { $vram = [double]$m }
    }
    if (-not $vram -and $g.AdapterRAM) { $vram = [double][uint32]$g.AdapterRAM }
    $vramText = if ($vram) { Format-Size $vram } else { 'unknown' }
    if ($vram -and -not $ci.'HardwareInformation.qwMemorySize' -and $vram -ge 4GB - 1MB) { $vramText = '4 GB or more' }
    $date = $null
    if ($g.DriverDate) { try { $date = [datetime]$g.DriverDate } catch { } }
    $ageDays = if ($date) { [int]($now - $date).TotalDays } else { $null }
    $err = [int]$g.ConfigManagerErrorCode

    Write-Host ''
    Write-Host ('  ' + $g.Name) -ForegroundColor White
    Show 'Dedicated memory' $vramText
    Show 'Driver' ('{0}{1}' -f $g.DriverVersion, $(if ($date) { '  ({0:yyyy-MM-dd}, {1} days old)' -f $date, $ageDays } else { '' }))
    Show 'Status' $(if ($err -eq 0) { 'Working' } else { "Device Manager error code $err" })
    Add-Row 'Graphics' $g.Name $g.DriverVersion ('memory {0}; driver date {1}; error code {2}' -f $vramText, $(if ($date) { $date.ToString('yyyy-MM-dd') } else { 'unknown' }), $err)

    if ($g.Name -match 'Basic Display|Basic Render') {
        Add-Finding 'Windows is using "Microsoft Basic Display Adapter", a fallback with no real graphics driver: no proper resolution or refresh rate, no GPU acceleration and slow video.' 'Install the driver from Windows Update (Settings > Windows Update > Advanced options > Optional updates) or from the PC or graphics card maker (NVIDIA, AMD, Intel).'
    } elseif ($err -ne 0) {
        Add-Finding ("$($g.Name) has Device Manager error code $err.") 'Reinstall or update its driver; Get-DriverReport.ps1 explains the code.'
    } elseif ($ageDays -and $ageDays -gt $DriverAgeDays -and $g.Name -match 'NVIDIA|AMD|Radeon|Intel|Arc|Qualcomm|Adreno') {
        Add-Finding ("The $($g.Name) driver is from $($date.ToString('yyyy-MM-dd')) ($ageDays days old). Newer drivers fix game, video and sleep issues.") 'Update it with the NVIDIA app, AMD Software, Intel Driver & Support Assistant, or Windows Update optional updates.'
    }
}

# ---------- Graphics and gaming settings ----------
Write-Section 'Graphics and gaming settings'
$gd = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'
$hags = if ($gd -and $null -ne $gd.HwSchMode) { switch ([int]$gd.HwSchMode) { 2 { 'On' } 1 { 'Off' } default { "value $($gd.HwSchMode)" } } } else { 'Windows default' }
$gameBar = Get-RegValues 'HKCU:\Software\Microsoft\GameBar'
$gameMode = if ($gameBar -and $null -ne $gameBar.AutoGameModeEnabled -and [int]$gameBar.AutoGameModeEnabled -eq 0) { 'Off' } else { 'On' }
$dvr = Get-RegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR'
$bgRecord = ($dvr -and [int]$dvr.AppCaptureEnabled -eq 1 -and [int]$dvr.HistoricalCaptureEnabled -eq 1)
$prefs = Get-RegValues 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'
$dxGlobal = @{}
if ($prefs -and $prefs.DirectXUserGlobalSettings) {
    foreach ($pair in ("$($prefs.DirectXUserGlobalSettings)" -split ';')) { if ($pair -match '^(\w+)=(\d+)$') { $dxGlobal[$Matches[1]] = [int]$Matches[2] } }
}
function Get-Toggle { param([string]$Name, [string]$Default = 'Windows default') if ($dxGlobal.ContainsKey($Name)) { if ($dxGlobal[$Name] -eq 1) { 'On' } else { 'Off' } } else { $Default } }
$vrr = Get-Toggle 'VRROptimizeEnable'
$swap = Get-Toggle 'SwapEffectUpgradeEnable'
$autoHdr = Get-Toggle 'AutoHDREnable' 'Off'
$pers = Get-RegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$transp = if ($pers -and $null -ne $pers.EnableTransparency -and [int]$pers.EnableTransparency -eq 0) { 'Off' } else { 'On' }
$vfx = Get-RegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'
$vfxText = if ($vfx -and $null -ne $vfx.VisualFXSetting) { switch ([int]$vfx.VisualFXSetting) { 0 { 'Let Windows choose' } 1 { 'Best appearance' } 2 { 'Best performance' } 3 { 'Custom' } default { "value $($vfx.VisualFXSetting)" } } } else { 'Let Windows choose' }

$settings = [ordered]@{
    'GPU scheduling'      = $hags
    'Game Mode'           = $gameMode
    'Background recording' = $(if ($bgRecord) { 'On (records the last few minutes all the time)' } else { 'Off' })
    'Variable refresh'    = $vrr
    'Windowed games opt.' = $swap
    'Auto HDR'            = $autoHdr
    'Transparency'        = $transp
    'Visual effects'      = $vfxText
}
foreach ($k in $settings.Keys) { Show $k $settings[$k]; Add-Row 'Setting' $k $settings[$k] }

if ($bgRecord) { Add-Finding 'Background recording ("Record what happened") is on, so the PC constantly records the screen in case you want a clip. It costs GPU time, memory and frame rate, mostly in games.' 'Settings > Gaming > Captures > turn off "Record what happened".' }
if ($gameMode -eq 'Off') { Add-Finding 'Game Mode is off. With it on, Windows gives a running game priority and holds back Windows Update restarts and driver installs.' 'Settings > Gaming > Game Mode.' }

# ---------- Per-app GPU preferences ----------
Write-Section 'Per-app graphics preferences'
$appPrefs = @()
if ($prefs) {
    foreach ($p in $prefs.PSObject.Properties) {
        if ($p.Name -like 'PS*' -or $p.Name -eq 'DirectXUserGlobalSettings') { continue }
        $pref = if ("$($p.Value)" -match 'GpuPreference=(\d)') { switch ([int]$Matches[1]) { 0 { 'Let Windows decide' } 1 { 'Power saving' } 2 { 'High performance' } default { 'Specific GPU' } } } else { 'Other' }
        $isFile = $p.Name -match '^[A-Za-z]:\\'
        $missing = $isFile -and -not (Test-Path -LiteralPath $p.Name)
        $appPrefs += [pscustomobject]@{ App = $p.Name; Preference = $pref; Missing = $missing }
    }
}
if (-not $appPrefs) { Write-Host '  None set; Windows picks the GPU for each app.' -ForegroundColor DarkGray }
foreach ($a in $appPrefs) {
    $shown = Hide-Profile $a.App
    Write-Host ('  {0,-20} {1}{2}' -f $a.Preference, $shown, $(if ($a.Missing) { '  (app no longer here)' } else { '' }))
    Add-Row 'App GPU' $a.App $a.Preference $(if ($a.Missing) { 'app missing' } else { '' })
}
$missingCount = @($appPrefs | Where-Object Missing).Count
if ($missingCount) { Add-Finding ("$missingCount per-app graphics setting(s) point to apps that are no longer installed. Harmless, just clutter.") 'Settings > System > Display > Graphics: select the app and choose Remove.' }
$powerSaving = @($appPrefs | Where-Object { $_.Preference -eq 'Power saving' -and -not $_.Missing -and $_.App -match '(?i)game|steam|epic|blender|premiere|resolve|obs|unity|unreal' })
foreach ($a in $powerSaving) { Add-Finding ("$(Split-Path $a.App -Leaf) is set to the Power saving GPU, which is usually the slower built-in graphics.") 'Settings > System > Display > Graphics: set it to High performance.' }

# ---------- Findings ----------
Write-Section 'Findings'
if ($findings.Count -eq 0) {
    Write-Host '  No problems found: every display runs at its best resolution and refresh rate and the graphics driver looks fine.' -ForegroundColor Green
} else {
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

Write-Host ''
Write-Host 'Nothing was changed. Fixes are listed above; -OpenSettings opens Advanced display settings.' -ForegroundColor DarkGray
if ($OpenSettings) { try { Start-Process 'ms-settings:display-advanced' -ErrorAction Stop } catch { Write-Host 'Could not open Settings. Open Settings > System > Display > Advanced display.' -ForegroundColor DarkYellow } }
