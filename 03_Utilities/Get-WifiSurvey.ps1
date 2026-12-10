<#
.SYNOPSIS
    Get-WifiSurvey.ps1 - Surveys the Wi-Fi around this PC: your connection,
    every access point broadcasting your network, every nearby network, how
    crowded each channel is, and which band and channel would work better.
    Read-only.

.DESCRIPTION
    For "the Wi-Fi is slow or keeps dropping" when the internet itself looks
    fine (see Test-HomeNetwork.ps1 for latency and packet loss). It reports:

      Your connection    Network, band, channel, signal (% and approximate
                         dBm), link rates, Wi-Fi standard, security, and the
                         best standard your adapter supports
      Your access points Every access point using your network name (router,
                         mesh nodes, extenders) with signal, band, channel and
                         how busy the access point says it is
      Nearby networks    Every network in range sorted by signal, with band,
                         channel, security and Wi-Fi standard
      Channel use        For each band, how many other networks share or
                         overlap each channel, weighted by signal strength,
                         and the least crowded choice (2.4 GHz: 1, 6 or 11;
                         5 GHz: 80 MHz blocks, DFS blocks marked)
      Watch (optional)   With -WatchSeconds, samples your connection every few
                         seconds: signal and link rate min/avg/max, dropouts
                         and roams between access points
      Findings           Plain-English list of what to fix first

    Safety level : SAFE (read-only). Changes no settings, profiles or adapters,
                   never connects to or disconnects from a network and never
                   reads saved Wi-Fi passwords. It asks the Wi-Fi adapter for a
                   fresh scan, the same as opening the Wi-Fi list in quick
                   settings (-NoScan skips that). Sends nothing to the
                   internet. The only file written is the optional -CsvPath.

    Admin        : Not required.

    Note         : On Windows 11 24H2 and later, netsh only shows Wi-Fi details
                   when Location is on (Settings > Privacy & security >
                   Location: "Location services" and "Let desktop apps access
                   your location"). The script tells you if that is blocking
                   it and does not change it. Parsing expects an English
                   Windows display language.

.PARAMETER WatchSeconds
    Also watch your connection for this many seconds (0 = off, the default).
    Try 60-120 while walking to where the Wi-Fi is bad, or while it is acting up.

.PARAMETER Interval
    Seconds between samples in watch mode. Default 2.

.PARAMETER Top
    How many nearby access points to list on screen. Default 30 (CSV has all).

.PARAMETER NoScan
    Don't ask the adapter for a fresh scan; use what Windows already has.

.PARAMETER CsvPath
    Export every access point found to CSV (watch samples go to a second
    file ending in -watch.csv).

.EXAMPLE
    .\Get-WifiSurvey.ps1
.EXAMPLE
    .\Get-WifiSurvey.ps1 -WatchSeconds 120
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-WifiSurvey.ps1" -CsvPath "$env:USERPROFILE\Desktop\wifi.csv"

.NOTES
    Undo: nothing to undo - this script changes nothing.
    Works in Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3600)]
    [int]$WatchSeconds = 0,
    [ValidateRange(1, 60)]
    [int]$Interval = 2,
    [ValidateRange(1, 1000)]
    [int]$Top = 30,
    [switch]$NoScan,
    [string]$CsvPath
)

# ---------- Helpers ----------
function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Cyan }

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Level, [string]$Text)
    $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text })
}

function Invoke-Netsh {
    param([string[]]$Arguments)
    try { @(& netsh @Arguments 2>&1 | ForEach-Object { "$_" }) } catch { @("netsh failed: $($_.Exception.Message)") }
}

function Test-LocationBlocked {
    param([string[]]$Lines)
    [bool](($Lines -join ' ') -match 'location permission|privacy-location')
}

function ConvertTo-Dbm { param([int]$Percent) [int][math]::Round(($Percent / 2) - 100) }

function Get-SignalLabel {
    param($Percent)
    if ($null -eq $Percent) { return '?' }
    if ($Percent -ge 80) { 'Excellent' } elseif ($Percent -ge 60) { 'Good' } elseif ($Percent -ge 40) { 'Fair' } else { 'Weak' }
}

function Get-Band {
    param([string]$Text, $Channel)
    if ($Text -match '2\.4') { return '2.4' }
    if ($Text -match '^\s*6') { return '6' }
    if ($Text -match '^\s*5') { return '5' }
    if ($null -eq $Channel) { return '?' }
    if ($Channel -le 14) { '2.4' } else { '5' }
}

function Get-WifiStandard {
    param([string]$Radio)
    $best = [pscustomobject]@{ Rank = 0; Name = '?' }
    foreach ($tok in ($Radio -split '\s+')) {
        $s = switch -Regex ($tok) {
            '802\.11be' { [pscustomobject]@{ Rank = 7; Name = 'Wi-Fi 7 (802.11be)' } }
            '802\.11ax' { [pscustomobject]@{ Rank = 6; Name = 'Wi-Fi 6/6E (802.11ax)' } }
            '802\.11ac' { [pscustomobject]@{ Rank = 5; Name = 'Wi-Fi 5 (802.11ac)' } }
            '802\.11n'  { [pscustomobject]@{ Rank = 4; Name = 'Wi-Fi 4 (802.11n)' } }
            '802\.11[ag]$' { [pscustomobject]@{ Rank = 3; Name = '802.11a/g' } }
            '802\.11b$' { [pscustomobject]@{ Rank = 2; Name = '802.11b' } }
        }
        if ($s -and $s.Rank -gt $best.Rank) { $best = $s }
    }
    $best
}

function Get-SecurityRisk {
    # 2 = no or broken protection, 1 = outdated, 0 = fine
    param([string]$Auth, [string]$Cipher)
    if ($Auth -eq 'Open' -or $Auth -eq 'Shared' -or $Cipher -match 'WEP') { return 2 }
    if ($Auth -match '^WPA-' -or $Cipher -match 'TKIP') { return 1 }
    0
}

function Get-Block5 {
    param([int]$Channel)
    $blocks = @(
        @{ Name = '36-48'; Lo = 36; Hi = 48; Dfs = $false }, @{ Name = '52-64'; Lo = 52; Hi = 64; Dfs = $true },
        @{ Name = '100-112'; Lo = 100; Hi = 112; Dfs = $true }, @{ Name = '116-128'; Lo = 116; Hi = 128; Dfs = $true },
        @{ Name = '132-144'; Lo = 132; Hi = 144; Dfs = $true }, @{ Name = '149-161'; Lo = 149; Hi = 161; Dfs = $false },
        @{ Name = '165-177'; Lo = 165; Hi = 177; Dfs = $false })
    foreach ($b in $blocks) { if ($Channel -ge $b.Lo -and $Channel -le $b.Hi) { return $b } }
    $null
}

function ConvertFrom-NetshInterfaces {
    param([string[]]$Lines)
    $all = New-Object System.Collections.Generic.List[hashtable]
    $cur = $null
    foreach ($raw in $Lines) {
        if ($raw -notmatch '^\s*(.+?)\s+:\s?(.*)$') { continue }
        $key = $Matches[1].Trim(); $val = $Matches[2].Trim()
        if ($key -eq 'Name') { $cur = @{}; $all.Add($cur) }
        if ($null -ne $cur -and -not $cur.ContainsKey($key)) { $cur[$key] = $val }
    }
    foreach ($h in $all) {
        $sig = $null; if ("$($h['Signal'])" -match '(\d+)') { $sig = [int]$Matches[1] }
        $ch = $null; if ("$($h['Channel'])" -match '(\d+)') { $ch = [int]$Matches[1] }
        $rx = $null; if ("$($h['Receive rate (Mbps)'])" -match '([\d.]+)') { $rx = [double]$Matches[1] }
        $tx = $null; if ("$($h['Transmit rate (Mbps)'])" -match '([\d.]+)') { $tx = [double]$Matches[1] }
        $band = $null; if ($h['Band'] -or $ch) { $band = Get-Band "$($h['Band'])" $ch }
        [pscustomobject]@{
            Name = $h['Name']; Description = $h['Description']; State = "$($h['State'])"
            SSID = $h['SSID']; BSSID = "$($h['AP BSSID'])".ToLower(); Band = $band; Channel = $ch; Signal = $sig
            RadioType = $h['Radio type']; Authentication = $h['Authentication']; Cipher = $h['Cipher']
            RxMbps = $rx; TxMbps = $tx
        }
    }
}

function ConvertFrom-NetshNetworks {
    param([string[]]$Lines)
    $list = New-Object System.Collections.Generic.List[object]
    $ssid = $null; $auth = $null; $enc = $null; $cur = $null
    foreach ($raw in $Lines) {
        $line = $raw.Trim()
        if ($line -match '^SSID \d+\s*:\s?(.*)$') { $ssid = $Matches[1].Trim(); $auth = $null; $enc = $null; $cur = $null; continue }
        if ($line -match '^Authentication\s*:\s*(.+)$') { $auth = $Matches[1].Trim(); continue }
        if ($line -match '^Encryption\s*:\s*(.+)$') { $enc = $Matches[1].Trim(); continue }
        if ($line -match '^BSSID \d+\s*:\s*([0-9A-Fa-f:]{17})') {
            $cur = [pscustomobject]@{
                SSID = $ssid; BSSID = $Matches[1].ToLower(); Authentication = $auth; Encryption = $enc
                Signal = $null; RadioType = $null; Band = $null; Channel = $null; Utilization = $null; Stations = $null
                IsYours = $false; Connected = $false
            }
            $list.Add($cur); continue
        }
        if ($null -eq $cur) { continue }
        if ($line -match '^Signal\s*:\s*(\d+)\s*%') { $cur.Signal = [int]$Matches[1] }
        elseif ($line -match '^Radio type\s*:\s*(.+)$') { $cur.RadioType = $Matches[1].Trim() }
        elseif ($line -match '^Band\s*:\s*(.+)$') { $cur.Band = $Matches[1].Trim() }
        elseif ($line -match '^Channel\s*:\s*(\d+)') { $cur.Channel = [int]$Matches[1] }
        elseif ($line -match '^Channel Utilization\s*:\s*\d+\s*\((\d+)\s*%\)') { $cur.Utilization = [int]$Matches[1] }
        elseif ($line -match '^Connected Stations\s*:\s*(\d+)') { $cur.Stations = [int]$Matches[1] }
    }
    foreach ($n in $list) { $n.Band = Get-Band "$($n.Band)" $n.Channel }
    $list
}

function Get-Overlap24 {
    # Signal-weighted overlap on 2.4 GHz: channels closer than 5 apart overlap.
    param($Nets, [int]$Channel)
    $score = 0.0; $count = 0
    foreach ($n in $Nets) {
        if ($null -eq $n.Channel) { continue }
        $d = [math]::Abs($n.Channel - $Channel)
        if ($d -lt 5) { $count++; $score += ([double]$n.Signal / 100.0) * (1 - ($d / 5.0)) }
    }
    [pscustomobject]@{ Channel = $Channel; Count = $count; Score = [math]::Round($score, 2) }
}

function Show-Table { param($Rows) if (@($Rows).Count) { $Rows | Format-Table -AutoSize | Out-String -Width 220 | Write-Host } }

# ---------- Fresh scan ----------
$onWindows = ($env:OS -eq 'Windows_NT')
if (-not $NoScan -and $onWindows) {
    try {
        if (-not ('UwsWlanScan' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class UwsWlanScan {
    [DllImport("wlanapi.dll")] static extern int WlanOpenHandle(uint v, IntPtr r, out uint neg, out IntPtr h);
    [DllImport("wlanapi.dll")] static extern int WlanCloseHandle(IntPtr h, IntPtr r);
    [DllImport("wlanapi.dll")] static extern int WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern int WlanScan(IntPtr h, ref Guid g, IntPtr ssid, IntPtr ie, IntPtr r);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr p);
    public static int ScanAll() {
        uint neg; IntPtr h;
        if (WlanOpenHandle(2, IntPtr.Zero, out neg, out h) != 0) return -1;
        int n = 0;
        try {
            IntPtr list;
            if (WlanEnumInterfaces(h, IntPtr.Zero, out list) != 0) return -1;
            try {
                int count = Marshal.ReadInt32(list);
                for (int i = 0; i < count; i++) {
                    // WLAN_INTERFACE_INFO = GUID (16) + WCHAR[256] (512) + state (4)
                    IntPtr p = new IntPtr(list.ToInt64() + 8 + i * 532);
                    Guid g = (Guid)Marshal.PtrToStructure(p, typeof(Guid));
                    if (WlanScan(h, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0) n++;
                }
            } finally { WlanFreeMemory(list); }
        } finally { WlanCloseHandle(h, IntPtr.Zero); }
        return n;
    }
}
'@ -ErrorAction Stop
        }
        if ([UwsWlanScan]::ScanAll() -gt 0) {
            Write-Host 'Asked the Wi-Fi adapter for a fresh scan; waiting 4 seconds...' -ForegroundColor DarkGray
            Start-Sleep -Seconds 4
        }
    } catch { Write-Verbose "Fresh scan skipped: $($_.Exception.Message)" }
}

# ---------- Read ----------
$ifLines  = Invoke-Netsh @('wlan', 'show', 'interfaces')
$netLines = Invoke-Netsh @('wlan', 'show', 'networks', 'mode=bssid')
$drvLines = Invoke-Netsh @('wlan', 'show', 'drivers')

if ((Test-LocationBlocked $ifLines) -or (Test-LocationBlocked $netLines)) {
    Write-Section 'Location permission needed'
    Write-Host 'Windows is hiding Wi-Fi details from netsh because Location is off for desktop apps.'
    Write-Host 'To allow it: Settings > Privacy & security > Location, turn on "Location services"'
    Write-Host 'and "Let desktop apps access your location", then run this again. You can turn it'
    Write-Host 'back off afterwards. This script does not change the setting for you.'
    Write-Host '(Shortcut: run  start ms-settings:privacy-location )'
    exit 0
}

$ifaces = @(ConvertFrom-NetshInterfaces $ifLines)
if ($ifaces.Count -eq 0) {
    Write-Host 'No Wi-Fi adapter found, or the WLAN AutoConfig service is not running.' -ForegroundColor Yellow
    Write-Host 'Check Device Manager > Network adapters and services.msc > WLAN AutoConfig.'
    exit 0
}
$conn = $ifaces | Where-Object { $_.State -eq 'connected' } | Select-Object -First 1
$nets = @(ConvertFrom-NetshNetworks $netLines)

$adapterStd = [pscustomobject]@{ Rank = 0; Name = '?' }
foreach ($l in $drvLines) { if ($l -match '^\s*Radio types supported\s*:\s*(.+)$') { $adapterStd = Get-WifiStandard $Matches[1]; break } }

if ($conn) {
    foreach ($n in $nets) {
        if ($conn.SSID -and $n.SSID -eq $conn.SSID) { $n.IsYours = $true }
        if ($n.BSSID -eq $conn.BSSID) { $n.Connected = $true; $n.IsYours = $true }
    }
    if ($conn.BSSID -and -not ($nets | Where-Object { $_.Connected })) {
        $nets += [pscustomobject]@{
            SSID = $conn.SSID; BSSID = $conn.BSSID; Authentication = $conn.Authentication; Encryption = $conn.Cipher
            Signal = $conn.Signal; RadioType = $conn.RadioType; Band = $conn.Band; Channel = $conn.Channel
            Utilization = $null; Stations = $null; IsYours = $true; Connected = $true
        }
    }
}
$mine   = @($nets | Where-Object { $_.IsYours } | Sort-Object Signal -Descending)
$others = @($nets | Where-Object { -not $_.IsYours })

# ---------- Your connection ----------
Write-Section 'Your connection'
if (-not $conn) {
    Write-Host 'Not connected to Wi-Fi right now. Nearby networks and channels are still listed below.'
    Add-Finding Info 'This PC is not connected to Wi-Fi, so only the nearby networks and channels were checked.'
} else {
    $std = Get-WifiStandard $conn.RadioType
    $dbm = ''; if ($null -ne $conn.Signal) { $dbm = " (about $(ConvertTo-Dbm $conn.Signal) dBm, $(Get-SignalLabel $conn.Signal))" }
    [pscustomobject]@{
        Network = $conn.SSID; 'Access point' = $conn.BSSID; Band = "$($conn.Band) GHz"; Channel = $conn.Channel
        Signal = "$($conn.Signal)%$dbm"; 'Link rate' = "$($conn.RxMbps) down / $($conn.TxMbps) up Mbps"
        Standard = $std.Name; 'Adapter supports' = $adapterStd.Name
        Security = "$($conn.Authentication) / $($conn.Cipher)"; Adapter = $conn.Description
    } | Format-List | Out-String | Write-Host

    if ($null -ne $conn.Signal) {
        if ($conn.Signal -lt 40) { Add-Finding High "Weak signal ($($conn.Signal)%, about $(ConvertTo-Dbm $conn.Signal) dBm). Move closer to the router, raise it off the floor and away from metal or a TV, or add a mesh node or wired access point near here." }
        elseif ($conn.Signal -lt 60) { Add-Finding Medium "Only fair signal ($($conn.Signal)%, about $(ConvertTo-Dbm $conn.Signal) dBm). Expect slower speeds and occasional drops here." }
    }
    $risk = Get-SecurityRisk $conn.Authentication $conn.Cipher
    if ($risk -eq 2) { Add-Finding High "Your Wi-Fi uses '$($conn.Authentication) / $($conn.Cipher)', which means no real protection. Anyone nearby can join or read traffic. Switch the router to WPA2-Personal (AES) or WPA3." }
    elseif ($risk -eq 1) { Add-Finding Medium "Your Wi-Fi uses outdated security ('$($conn.Authentication) / $($conn.Cipher)'). Switch the router to WPA2-Personal with AES only, or WPA3, and turn off TKIP." }
    if ($std.Rank -gt 0 -and $adapterStd.Rank -gt $std.Rank -and $std.Rank -le 4) {
        Add-Finding Low "Connected with $($std.Name) although your adapter supports $($adapterStd.Name). Check the router's wireless mode isn't set to an old 'legacy' or 'b/g/n only' setting, or that the router itself supports the newer standard."
    }
    if ($null -ne $conn.Signal -and $conn.Signal -ge 70 -and $null -ne $conn.RxMbps -and $conn.RxMbps -lt 72) {
        Add-Finding Low "Link rate is only $($conn.RxMbps) Mbps despite a good signal. Usually an old Wi-Fi standard, a narrow channel on a crowded band, or an outdated adapter driver (see Get-DriverReport.ps1)."
    }
}

# ---------- Your access points ----------
if ($conn -and $mine.Count) {
    Write-Section "Access points using your network name ($($mine.Count))"
    Show-Table ($mine | Select-Object @{ n = 'Now'; e = { if ($_.Connected) { '*' } else { '' } } }, BSSID,
        @{ n = 'Band'; e = { "$($_.Band) GHz" } }, Channel, @{ n = 'Signal'; e = { "$($_.Signal)%" } },
        @{ n = 'Busy'; e = { if ($null -ne $_.Utilization) { "$($_.Utilization)%" } else { '-' } } }, Stations,
        @{ n = 'Security'; e = { $_.Authentication } }, @{ n = 'Standard'; e = { (Get-WifiStandard $_.RadioType).Name } })
    Write-Host '  * = connected now. Busy = how much airtime the access point says is in use (if it reports it).' -ForegroundColor DarkGray

    $curAp = $mine | Where-Object { $_.Connected } | Select-Object -First 1
    if ($curAp -and $conn.Band -eq '2.4') {
        $better = $mine | Where-Object { $_.Band -ne '2.4' -and $_.Signal -ge 45 } | Select-Object -First 1
        if ($better) { Add-Finding Medium "You're on 2.4 GHz, but your network is also on $($better.Band) GHz here at $($better.Signal)% signal, which is usually much faster. Windows normally picks it; if it keeps choosing 2.4 GHz, set the adapter's 'Preferred Band' (Device Manager > adapter > Advanced) or turn on band steering in the router." }
        else {
            $sep = $nets | Where-Object { -not $_.IsYours -and $_.Band -ne '2.4' -and $_.Signal -ge 45 -and $_.SSID -match ('^' + [regex]::Escape($conn.SSID) + '[\s_-]*(5|6)\s*G') } | Select-Object -First 1
            if ($sep) { Add-Finding Medium "You're on 2.4 GHz, but '$($sep.SSID)' looks like the $($sep.Band) GHz side of the same router ($($sep.Signal)% here). Connect to that one for better speed." }
        }
    }
    if ($curAp) {
        $stronger = $mine | Where-Object { -not $_.Connected -and $_.Signal -ge ($curAp.Signal + 20) } | Select-Object -First 1
        if ($stronger) { Add-Finding Medium "Connected to an access point at $($curAp.Signal)% while another one of yours ($($stronger.BSSID), $($stronger.Band) GHz) is at $($stronger.Signal)%. The PC is 'sticky'; toggle Wi-Fi off and on, or raise the adapter's 'Roaming Aggressiveness' in Device Manager." }
        if ($null -ne $curAp.Utilization -and $curAp.Utilization -ge 60) { Add-Finding Medium "Your access point reports its channel is $($curAp.Utilization)% busy. Expect slowdowns; a less crowded channel (see Channel use) or the 5/6 GHz band helps." }
    }
    $connRisk = Get-SecurityRisk $conn.Authentication $conn.Cipher
    foreach ($m in ($mine | Where-Object { -not $_.Connected -and $_.Authentication -and $_.Authentication -ne $conn.Authentication })) {
        $mRisk = Get-SecurityRisk $m.Authentication $m.Encryption
        if ($mRisk -gt $connRisk -or $m.Authentication -eq 'Open') {
            Add-Finding High "An access point ($($m.BSSID), $($m.Signal)%) is using your network name with weaker security ('$($m.Authentication)' instead of '$($conn.Authentication)'). It could be a misconfigured extender, or a look-alike 'evil twin' set up to catch your devices. If it isn't one of yours, don't connect to it, and consider renaming your network."
        } else {
            Add-Finding Info "Access point $($m.BSSID) uses '$($m.Authentication)' while you're connected with '$($conn.Authentication)'. Common with WPA2/WPA3 mixed mode; fine if it's yours."
        }
    }
}

# ---------- Nearby networks ----------
Write-Section "Nearby networks ($(@($others | Select-Object -ExpandProperty SSID -Unique).Count) names, $($others.Count) access points)"
if ($others.Count -eq 0) { Write-Host 'No other networks in range.' }
else {
    $nearCols = @(
        @{ n = 'Network'; e = { if ($_.SSID) { $_.SSID } else { '(hidden)' } } }, @{ n = 'Band'; e = { "$($_.Band) GHz" } }, 'Channel',
        @{ n = 'Signal'; e = { "$($_.Signal)%" } }, @{ n = 'Security'; e = { $_.Authentication } },
        @{ n = 'Standard'; e = { (Get-WifiStandard $_.RadioType).Name } },
        @{ n = 'Busy'; e = { if ($null -ne $_.Utilization) { "$($_.Utilization)%" } else { '-' } } })
    Show-Table ($others | Sort-Object Signal -Descending | Select-Object -First $Top | Select-Object $nearCols)
    if ($others.Count -gt $Top) { Write-Host "  ...and $($others.Count - $Top) more (use -Top or -CsvPath to see all)." -ForegroundColor DarkGray }
}

# ---------- Channel use ----------
Write-Section 'Channel use (other networks only, weighted by signal)'
$o24 = @($others | Where-Object { $_.Band -eq '2.4' -and $null -ne $_.Channel })
$o5  = @($others | Where-Object { $_.Band -eq '5' -and $null -ne $_.Channel })
$o6  = @($others | Where-Object { $_.Band -eq '6' -and $null -ne $_.Channel })

$c24 = @(1, 6, 11 | ForEach-Object { Get-Overlap24 $o24 $_ })
if ($conn -and $conn.Band -eq '2.4' -and $conn.Channel -and $conn.Channel -notin 1, 6, 11) { $c24 += Get-Overlap24 $o24 $conn.Channel }
$best24 = $c24 | Where-Object { $_.Channel -in 1, 6, 11 } | Sort-Object Score, Count | Select-Object -First 1
Write-Host "2.4 GHz: $($o24.Count) other access points"
Show-Table ($c24 | Select-Object Channel, @{ n = 'Overlapping'; e = { $_.Count } }, @{ n = 'Crowding'; e = { $_.Score } },
    @{ n = 'Note'; e = { $t = @(); if ($conn -and $conn.Band -eq '2.4' -and $_.Channel -eq $conn.Channel) { $t += 'yours' }; if ($_.Channel -eq $best24.Channel) { $t += 'least crowded' }; $t -join ', ' } })

$blocks5 = @{}
foreach ($n in $o5) {
    $b = Get-Block5 $n.Channel; if (-not $b) { continue }
    if (-not $blocks5.ContainsKey($b.Name)) { $blocks5[$b.Name] = [pscustomobject]@{ Block = $b.Name; Lo = $b.Lo; Dfs = $b.Dfs; Count = 0; Score = 0.0 } }
    $blocks5[$b.Name].Count++; $blocks5[$b.Name].Score += [double]$n.Signal / 100.0
}
foreach ($bn in '36-48', '149-161') { if (-not $blocks5.ContainsKey($bn)) { $b = Get-Block5 ([int]($bn -split '-')[0]); $blocks5[$bn] = [pscustomobject]@{ Block = $bn; Lo = $b.Lo; Dfs = $false; Count = 0; Score = 0.0 } } }
$myBlock = $null; if ($conn -and $conn.Band -eq '5' -and $conn.Channel) { $myBlock = Get-Block5 $conn.Channel }
if ($myBlock -and -not $blocks5.ContainsKey($myBlock.Name)) { $blocks5[$myBlock.Name] = [pscustomobject]@{ Block = $myBlock.Name; Lo = $myBlock.Lo; Dfs = $myBlock.Dfs; Count = 0; Score = 0.0 } }
$best5 = $blocks5.Values | Where-Object { -not $_.Dfs } | Sort-Object Score, Count | Select-Object -First 1
Write-Host "5 GHz: $($o5.Count) other access points (grouped in 80 MHz blocks)"
Show-Table ($blocks5.Values | Sort-Object Lo | Select-Object @{ n = 'Channels'; e = { $_.Block } }, @{ n = 'Networks'; e = { $_.Count } },
    @{ n = 'Crowding'; e = { [math]::Round($_.Score, 2) } },
    @{ n = 'Note'; e = { $t = @(); if ($_.Dfs) { $t += 'DFS (can pause for radar)' }; if ($myBlock -and $_.Block -eq $myBlock.Name) { $t += 'yours' }; if ($best5 -and $_.Block -eq $best5.Block) { $t += 'least crowded non-DFS' }; $t -join ', ' } })
if ($o6.Count) { Write-Host "6 GHz: $($o6.Count) other access points on channel(s) $((@($o6 | Select-Object -ExpandProperty Channel -Unique | Sort-Object)) -join ', ')" }
else { Write-Host '6 GHz: no other access points heard (6 GHz needs a Wi-Fi 6E or 7 router and adapter).' }

if ($o24.Count -ge 15) { Add-Finding Info "$($o24.Count) other networks on 2.4 GHz here. 2.4 GHz will be slow in this spot no matter which channel; use 5 or 6 GHz for anything that needs speed." }
if ($conn -and $conn.Band -eq '2.4' -and $conn.Channel) {
    $mine24 = $c24 | Where-Object { $_.Channel -eq $conn.Channel } | Select-Object -First 1
    if ($conn.Channel -notin 1, 6, 11) {
        Add-Finding Medium "Your network is on 2.4 GHz channel $($conn.Channel), which overlaps two of the standard channels and gets interference from both. Set the router to channel 1, 6 or 11 (channel $($best24.Channel) is least crowded here)."
    } elseif ($best24 -and $mine24 -and $best24.Channel -ne $conn.Channel -and ($mine24.Score - $best24.Score) -ge 0.5 -and $mine24.Score -ge 2 * $best24.Score) {
        Add-Finding Medium "2.4 GHz channel $($best24.Channel) is much less crowded than your channel $($conn.Channel) (crowding $($best24.Score) vs $($mine24.Score)). Consider switching it in the router, or set the router's channel to Auto."
    }
}
if ($myBlock -and $best5 -and $blocks5[$myBlock.Name] -and $best5.Block -ne $myBlock.Name -and ($blocks5[$myBlock.Name].Score - $best5.Score) -ge 1.0) {
    Add-Finding Low "On 5 GHz, channels $($best5.Block) are less crowded than your block ($($myBlock.Name)). Worth trying if speeds are poor."
}

# ---------- Watch ----------
$samples = New-Object System.Collections.Generic.List[object]
if ($WatchSeconds -gt 0) {
    $n = [math]::Max(1, [int][math]::Floor($WatchSeconds / $Interval))
    Write-Section "Watching your connection ($n samples, every $Interval s; Ctrl+C to stop)"
    for ($i = 0; $i -lt $n; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $Interval }
        $s = @(ConvertFrom-NetshInterfaces (Invoke-Netsh @('wlan', 'show', 'interfaces'))) | Where-Object { $_.State -eq 'connected' } | Select-Object -First 1
        $row = [pscustomobject]@{ Time = (Get-Date).ToString('HH:mm:ss'); Connected = [bool]$s; BSSID = ''; Band = ''; Channel = $null; Signal = $null; RxMbps = $null; TxMbps = $null }
        if ($s) { $row.BSSID = $s.BSSID; $row.Band = $s.Band; $row.Channel = $s.Channel; $row.Signal = $s.Signal; $row.RxMbps = $s.RxMbps; $row.TxMbps = $s.TxMbps }
        $samples.Add($row)
        if ($s) { Write-Host ('  {0}  {1,3}%  {2,6} / {3,-6} Mbps  {4} GHz ch {5}  {6}' -f $row.Time, $row.Signal, $row.RxMbps, $row.TxMbps, $row.Band, $row.Channel, $row.BSSID) }
        else { Write-Host "  $($row.Time)  DISCONNECTED" -ForegroundColor Red }
    }
    $up = @($samples | Where-Object { $_.Connected -and $null -ne $_.Signal })
    $drops = @($samples | Where-Object { -not $_.Connected }).Count
    $roams = 0; $prev = $null
    foreach ($r in $up) { if ($prev -and $r.BSSID -ne $prev) { $roams++ }; $prev = $r.BSSID }
    if ($up.Count) {
        $sg = $up | Measure-Object Signal -Minimum -Maximum -Average
        $rx = $up | Where-Object { $null -ne $_.RxMbps } | Measure-Object RxMbps -Minimum -Maximum -Average
        Write-Host ("  Signal min/avg/max: {0}% / {1}% / {2}%   Download link rate min/avg/max: {3} / {4} / {5} Mbps" -f $sg.Minimum, [math]::Round($sg.Average), $sg.Maximum, $rx.Minimum, [math]::Round($rx.Average), $rx.Maximum)
        if (($sg.Maximum - $sg.Minimum) -ge 30) { Add-Finding Medium "Signal swung from $($sg.Minimum)% to $($sg.Maximum)% while watching. If you weren't moving, something is interfering (microwave, Bluetooth, a door or people in the way), or the router is changing power or channel." }
    }
    Write-Host "  Dropouts: $drops sample(s)   Roams between access points: $roams"
    if ($drops -gt 0) { Add-Finding High "Wi-Fi dropped in $drops of $($samples.Count) samples while watching. If signal was fine before the drop, update the adapter driver (Get-DriverReport.ps1) and set its power saving to Maximum Performance (Get-PowerReport.ps1)." }
    if ($roams -gt 3) { Add-Finding Medium "The PC switched access points $roams times while watching. Constant roaming between mesh nodes or an extender causes short stalls; move a node or lower the adapter's 'Roaming Aggressiveness'." }
    elseif ($roams -gt 0) { Add-Finding Info "The PC roamed between your access points $roams time(s) while watching. Normal when you move around a mesh network." }
}

# ---------- CSV ----------
if ($CsvPath) {
    try {
        $nets | Select-Object SSID, BSSID, IsYours, Connected, Band, Channel, Signal, @{ n = 'ApproxDbm'; e = { if ($null -ne $_.Signal) { ConvertTo-Dbm $_.Signal } } },
            Authentication, Encryption, RadioType, Utilization, Stations |
            Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''; Write-Host "Saved access point list to $CsvPath" -ForegroundColor Green
        if ($samples.Count) {
            $wp = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($CsvPath)), [System.IO.Path]::GetFileNameWithoutExtension($CsvPath) + '-watch.csv')
            $samples | Export-Csv -Path $wp -NoTypeInformation -Encoding UTF8
            Write-Host "Saved watch samples to $wp" -ForegroundColor Green
        }
    } catch { Write-Warning "Could not write CSV: $($_.Exception.Message)" }
}

# ---------- Findings ----------
Write-Section 'Findings'
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted = @($findings | Sort-Object { $order[$_.Level] })
if ($sorted.Count -eq 0) { Write-Host 'No Wi-Fi problems found. If things still feel slow, run Test-HomeNetwork.ps1 to check the router and internet.' -ForegroundColor Green }
else {
    $i = 0
    foreach ($f in $sorted) {
        $i++
        $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Gray' } default { 'DarkGray' } }
        Write-Host ("{0}. [{1}] {2}" -f $i, $f.Level, $f.Text) -ForegroundColor $color
    }
}
