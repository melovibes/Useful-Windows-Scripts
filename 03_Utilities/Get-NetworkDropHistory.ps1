<#
.SYNOPSIS
    Get-NetworkDropHistory.ps1 - Shows when and why this PC lost its network
    connection over the last days: Wi-Fi drops and failed connects, Ethernet
    link drops, adapter resets, DHCP and DNS trouble, and how long it was
    offline. Read-only.

.DESCRIPTION
    Answers "why does my internet keep dropping?" after the fact.
    Test-HomeNetwork.ps1 checks the connection right now; this script reads
    what Windows already logged over the last days (default 7) and puts it on
    one timeline:

      Summary     Counts of each kind of problem while the PC was awake
      Adapters    Your network adapters, link speed, driver date and whether
                  Windows may turn them off to save power
      By day      Problems per day as a small bar chart
      Wi-Fi       Why Wi-Fi disconnected (weak signal, roaming, driver, you)
                  and connects / drops / failed connects per network
      Offline     The longest stretches with no network connected at all
      Timeline    The most recent problems, newest first
      Findings    Plain-English notes on what the pattern points to

    Drops right before sleep or shutdown, while the PC is asleep, or right
    after it wakes are normal, so they are marked "(sleep)" and left out of
    the counts unless you pass -IncludeSleep.

    Sources (local event logs only): WLAN-AutoConfig/Operational (Wi-Fi
    connect, disconnect and failure), NetworkProfile/Operational (network
    connected and disconnected) and the System log (your network drivers'
    link and reset events, DHCP client, DNS client timeouts, IP address
    conflicts, and sleep, wake and shutdown events).

    Safety level : READ-ONLY. Changes no settings, makes no network calls and
                   writes nothing unless you pass -CsvPath. MAC addresses, IP
                   addresses and device IDs are removed from event text, and
                   the names that failed to resolve in DNS are never shown.
                   Wi-Fi network names are shown unless -HideNetworkNames.

    Admin        : Not required. If a log can't be read, the script says so;
                   running as administrator fixes that.

.PARAMETER Days
    How many days back to look (1-60). Default: 7.

.PARAMETER Top
    How many recent problems to show in the timeline. Default: 25. The CSV
    still holds every event.

.PARAMETER IncludeSleep
    Count drops around sleep, wake and shutdown too (normally only marked).

.PARAMETER HideNetworkNames
    Show Wi-Fi network names as "Network 1", "Network 2"... so the output is
    safe to paste into a forum post or a support chat.

.PARAMETER CsvPath
    Save every event found (and each offline stretch) to this CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-NetworkDropHistory.ps1
    The last 7 days of network drops with findings.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-NetworkDropHistory.ps1 -Days 30 -CsvPath "$env:USERPROFILE\Desktop\network-drops.csv"
    A month of history, saved to a CSV.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-NetworkDropHistory.ps1 -HideNetworkNames
    Same report with Wi-Fi names replaced, for sharing.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 60)][int]$Days = 7,
    [ValidateRange(0, 1000)][int]$Top = 25,
    [switch]$IncludeSleep,
    [switch]$HideNetworkNames,
    [string]$CsvPath
)

$now   = Get-Date
$since = $now.AddDays(-$Days)
$findings  = New-Object System.Collections.Generic.List[string]
$logErrors = New-Object System.Collections.Generic.List[string]
$rows      = New-Object System.Collections.Generic.List[object]
$nameMap   = @{}

function Write-Section([string]$Title) { Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Cyan }
function Add-Finding([string]$Text) { $findings.Add($Text) }

function Get-Events {
    param([string]$LogName, [int[]]$Id, [string[]]$Provider, [int[]]$Level)
    $f = @{ LogName = $LogName; StartTime = $since }
    if ($Id)       { $f.Id = $Id }
    if ($Provider) { $f.ProviderName = $Provider }
    if ($Level)    { $f.Level = $Level }
    try { Get-WinEvent -FilterHashtable $f -ErrorAction Stop }
    catch {
        $m = [string]$_.Exception.Message
        if ($m -notmatch 'No events were found|no events|not found any|The specified providers? (is|are) not') {
            $logErrors.Add(('{0}: {1}' -f $LogName, ($m -split "\r?\n")[0]))
        }
    }
}

function Get-EventData($Evt) {
    $h = @{}
    try {
        [xml]$x = $Evt.ToXml()
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($d -is [System.Xml.XmlElement] -and $d.GetAttribute('Name')) { $h[$d.GetAttribute('Name')] = [string]$d.InnerText }
        }
    } catch { }
    $h
}

# Removes MAC addresses, IPs and GUIDs from event text and keeps the first line.
function Protect-Text([string]$Text) {
    if (-not $Text) { return '' }
    $s = ($Text -split "\r?\n")[0].Trim()
    $s = $s -replace '\b0x[0-9A-Fa-f]{12}\b', '<MAC>'
    $s = $s -replace '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '<MAC>'
    $s = $s -replace '\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?', '<id>'
    $s = $s -replace '\b\d{1,3}(?:\.\d{1,3}){3}\b', '<IP>'
    $s = $s -replace '\b[0-9A-Fa-f]{1,4}::(?:[0-9A-Fa-f]{1,4}:?)*(?:%\d+)?', '<IP>'
    $s = $s -replace '\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}\b(?:%\d+)?', '<IP>'
    if ($s.Length -gt 140) { $s = $s.Substring(0, 137) + '...' }
    $s
}

function Get-NetName([string]$Name) {
    if (-not $Name) { return '(unknown)' }
    if (-not $HideNetworkNames) { return $Name }
    if (-not $nameMap.ContainsKey($Name)) { $nameMap[$Name] = 'Network ' + ($nameMap.Count + 1) }
    $nameMap[$Name]
}

function Format-Time([datetime]$T) { $T.ToString('ddd MMM d HH:mm') }

Write-Host ("Network drop history for the last {0} day(s): {1} to {2}" -f $Days, (Format-Time $since), (Format-Time $now))

# ------------------------------------------------------- sleep / wake / shutdown
$transitions = @(Get-Events -LogName System -Id 1, 12, 13, 42, 107, 506, 507 | ForEach-Object {
    $p = [string]$_.ProviderName
    $down = $null
    if ($p -match 'Kernel-Power' -and $_.Id -in 42, 506)        { $down = $true }
    elseif ($p -match 'Kernel-Power' -and $_.Id -in 107, 507)   { $down = $false }
    elseif ($p -match 'Kernel-General' -and $_.Id -eq 13)       { $down = $true }
    elseif ($p -match 'Kernel-General' -and $_.Id -eq 12)       { $down = $false }
    elseif ($p -match 'Power-Troubleshooter' -and $_.Id -eq 1)  { $down = $false }
    if ($null -ne $down) { [pscustomobject]@{ Time = $_.TimeCreated; Down = $down } }
} | Sort-Object Time)

function Test-AroundSleep([datetime]$T) {
    $last = $null
    foreach ($p in $transitions) {
        $d = ($p.Time - $T).TotalSeconds
        if ($p.Down -and $d -ge -5 -and $d -le 120) { return $true }
        if (-not $p.Down -and $d -le 5 -and $d -ge -180) { return $true }
        if ($p.Time -le $T) { $last = $p }
    }
    [bool]($last -and $last.Down)
}

function Add-Row([datetime]$Time, [string]$Kind, [string]$Source, [string]$Network, [string]$Cause, [string]$Detail) {
    $rows.Add([pscustomobject]@{
        Time = $Time; Kind = $Kind; Source = $Source; Network = $Network
        Cause = $Cause; Detail = $Detail; AroundSleep = (Test-AroundSleep $Time)
    })
}

# --------------------------------------------------------------------- adapters
$adapters = @()
try { $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'PhysicalAdapter = TRUE' -ErrorAction Stop | Where-Object { $_.ServiceName }) } catch { }
$netAdapters = @{}
try { foreach ($a in @(Get-NetAdapter -Physical -ErrorAction Stop)) { $netAdapters[[string]$a.InterfaceDescription] = $a } } catch { }
$powerMgmt = @{}
try { foreach ($pm in @(Get-NetAdapterPowerManagement -ErrorAction Stop)) { $powerMgmt[[string]$pm.InterfaceDescription] = [string]$pm.AllowComputerToTurnOffDevice } } catch { }
$svcToAdapter = @{}
foreach ($a in $adapters) {
    $label = if ($a.NetConnectionID) { '{0} ({1})' -f $a.NetConnectionID, $a.Name } else { [string]$a.Name }
    $svcToAdapter[[string]$a.ServiceName] = $label
}

# ------------------------------------------------------------------------ Wi-Fi
$wifiConnects = @{}
foreach ($e in @(Get-Events -LogName 'Microsoft-Windows-WLAN-AutoConfig/Operational' -Id 8001, 8002, 8003)) {
    $d = Get-EventData $e
    $raw = if ($d['SSID']) { $d['SSID'] } else { $d['ProfileName'] }
    $net = Get-NetName $raw
    switch ($e.Id) {
        8001 { $wifiConnects[$net] = 1 + [int]$wifiConnects[$net] }
        8002 {
            $why = if ($d['FailureReason']) { $d['FailureReason'] } else { Protect-Text $e.Message }
            Add-Row $e.TimeCreated 'Wi-Fi failed' 'Wi-Fi' $net 'Could not connect' (Protect-Text $why)
        }
        8003 {
            $why = [string]$d['Reason']
            $cause = switch -Regex ($why) {
                'user|explicit'                                            { 'You or an app disconnected'; break }
                'sleep|power|suspend|hibernat|standby'                    { 'Sleep or power'; break }
                'roam'                                                     { 'Roaming between access points'; break }
                'signal|range|not available|unavailable|reach|lost|beacon|no longer' { 'Out of reach / weak signal'; break }
                'driver|adapter|hardware|reset'                            { 'Adapter or driver'; break }
                'auth|security|key|password|credential|802\.1x|onex'       { 'Sign-in / security'; break }
                default                                                    { 'Other' }
            }
            if (-not $why) { $why = '(no reason logged)' }
            Add-Row $e.TimeCreated 'Wi-Fi dropped' 'Wi-Fi' $net $cause (Protect-Text $why)
        }
    }
}

# ------------------------------------------------------ network driver events
$providers = @($svcToAdapter.Keys)
foreach ($p in $providers) {
    foreach ($e in @(Get-Events -LogName System -Provider $p -Level 1, 2, 3, 4)) {
        $msg = Protect-Text $e.Message
        $kind = $null
        if ($msg -match 'disconnect|link is down|link down|link has been lost|unplugged|cable') { $kind = 'Link down' }
        elseif ($msg -match 'reset|hang|not respond|stopped responding|timed? ?out|failed to|error') { $kind = 'Adapter reset' }
        elseif ($msg -match 'established|link is up|link up|connected|negotiat') { $kind = $null }
        elseif ($e.Level -in 1, 2, 3) { $kind = 'Adapter warning' }
        if ($kind) {
            $label = $svcToAdapter[$p]
            if (-not $msg) { $msg = 'Event {0} from {1}' -f $e.Id, $p }
            Add-Row $e.TimeCreated $kind $label '' $kind $msg
        }
    }
}

# ------------------------------------------------------- DHCP, DNS, IP conflict
foreach ($e in @(Get-Events -LogName System -Provider 'Microsoft-Windows-Dhcp-Client', 'Microsoft-Windows-DHCPv6-Client' -Level 1, 2, 3)) {
    Add-Row $e.TimeCreated 'DHCP problem' 'DHCP' '' 'No address from the router' (Protect-Text $e.Message)
}
$dnsTimeouts = @(Get-Events -LogName System -Provider 'Microsoft-Windows-DNS-Client' -Id 1014)
foreach ($e in $dnsTimeouts) { Add-Row $e.TimeCreated 'DNS timeout' 'DNS' '' 'Name lookup timed out' 'A name lookup timed out (name not shown)' }
foreach ($e in @(Get-Events -LogName System -Provider 'Tcpip' -Id 4199)) {
    Add-Row $e.TimeCreated 'IP conflict' 'TCP/IP' '' 'Another device has the same IP address' (Protect-Text $e.Message)
}

# ------------------------------------------------------------- offline stretches
$outages = New-Object System.Collections.Generic.List[object]
$connected = @{}
$offStart = $null
$npEvents = @(Get-Events -LogName 'Microsoft-Windows-NetworkProfile/Operational' -Id 10000, 10001 | Sort-Object TimeCreated)
foreach ($e in $npEvents) {
    $d = Get-EventData $e
    $key = if ($d['Name']) { $d['Name'] } else { '?' }
    if ($e.Id -eq 10000) {
        $connected[$key] = $true
        if ($offStart) {
            $outages.Add([pscustomobject]@{ Start = $offStart; End = $e.TimeCreated; Minutes = [math]::Round(($e.TimeCreated - $offStart).TotalMinutes, 1); AroundSleep = ((Test-AroundSleep $offStart) -or (Test-AroundSleep $e.TimeCreated)); Ongoing = $false })
            $offStart = $null
        }
    } else {
        [void]$connected.Remove($key)
        if ($connected.Count -eq 0 -and -not $offStart) { $offStart = $e.TimeCreated }
    }
}
if ($offStart) {
    $outages.Add([pscustomobject]@{ Start = $offStart; End = $now; Minutes = [math]::Round(($now - $offStart).TotalMinutes, 1); AroundSleep = (Test-AroundSleep $offStart); Ongoing = $true })
}

# ------------------------------------------------------------------- analysis
$counted  = @($rows | Where-Object { $IncludeSleep -or -not $_.AroundSleep })
$sleepCnt = @($rows | Where-Object { $_.AroundSleep }).Count
$realOut  = @($outages | Where-Object { ($IncludeSleep -or -not $_.AroundSleep) -and $_.Minutes -ge 0.5 })
function Get-Count([string]$Kind) { @($counted | Where-Object { $_.Kind -eq $Kind }).Count }

$wifiDrops  = @($counted | Where-Object { $_.Kind -eq 'Wi-Fi dropped' -and $_.Cause -ne 'You or an app disconnected' })
$wifiByYou  = @($counted | Where-Object { $_.Kind -eq 'Wi-Fi dropped' -and $_.Cause -eq 'You or an app disconnected' }).Count
$wifiFailed = @($counted | Where-Object { $_.Kind -eq 'Wi-Fi failed' })
$linkDowns  = @($counted | Where-Object { $_.Kind -eq 'Link down' })
$resets     = @($counted | Where-Object { $_.Kind -eq 'Adapter reset' })
$dhcp       = Get-Count 'DHCP problem'
$dns        = Get-Count 'DNS timeout'
$conflicts  = Get-Count 'IP conflict'

Write-Section 'Summary (while the PC was awake)'
'{0,-36}{1}' -f 'Wi-Fi drops', $wifiDrops.Count | Write-Host
'{0,-36}{1}' -f 'Wi-Fi disconnects by you or an app', $wifiByYou | Write-Host
'{0,-36}{1}' -f 'Wi-Fi failed connects', $wifiFailed.Count | Write-Host
'{0,-36}{1}' -f 'Cable / link drops', $linkDowns.Count | Write-Host
'{0,-36}{1}' -f 'Adapter resets and errors', ($resets.Count + (Get-Count 'Adapter warning')) | Write-Host
'{0,-36}{1}' -f 'DHCP (no address) problems', $dhcp | Write-Host
'{0,-36}{1}' -f 'DNS lookup timeouts', $dns | Write-Host
'{0,-36}{1}' -f 'IP address conflicts', $conflicts | Write-Host
$offMin = ($realOut | Measure-Object -Property Minutes -Sum).Sum
'{0,-36}{1} time(s), {2} min in total' -f 'No network at all', $realOut.Count, [math]::Round([double]$offMin, 1) | Write-Host
if ($sleepCnt -and -not $IncludeSleep) { Write-Host ("({0} more event(s) around sleep, wake or shutdown are not counted; -IncludeSleep counts them)" -f $sleepCnt) -ForegroundColor DarkGray }

Write-Section 'Adapters'
if (-not $adapters.Count) { Write-Host '(could not list network adapters)' }
foreach ($a in $adapters) {
    $na = $netAdapters[[string]$a.Name]
    $status = if ($na -and $na.Status) { [string]$na.Status } elseif ($a.NetEnabled) { 'Enabled' } else { 'Disabled' }
    $speed  = if ($na -and $na.LinkSpeed) { [string]$na.LinkSpeed } elseif ($a.Speed -and [double]$a.Speed -lt 1e12) { '{0} Mbps' -f [math]::Round([double]$a.Speed / 1e6) } else { '-' }
    $drv    = if ($na -and $na.DriverDate) { [string]$na.DriverDate } else { '-' }
    $pm     = $powerMgmt[[string]$a.Name]
    $label  = $svcToAdapter[[string]$a.ServiceName]
    Write-Host ('{0}' -f $label)
    Write-Host ('    Status {0}, speed {1}, driver date {2}, power saving may turn it off: {3}' -f $status, $speed, $drv, $(if ($pm) { $pm } else { 'unknown' }))
}

Write-Section 'Problems by day'
$daily = $counted | Where-Object { $_.Kind -ne 'DNS timeout' -and $_.Cause -ne 'You or an app disconnected' } | Group-Object { $_.Time.ToString('yyyy-MM-dd') }
$dayMap = @{}; foreach ($g in $daily) { $dayMap[$g.Name] = $g.Count }
for ($i = $Days - 1; $i -ge 0; $i--) {
    $day = $now.Date.AddDays(-$i)
    $c = [int]$dayMap[$day.ToString('yyyy-MM-dd')]
    $bar = '#' * [math]::Min($c, 50)
    Write-Host ('{0}  {1,4}  {2}' -f $day.ToString('ddd MMM dd'), $c, $bar)
}
Write-Host '(DNS timeouts and disconnects by you are left out of this chart)' -ForegroundColor DarkGray

Write-Section 'Why Wi-Fi disconnected'
$wifiAll = @($counted | Where-Object { $_.Kind -eq 'Wi-Fi dropped' })
if (-not $wifiAll.Count) { Write-Host 'No Wi-Fi disconnects.' }
foreach ($g in ($wifiAll | Group-Object Cause | Sort-Object Count -Descending)) {
    $ex = ($g.Group | Group-Object Detail | Sort-Object Count -Descending | Select-Object -First 1).Name
    Write-Host ('{0,4}  {1,-32} e.g. "{2}"' -f $g.Count, $g.Name, $ex)
}
$nets = @($wifiConnects.Keys) + @($counted | Where-Object { $_.Kind -like 'Wi-Fi*' } | ForEach-Object { $_.Network }) | Sort-Object -Unique
if ($nets.Count) {
    Write-Host ''
    Write-Host ('{0,-32}{1,9}{2,7}{3,8}' -f 'Network', 'Connects', 'Drops', 'Failed')
    foreach ($n in $nets) {
        $dr = @($wifiDrops  | Where-Object { $_.Network -eq $n }).Count
        $fl = @($wifiFailed | Where-Object { $_.Network -eq $n }).Count
        Write-Host ('{0,-32}{1,9}{2,7}{3,8}' -f $(if ($n.Length -gt 31) { $n.Substring(0, 31) } else { $n }), [int]$wifiConnects[$n], $dr, $fl)
    }
}

Write-Section 'Longest times with no network'
if (-not $realOut.Count) { Write-Host 'None while the PC was awake.' }
foreach ($o in ($realOut | Sort-Object Minutes -Descending | Select-Object -First 10)) {
    $end = if ($o.Ongoing) { 'still offline' } else { $o.End.ToString('HH:mm') }
    Write-Host ('{0} to {1}  {2,7} min' -f (Format-Time $o.Start), $end, $o.Minutes)
}

Write-Section ("Most recent problems (newest first, up to {0})" -f $Top)
$timeline = @($rows | Where-Object { $_.Kind -ne 'DNS timeout' -and ($IncludeSleep -or -not $_.AroundSleep -or $_.Kind -eq 'Wi-Fi dropped') } | Sort-Object Time -Descending | Select-Object -First $Top)
if (-not $timeline.Count) { Write-Host 'Nothing logged.' }
foreach ($r in $timeline) {
    $where = if ($r.Network) { $r.Network } else { $r.Source }
    $tag = if ($r.AroundSleep) { ' (sleep)' } else { '' }
    Write-Host ('{0}  {1,-15} {2,-24} {3}{4}' -f (Format-Time $r.Time), $r.Kind, $(if ($where.Length -gt 24) { $where.Substring(0, 24) } else { $where }), $r.Detail, $tag)
}

# --------------------------------------------------------------------- findings
$dropTotal = $wifiDrops.Count + $linkDowns.Count
if ($wifiDrops.Count -ge 2 * [math]::Max(1, [math]::Floor($Days / 7)) -and ($wifiDrops.Count / $Days) -ge 1) {
    $topCause = ($wifiDrops | Group-Object Cause | Sort-Object Count -Descending | Select-Object -First 1).Name
    $hint = switch ($topCause) {
        'Out of reach / weak signal'     { 'Most say the network went out of reach, which usually means weak signal: move closer, try the 5 GHz network if it was on 2.4 GHz (or the other way round through walls), or add a mesh node. Test-HomeNetwork.ps1 shows the signal right now.' }
        'Roaming between access points'  { 'Most happen while switching between access points or mesh nodes. If one network name covers both bands or several nodes, lowering "Roaming Aggressiveness" in the Wi-Fi adapter''s Advanced settings in Device Manager can help.' }
        'Adapter or driver'              { 'Most were dropped by the adapter or its driver: install the newest Wi-Fi driver from your PC maker or the chip maker (Get-DriverReport.ps1 shows its date).' }
        'Sign-in / security'             { 'Most are sign-in or security failures: forget the network and join it again, and check whether the router was switched to WPA3 or had its password changed.' }
        default                          { 'Look at the reasons in "Why Wi-Fi disconnected" and the timeline for a pattern.' }
    }
    Add-Finding ('Wi-Fi dropped {0} times in {1} days (about {2} a day) while the PC was awake. {3}' -f $wifiDrops.Count, $Days, [math]::Round($wifiDrops.Count / $Days, 1), $hint)
}
if ($wifiFailed.Count -ge 3) {
    $worst = ($wifiFailed | Group-Object Network | Sort-Object Count -Descending | Select-Object -First 1).Name
    Add-Finding ('Wi-Fi could not connect {0} times, most often to "{1}". That points to a saved password that changed, a router security change (for example to WPA3) or very weak signal; forget the network and join it again.' -f $wifiFailed.Count, $worst)
}
if ($linkDowns.Count -ge 2) {
    $worst = ($linkDowns | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 1).Name
    Add-Finding ('The cable connection went down {0} times on {1}. That is usually the cable, the port on the router or switch, or power saving: try another cable and port first.' -f $linkDowns.Count, $worst)
}
if ($resets.Count -ge 1) {
    Add-Finding ('A network adapter reported {0} reset or error event(s). An updated driver from the PC or chip maker usually fixes repeated resets.' -f $resets.Count)
}
if ($dropTotal -ge 1) {
    foreach ($a in $adapters) {
        if ($powerMgmt[[string]$a.Name] -eq 'Enabled' -and $a.Name -notmatch 'Bluetooth') {
            Add-Finding ('Windows is allowed to turn off "{0}" to save power. If drops happen after the PC sits idle, untick "Allow the computer to turn off this device to save power" in Device Manager > the adapter > Power Management.' -f $a.Name)
        }
    }
}
if ($dhcp -ge 1) {
    Add-Finding ('The PC failed to get or renew an address from the router {0} time(s). That happens when the router is rebooting, overloaded or out of addresses; restarting the router or reserving an address for this PC helps.' -f $dhcp)
}
if ($dns -ge 20 -and $dropTotal -le 2) {
    Add-Finding ('Name lookups timed out {0} times while the connection itself mostly stayed up. That points to the DNS server rather than Wi-Fi or the cable; Test-HomeNetwork.ps1 compares DNS speed.' -f $dns)
}
if ($conflicts -ge 1) {
    Add-Finding ('Windows saw another device using this PC''s IP address {0} time(s). Remove any fixed IP set on a device by hand, or reserve addresses in the router instead.' -f $conflicts)
}
$hourly = @($counted | Where-Object { $_.Kind -in 'Wi-Fi dropped', 'Link down', 'DHCP problem' -and $_.Cause -ne 'You or an app disconnected' })
if ($hourly.Count -ge 4) {
    $h = $hourly | Group-Object { $_.Time.Hour } | Sort-Object Count -Descending | Select-Object -First 1
    if ($h.Count / $hourly.Count -ge 0.5) {
        Add-Finding ('{0} of {1} drops happened between {2:00}:00 and {2:00}:59. A pattern like that usually means something scheduled, such as a router''s automatic reboot or firmware update, or a nightly backup.' -f $h.Count, $hourly.Count, [int]$h.Name)
    }
}
$longest = $realOut | Sort-Object Minutes -Descending | Select-Object -First 1
if ($longest -and $longest.Minutes -ge 5) {
    Add-Finding ('The longest time with no network at all was {0} minutes, starting {1}.' -f $longest.Minutes, (Format-Time $longest.Start))
}
foreach ($le in $logErrors) { Add-Finding ("Could not read a log ({0}). Run as administrator to include it." -f $le) }
if (-not $findings.Count) {
    if ($rows.Count -eq 0) { Add-Finding ('No network drops were logged in the last {0} days.' -f $Days) }
    else { Add-Finding ('Nothing stands out: the few drops logged look normal (sleep, wake, or you switching networks).') }
}

Write-Section 'Findings'
$i = 0
foreach ($f in $findings) { $i++; Write-Host ('{0}. {1}' -f $i, $f) }

# -------------------------------------------------------------------------- CSV
if ($CsvPath) {
    $out = @($rows | Sort-Object Time | Select-Object @{ n = 'Time'; e = { $_.Time.ToString('yyyy-MM-dd HH:mm:ss') } }, Kind, Source, Network, Cause, Detail, AroundSleep)
    $out += @($outages | ForEach-Object { [pscustomobject]@{ Time = $_.Start.ToString('yyyy-MM-dd HH:mm:ss'); Kind = 'No network'; Source = 'NetworkProfile'; Network = ''; Cause = $(if ($_.Ongoing) { 'Still offline' } else { 'Offline' }); Detail = ('{0} min' -f $_.Minutes); AroundSleep = $_.AroundSleep } })
    $out | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host ("Saved {0} row(s) to {1}" -f $out.Count, $CsvPath) -ForegroundColor Green
}
