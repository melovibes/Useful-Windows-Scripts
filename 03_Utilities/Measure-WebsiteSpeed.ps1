<#
.SYNOPSIS
    Measure-WebsiteSpeed.ps1 - Times each step of loading a website (DNS
    lookup, connect, TLS handshake, server wait, download) so you can tell
    whether a slow site is your DNS, your connection or the site itself.
    Read-only.

.DESCRIPTION
    "This site is slow" can mean five different things. This script opens
    the page the way a browser starts to, times every step separately, and
    repeats it a few times so one bad attempt doesn't fool you:

      DNS          turning the name into an address (your DNS server)
      Connect      the TCP handshake (network distance and Wi-Fi quality)
      TLS          the HTTPS handshake (distance, plus anything that
                   inspects HTTPS traffic such as antivirus web shields or
                   a corporate proxy)
      Server wait  from sending the request to the first byte back (the
                   site's own server; usually not your connection)
      Download     the rest of the page (your bandwidth, for big pages)

    For each URL it shows the address it used (IPv4 or IPv6), the HTTP
    status and any redirect, the TLS version and certificate expiry, then
    the minimum, median and maximum of each step and plain-English
    findings that point at the slow part. With more than one URL it ends
    with a side-by-side comparison.

    It connects directly, even if Windows has a proxy set, and it only
    downloads the single URL (no images or scripts), so it measures the
    network and the server rather than the whole page render.

    Safety level : READ-ONLY. Changes nothing on the PC. Only contacts the
                   URLs you pass (plus the redirect target with
                   -FollowRedirect) and looks the names up with your normal
                   DNS. Writes nothing unless you pass -CsvPath.
    Admin        : Not required.

.PARAMETER Url
    One or more web addresses to test (required). "https://" is added if
    you leave it off.

.PARAMETER Count
    How many times to time each URL (default 5).

.PARAMETER TimeoutSec
    Give up on a step after this many seconds (default 10).

.PARAMETER IPv4
    Only use IPv4 addresses.

.PARAMETER IPv6
    Only use IPv6 addresses.

.PARAMETER FollowRedirect
    If the URL redirects, test the final address instead (up to 5 hops).

.PARAMETER MaxKB
    Stop downloading after this many KB per attempt (default 5120).

.PARAMETER SlowServerMs
    Call the server slow when its median wait is above this (default 800).

.PARAMETER CsvPath
    Save every timed attempt to a CSV.

.EXAMPLE
    .\Measure-WebsiteSpeed.ps1 -Url example.com

.EXAMPLE
    .\Measure-WebsiteSpeed.ps1 -Url https://www.microsoft.com, https://www.wikipedia.org -Count 10 -FollowRedirect -CsvPath "$env:USERPROFILE\Desktop\site-speed.csv"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Url,
    [ValidateRange(1, 100)][int]$Count = 5,
    [ValidateRange(1, 120)][int]$TimeoutSec = 10,
    [switch]$IPv4,
    [switch]$IPv6,
    [switch]$FollowRedirect,
    [ValidateRange(1, 1048576)][int]$MaxKB = 5120,
    [int]$SlowServerMs = 800,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
# Accept 'a,b' as one argument too (powershell -File passes it that way)
$Url = @($Url | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
if ($IPv4 -and $IPv6) { throw 'Use -IPv4 or -IPv6, not both.' }
$timeoutMs = $TimeoutSec * 1000
$onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or ((Get-Variable IsWindows -ErrorAction SilentlyContinue) -and $IsWindows)

function Get-Median([double[]]$v) {
    if (-not $v -or $v.Count -eq 0) { return $null }
    $s = $v | Sort-Object
    $n = $s.Count
    if ($n % 2) { return [math]::Round($s[[int][math]::Floor($n / 2)], 1) }
    return [math]::Round(($s[$n / 2 - 1] + $s[$n / 2]) / 2, 1)
}

function ConvertTo-Uri([string]$u) {
    if ($u -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $u = 'https://' + $u }
    $uri = [Uri]$u
    if ($uri.Scheme -notin 'http', 'https') { throw "Only http and https are supported: $u" }
    return $uri
}

# One timed attempt. Returns an object with every phase in milliseconds.
function Measure-Once([Uri]$uri) {
    $r = [ordered]@{
        Url = $uri.AbsoluteUri; Address = ''; Family = ''; Ok = $false; Error = ''
        DnsMs = $null; ConnectMs = $null; TlsMs = $null; ServerWaitMs = $null; DownloadMs = $null; TotalMs = $null
        Status = $null; Location = ''; Bytes = 0; TlsVersion = ''; CertSubject = ''; CertIssuer = ''; CertExpires = $null; CertErrors = ''
    }
    $client = $null; $stream = $null
    $total = [Diagnostics.Stopwatch]::StartNew()
    try {
        $hostName = $uri.DnsSafeHost
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $ipLiteral = $null
        if ([Net.IPAddress]::TryParse($hostName, [ref]$ipLiteral)) { $addrs = @($ipLiteral) }
        else {
            $task = [Net.Dns]::GetHostAddressesAsync($hostName)
            if (-not $task.Wait($timeoutMs)) { throw "DNS lookup timed out after $TimeoutSec s" }
            $addrs = @($task.Result)
        }
        $r.DnsMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        if ($IPv4) { $addrs = @($addrs | Where-Object { $_.AddressFamily -eq 'InterNetwork' }) }
        if ($IPv6) { $addrs = @($addrs | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' }) }
        if ($addrs.Count -eq 0) { throw 'No usable address found for this name' }
        $ip = $addrs[0]
        $r.Address = $ip.ToString()
        $r.Family = if ($ip.AddressFamily -eq 'InterNetworkV6') { 'IPv6' } else { 'IPv4' }

        $client = New-Object Net.Sockets.TcpClient($ip.AddressFamily)
        $client.NoDelay = $true
        $sw.Restart()
        $ct = $client.ConnectAsync($ip, $uri.Port)
        try { $done = $ct.Wait($timeoutMs) } catch { $ie = $_.Exception; while ($ie.InnerException) { $ie = $ie.InnerException }; throw ('Connect failed: ' + $ie.Message) }
        if (-not $done) { throw "Connect timed out after $TimeoutSec s" }
        $r.ConnectMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        $stream = $client.GetStream()
        $stream.ReadTimeout = $timeoutMs; $stream.WriteTimeout = $timeoutMs

        if ($uri.Scheme -eq 'https') {
            $script:certErr = 'None'
            $cb = [Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $script:certErr = [string]$e; $true }
            $ssl = New-Object Net.Security.SslStream($stream, $false, $cb)
            $ssl.ReadTimeout = $timeoutMs; $ssl.WriteTimeout = $timeoutMs
            $sw.Restart()
            $ssl.AuthenticateAsClient($hostName)
            $r.TlsMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            $r.TlsVersion = [string]$ssl.SslProtocol
            $r.CertErrors = $script:certErr
            if ($ssl.RemoteCertificate) {
                $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
                $r.CertSubject = $cert.GetNameInfo('SimpleName', $false)
                $r.CertIssuer = $cert.GetNameInfo('SimpleName', $true)
                $r.CertExpires = $cert.NotAfter
            }
            $stream = $ssl
        }

        $hostHeader = $uri.Host
        if (-not $uri.IsDefaultPort) { $hostHeader += ':' + $uri.Port }
        $req = "GET $($uri.PathAndQuery) HTTP/1.1`r`nHost: $hostHeader`r`nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Measure-WebsiteSpeed/1.0`r`nAccept: */*`r`nAccept-Encoding: identity`r`nConnection: close`r`n`r`n"
        $bytes = [Text.Encoding]::ASCII.GetBytes($req)
        $sw.Restart()
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        $buf = New-Object byte[] 65536
        $n = $stream.Read($buf, 0, $buf.Length)
        if ($n -le 0) { throw 'The server closed the connection without answering' }
        $r.ServerWaitMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        $head = [Text.Encoding]::ASCII.GetString($buf, 0, [math]::Min($n, 8192))
        $got = [long]$n; $limit = [long]$MaxKB * 1024
        $sw.Restart()
        while ($got -lt $limit) {
            $n = $stream.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $got += $n
            if ($head.Length -lt 8192) { $head += [Text.Encoding]::ASCII.GetString($buf, 0, [math]::Min($n, 8192)) }
        }
        $r.DownloadMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        $r.Bytes = $got
        if ($head -match '^HTTP/[\d.]+ (\d{3})') { $r.Status = [int]$Matches[1] }
        if ($head -match "(?im)^Location:\s*(\S+)") { $r.Location = $Matches[1] }
        $r.Ok = $true
    }
    catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
        $r.Error = ($msg -replace '\s+', ' ').Trim()
    }
    finally {
        if ($stream) { try { $stream.Dispose() } catch {} }
        if ($client) { try { $client.Dispose() } catch {} }
        $r.TotalMs = [math]::Round($total.Elapsed.TotalMilliseconds, 1)
    }
    return [pscustomobject]$r
}

function Format-Ms($v) { if ($null -eq $v) { '-' } else { '{0:N0}' -f $v } }

# Does Windows have a proxy set? This script bypasses it, browsers don't.
$proxyNote = $null
if ($onWindows) {
    try {
        $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        if (($p.PSObject.Properties['ProxyEnable'] -and $p.ProxyEnable -eq 1) -or $p.PSObject.Properties['AutoConfigURL']) { $proxyNote = 'Windows has a proxy or proxy script set. This test connects directly, so your browser (which uses the proxy) may be faster or slower than these numbers.' }
    } catch {}
}

$allRuns = New-Object System.Collections.Generic.List[object]
$summary = New-Object System.Collections.Generic.List[object]

foreach ($u in $Url) {
    try { $uri = ConvertTo-Uri $u } catch { Write-Warning $_.Exception.Message; continue }

    if ($FollowRedirect) {
        for ($hop = 0; $hop -lt 5; $hop++) {
            $probe = Measure-Once $uri
            if (-not ($probe.Ok -and $probe.Status -ge 300 -and $probe.Status -lt 400 -and $probe.Location)) { break }
            $next = New-Object Uri($uri, $probe.Location)
            if ($next.Scheme -notin 'http', 'https' -or $next.AbsoluteUri -eq $uri.AbsoluteUri) { break }
            Write-Host ("  Redirect: {0} -> {1}" -f $uri.AbsoluteUri, $next.AbsoluteUri) -ForegroundColor DarkGray
            $uri = $next
        }
    }

    Write-Host ''
    Write-Host ("=== {0}  ({1} attempts) ===" -f $uri.AbsoluteUri, $Count) -ForegroundColor Cyan
    $runs = @()
    for ($i = 1; $i -le $Count; $i++) {
        $one = Measure-Once $uri
        $one | Add-Member -NotePropertyName Attempt -NotePropertyValue $i
        $runs += $one; $allRuns.Add($one)
        if (-not $one.Ok) { Write-Host ("  Attempt {0} failed: {1}" -f $i, $one.Error) -ForegroundColor Yellow }
    }
    $ok = @($runs | Where-Object Ok)
    $findings = New-Object System.Collections.Generic.List[string]

    if ($ok.Count -eq 0) {
        $err = ($runs | Group-Object Error | Sort-Object Count -Descending | Select-Object -First 1).Name
        Write-Host "  Every attempt failed: $err" -ForegroundColor Red
        if ($err -match 'DNS|name|host') { $findings.Add('The name could not be looked up. Check the spelling, then run Test-HomeNetwork.ps1 to check your DNS servers.') }
        elseif ($err -match 'timed out') { $findings.Add('Nothing answered in time. The site may be down, or a firewall, VPN or router is blocking it. Try another site to compare.') }
        else { $findings.Add('The site could not be reached. Try it in a browser and on another device to see if it is this PC or the site.') }
        $summary.Add([pscustomobject]@{ Url = $uri.AbsoluteUri; Status = 'Failed'; DNS = '-'; Connect = '-'; TLS = '-'; ServerWait = '-'; Total = '-' })
    }
    else {
        $f = $ok[0]
        $statusText = if ($f.Status) { [string]$f.Status } else { '?' }
        Write-Host ("  Address    : {0} ({1})" -f $f.Address, $f.Family)
        Write-Host ("  HTTP status: {0}{1}" -f $statusText, $(if ($f.Location) { "  -> $($f.Location)" } else { '' }))
        if ($uri.Scheme -eq 'https') {
            $days = if ($f.CertExpires) { [int]($f.CertExpires - (Get-Date)).TotalDays } else { $null }
            Write-Host ("  TLS        : {0}, certificate for {1} from {2}, expires {3} ({4} days)" -f $f.TlsVersion, $f.CertSubject, $f.CertIssuer, $(if ($f.CertExpires) { $f.CertExpires.ToString('yyyy-MM-dd') } else { '?' }), $days)
        }
        Write-Host ("  Downloaded : {0:N0} KB per attempt{1}" -f ($f.Bytes / 1KB), $(if ($f.Bytes -ge [long]$MaxKB * 1024) { " (stopped at -MaxKB $MaxKB)" } else { '' }))

        $phases = 'DnsMs', 'ConnectMs', 'TlsMs', 'ServerWaitMs', 'DownloadMs', 'TotalMs'
        $labels = @{ DnsMs = 'DNS lookup'; ConnectMs = 'Connect'; TlsMs = 'TLS handshake'; ServerWaitMs = 'Server wait'; DownloadMs = 'Download'; TotalMs = 'Total' }
        $med = @{}
        $table = foreach ($ph in $phases) {
            $vals = [double[]]@($ok | ForEach-Object { $_.$ph } | Where-Object { $null -ne $_ })
            if ($vals.Count -eq 0) { continue }
            $m = Get-Median $vals; $med[$ph] = $m
            [pscustomobject]@{ Step = $labels[$ph]; 'Min ms' = Format-Ms (($vals | Measure-Object -Minimum).Minimum); 'Median ms' = Format-Ms $m; 'Max ms' = Format-Ms (($vals | Measure-Object -Maximum).Maximum) }
        }
        $table | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

        # Findings
        $firstDns = $ok[0].DnsMs
        if ($firstDns -gt 200) { $findings.Add(("The first DNS lookup took {0:N0} ms (later ones come from the cache). A slow DNS server makes every new site feel slow; run Test-HomeNetwork.ps1 to compare your DNS servers." -f $firstDns)) }
        elseif ($med['DnsMs'] -gt 50) { $findings.Add(("DNS lookups take {0:N0} ms even when cached, which is unusual. Check for a VPN, security app or slow DNS server." -f $med['DnsMs'])) }
        $cMin = ($ok | Measure-Object ConnectMs -Minimum).Minimum; $cMax = ($ok | Measure-Object ConnectMs -Maximum).Maximum
        if ($med['ConnectMs'] -gt 150) { $findings.Add(("Connecting takes {0:N0} ms, so the server is far away or your connection has high latency. Nearby sites usually connect in under 50 ms." -f $med['ConnectMs'])) }
        if ($ok.Count -ge 3 -and $cMax -gt 100 -and $cMax -gt 3 * $cMin) { $findings.Add(("Connect time jumps around ({0:N0} to {1:N0} ms). That's typical of weak Wi-Fi or a busy connection; try a cable or move closer to the access point." -f $cMin, $cMax)) }
        if ($med.ContainsKey('TlsMs') -and $med['TlsMs'] -gt 200 -and $med['TlsMs'] -gt 3 * [math]::Max($med['ConnectMs'], 1)) { $findings.Add(("The HTTPS handshake ({0:N0} ms) is much slower than the connection itself. Antivirus web or HTTPS scanning, a VPN or a proxy can cause this." -f $med['TlsMs'])) }
        if ($med['ServerWaitMs'] -gt $SlowServerMs) { $findings.Add(("The server takes {0:N0} ms to start answering, while the network steps are fine. The slowness is the site, not your PC or connection." -f $med['ServerWaitMs'])) }
        $big = @($ok | Where-Object { $_.Bytes -ge 512KB -and $_.DownloadMs -gt 0 })
        if ($big.Count) {
            $mbps = Get-Median ([double[]]@($big | ForEach-Object { ($_.Bytes * 8 / 1e6) / ($_.DownloadMs / 1000) }))
            Write-Host ("  Download speed: about {0:N1} Mbps (one connection)" -f $mbps)
            if ($mbps -lt 10) { $findings.Add(("Downloads run at about {0:N1} Mbps on one connection. If your plan is much faster, check Wi-Fi signal or other devices using the connection." -f $mbps)) }
        }
        if ($ok.Count -lt $runs.Count) { $findings.Add(("{0} of {1} attempts failed. Intermittent failures usually mean Wi-Fi drops, an overloaded router or a flaky site." -f ($runs.Count - $ok.Count), $runs.Count)) }
        if ($f.Status -ge 300 -and $f.Status -lt 400 -and -not $FollowRedirect) { $findings.Add("The address redirects to $($f.Location). Use -FollowRedirect to time the real page; every redirect adds a round of waiting.") }
        if ($f.Status -ge 400) { $findings.Add("The server answered with HTTP $($f.Status), an error, so the timing may not reflect the normal page.") }
        if ($f.CertErrors -and $f.CertErrors -ne 'None') { $findings.Add("Certificate problem: $($f.CertErrors). A browser would warn about this site. If it happens on every HTTPS site, something on this PC or network is intercepting HTTPS.") }
        if ($f.CertExpires -and ($f.CertExpires - (Get-Date)).TotalDays -lt 14) { $findings.Add(("The site's certificate expires on {0:yyyy-MM-dd}." -f $f.CertExpires)) }
        if ($findings.Count -eq 0) { $findings.Add('Nothing stands out: DNS, connection and server all look healthy for this site.') }

        $summary.Add([pscustomobject]@{ Url = $uri.AbsoluteUri; Status = $statusText; DNS = Format-Ms $firstDns; Connect = Format-Ms $med['ConnectMs']; TLS = $(if ($med.ContainsKey('TlsMs')) { Format-Ms $med['TlsMs'] } else { '-' }); ServerWait = Format-Ms $med['ServerWaitMs']; Total = Format-Ms $med['TotalMs'] })
    }

    Write-Host '  Findings:' -ForegroundColor Cyan
    $k = 1; foreach ($line in $findings) { Write-Host ("   {0}. {1}" -f $k, $line); $k++ }
}

if ($summary.Count -gt 1) {
    Write-Host ''
    Write-Host '=== Comparison (median ms; DNS is the first, uncached lookup) ===' -ForegroundColor Cyan
    $summary | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
}
if ($proxyNote) { Write-Host ''; Write-Host "Note: $proxyNote" -ForegroundColor DarkYellow }

if ($CsvPath) {
    $allRuns | Select-Object Url, Attempt, Ok, Error, Address, Family, Status, Location, DnsMs, ConnectMs, TlsMs, ServerWaitMs, DownloadMs, TotalMs, Bytes, TlsVersion, CertSubject, CertIssuer, CertExpires, CertErrors |
        Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Saved $($allRuns.Count) attempts to $CsvPath"
}
