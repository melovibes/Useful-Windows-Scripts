<#
.SYNOPSIS
    Get-DnsReport.ps1 - Shows which DNS servers this PC really uses and who
    they belong to, whether DNS is encrypted, whether a browser bypasses it,
    and whether the hosts file or DNS settings have been tampered with.
    Read-only.

.DESCRIPTION
    Answers "who answers my DNS lookups?", "why does my Pi-hole not see this
    PC?" and "has something changed my DNS?". Malware and adware often
    change DNS or the hosts file to send you to fake sites or to stop
    antivirus updates, and browsers can quietly use their own encrypted DNS
    that skips your router or ad blocker.

    It checks:

      DNS servers   Every connected adapter's IPv4 and IPv6 DNS servers,
                    who each one is (your router, another device on your
                    network, this PC, Tailscale, a well-known provider such
                    as Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS,
                    Control D or CleanBrowsing, or an unknown public
                    server), whether it was set by hand or handed out by
                    the router (DHCP), and whether Windows encrypts it
                    (DNS over HTTPS)
      Encrypted DNS Windows DoH settings and policy, plus the secure-DNS
                    setting in Chrome, Edge, Brave, Vivaldi and Firefox,
                    including browser policies
      Hosts file    Where Windows reads it from (malware can move it), size,
                    last change, read-only flag, entries that block names,
                    entries that point real websites somewhere else, entries
                    that block Windows Update or antivirus sites, entries
                    that break the "No internet" check, entries hidden far
                    down or far to the right, and blocks added by
                    Set-FocusMode.ps1 or Block-Distractions.ps1
      Rules         Name Resolution Policy Table (NRPT) rules that send some
                    or all names to specific servers, the DNS suffix search
                    list and the DNS Client service

    With -Test it also asks each DNS server in use to look up a few names
    and a made-up name, to time them, catch servers that answer made-up
    names with an ad page (NXDOMAIN hijacking) and show names a filter
    blocks. -CompareServer adds one server you choose to compare against.

    Each row is rated OK, Info, Warn or Risk, and it ends with numbered
    findings, worst first, with fixes you apply yourself.

    Safety level : READ-ONLY. Changes nothing. Makes no network calls unless
                   you pass -Test, and then only DNS lookups to the servers
                   this PC already uses (plus -CompareServer if you name
                   one). Writes nothing unless you pass -CsvPath. Browser
                   templates are shown as host names only.
    Admin        : Not required.

.PARAMETER Test
    Run live DNS lookups against each DNS server this PC uses.

.PARAMETER CompareServer
    With -Test, also look up the same names on this server (for example
    1.1.1.1) and show the answers side by side.

.PARAMETER TestName
    Names to look up with -Test. Default www.microsoft.com, www.wikipedia.org,
    github.com.

.PARAMETER ShowHosts
    List every active hosts file entry, not just the flagged ones.

.PARAMETER HostsPath
    Check a different hosts file, for example a backup copy.

.PARAMETER CsvPath
    Also save every row with its details to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-DnsReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-DnsReport.ps1 -Test -CompareServer 1.1.1.1 -CsvPath "$env:USERPROFILE\Desktop\dns.csv"
#>
[CmdletBinding()]
param(
    [switch]$Test,
    [string]$CompareServer,
    [string[]]$TestName = @('www.microsoft.com', 'www.wikipedia.org', 'github.com'),
    [switch]$ShowHosts,
    [string]$HostsPath,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

$rank = @{ OK = 0; Info = 1; Warn = 2; Risk = 3 }
$colors = @{ OK = 'Green'; Info = 'Cyan'; Warn = 'Yellow'; Risk = 'Red' }
$findings = New-Object System.Collections.Generic.List[object]
$rows = New-Object System.Collections.Generic.List[object]
function Add-Finding { param([string]$Status, [string]$Text, [string]$Fix)
    $findings.Add([pscustomobject]@{ Status = $Status; Text = $Text; Fix = $Fix }) }
function Add-Row { param([string]$Section, [string]$Item, [string]$Status, [string]$Detail)
    $rows.Add([pscustomobject]@{ Section = $Section; Item = $Item; Status = $Status; Detail = $Detail }) }
function Write-Section([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor White }
function Write-Line([string]$Status, [string]$Text) { Write-Host ('  {0,-5} {1}' -f $Status, $Text) -ForegroundColor $colors[$Status] }
function P($o, [string]$n) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n } return $null }

$HKCU = 'Registry::HKEY_CURRENT_USER'
$HKLM = 'Registry::HKEY_LOCAL_MACHINE'
function Get-RegValue([string]$Path, [string]$Name = '') {
    try { $k = Get-Item -LiteralPath $Path -ErrorAction Stop } catch { return $null }
    try { return $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } catch { return $null }
}
function Expand-Path([string]$p) { if (-not $p) { return '' } return [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"')) }
function Get-HostOnly([string]$url) { try { return ([uri]$url).Host } catch { return '(unreadable)' } }

# ---------------------------------------------------------------- address helpers
# Known public resolvers. A value ending in '.' or ':' is a prefix.
$KnownDns = @(
    @('1.1.1.1', 'Cloudflare', 'no filtering'), @('1.0.0.1', 'Cloudflare', 'no filtering'),
    @('1.1.1.2', 'Cloudflare for Families', 'blocks malware'), @('1.0.0.2', 'Cloudflare for Families', 'blocks malware'),
    @('1.1.1.3', 'Cloudflare for Families', 'blocks malware and adult sites'), @('1.0.0.3', 'Cloudflare for Families', 'blocks malware and adult sites'),
    @('8.8.8.8', 'Google Public DNS', 'no filtering'), @('8.8.4.4', 'Google Public DNS', 'no filtering'),
    @('9.9.9.9', 'Quad9', 'blocks malware'), @('149.112.112.112', 'Quad9', 'blocks malware'),
    @('208.67.222.222', 'OpenDNS', 'filtering depends on your account'), @('208.67.220.220', 'OpenDNS', 'filtering depends on your account'),
    @('208.67.222.123', 'OpenDNS FamilyShield', 'blocks adult sites'), @('208.67.220.123', 'OpenDNS FamilyShield', 'blocks adult sites'),
    @('94.140.14.14', 'AdGuard DNS', 'blocks ads and trackers'), @('94.140.15.15', 'AdGuard DNS', 'blocks ads and trackers'),
    @('94.140.14.15', 'AdGuard DNS Family', 'blocks ads, trackers and adult sites'), @('94.140.15.16', 'AdGuard DNS Family', 'blocks ads, trackers and adult sites'),
    @('45.90.28.', 'NextDNS', 'filtering depends on your account'), @('45.90.30.', 'NextDNS', 'filtering depends on your account'),
    @('76.76.2.', 'Control D', 'filtering depends on your account'), @('76.76.10.', 'Control D', 'filtering depends on your account'),
    @('185.228.168.', 'CleanBrowsing', 'family filtering'), @('185.228.169.', 'CleanBrowsing', 'family filtering'),
    @('2606:4700:4700::', 'Cloudflare', 'see the IPv4 address for filtering'),
    @('2001:4860:4860::8888', 'Google Public DNS', 'no filtering'), @('2001:4860:4860::8844', 'Google Public DNS', 'no filtering'),
    @('2620:fe::', 'Quad9', 'blocks malware'),
    @('2620:119:35::35', 'OpenDNS', 'filtering depends on your account'), @('2620:119:53::53', 'OpenDNS', 'filtering depends on your account'),
    @('2a10:50c0::', 'AdGuard DNS', 'blocks ads and trackers'),
    @('2a07:a8c0:', 'NextDNS', 'filtering depends on your account'), @('2a07:a8c1:', 'NextDNS', 'filtering depends on your account')
)
function Get-NormalIp([string]$ip) {
    $s = ([string]$ip).Trim() -replace '%.*$', ''
    $a = $null
    if ([System.Net.IPAddress]::TryParse($s, [ref]$a)) { return $a.ToString().ToLowerInvariant() }
    return $s.ToLowerInvariant()
}
function Get-KnownDns([string]$ip) {
    $n = Get-NormalIp $ip
    foreach ($k in $KnownDns) {
        $p = $k[0]
        if (($p.EndsWith('.') -or $p.EndsWith(':')) -and $n.StartsWith($p)) { return ,$k }
        if ($n -eq $p) { return ,$k }
    }
    return $null
}
function Get-IpKind([string]$ip, [string[]]$Gateways = @()) {
    $n = Get-NormalIp $ip
    if (@($Gateways | ForEach-Object { Get-NormalIp $_ }) -contains $n) { return 'Router' }
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($n, [ref]$a)) { return 'Invalid' }
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $a.GetAddressBytes()
        if ($b[0] -eq 127) { return 'ThisPC' }
        if ($b[0] -eq 0) { return 'Invalid' }
        if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return 'LAN' }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return 'LinkLocal' }
        if ($n -eq '100.100.100.100') { return 'Tailscale' }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'CGNAT' }
        return 'Public'
    }
    if ($n -eq '::1') { return 'ThisPC' }
    if ($n -match '^fec0:0:0:ffff::[123]$') { return 'Placeholder' }
    if ($n -match '^fe[89ab]') { return 'LinkLocal' }
    if ($n -match '^f[cd]') { return 'LAN' }
    return 'Public'
}
function Test-BlockAddress([string]$ip) {
    $n = Get-NormalIp $ip
    return ($n -eq '0.0.0.0' -or $n -eq '::' -or $n -eq '::1' -or $n.StartsWith('127.'))
}
$vpnRx = 'VPN|WireGuard|Wintun|TAP-|OpenVPN|Tailscale|ZeroTier|NordLynx|Cisco AnyConnect|Fortinet|GlobalProtect|Pulse Secure|Juniper|Proton|Mullvad|Cloudflare WARP|PANGP'

# ================================================================ 1. DNS servers per adapter
Write-Section 'DNS servers in use'
$adapters = @(try { Get-NetAdapter -ErrorAction Stop | Where-Object { (P $_ 'Status') -eq 'Up' } } catch { @() })
$dnsAddr = @(try { Get-DnsClientServerAddress -ErrorAction Stop } catch { @() })
$ipcfg = @(try { Get-NetIPConfiguration -ErrorAction Stop } catch { @() })
$dohKnown = @(try { Get-DnsClientDohServerAddress -ErrorAction Stop } catch { @() })
$dohByIp = @{}
foreach ($d in $dohKnown) { $dohByIp[(Get-NormalIp (P $d 'ServerAddress'))] = $d }
$autoDoh = Get-RegValue "$HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" 'EnableAutoDoh'
$dohPolicy = Get-RegValue "$HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" 'DoHPolicy'

$servers = New-Object System.Collections.Generic.List[object]
foreach ($ad in $adapters) {
    $idx = P $ad 'ifIndex'; $alias = [string](P $ad 'Name'); $desc = [string](P $ad 'InterfaceDescription')
    $guid = [string](P $ad 'InterfaceGuid')
    $isVpn = ($desc -match $vpnRx -or $alias -match $vpnRx)
    $cfg = $ipcfg | Where-Object { (P $_ 'InterfaceIndex') -eq $idx } | Select-Object -First 1
    $gws = @()
    foreach ($g in @(P $cfg 'IPv4DefaultGateway') + @(P $cfg 'IPv6DefaultGateway')) { $nh = P $g 'NextHop'; if ($nh) { $gws += [string]$nh } }
    $static4 = [string](Get-RegValue "$HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" 'NameServer')
    $static6 = [string](Get-RegValue "$HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" 'NameServer')
    foreach ($e in @($dnsAddr | Where-Object { (P $_ 'InterfaceIndex') -eq $idx })) {
        $fam = if ([int](P $e 'AddressFamily') -eq 23) { 'IPv6' } else { 'IPv4' }
        $static = if ($fam -eq 'IPv6') { $static6 } else { $static4 }
        $staticList = @($static -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { Get-NormalIp $_ })
        foreach ($s in @(P $e 'ServerAddresses')) {
            if (-not $s) { continue }
            $n = Get-NormalIp $s
            $kind = Get-IpKind $n $gws
            $known = $null; if ($kind -eq 'Public') { $known = Get-KnownDns $n }
            $setBy = if ($staticList -contains $n) { 'by hand' } elseif ($isVpn) { 'VPN app' } else { 'router (DHCP)' }
            $status = 'OK'
            $who = switch ($kind) {
                'Router' { 'your router' }
                'LAN' { 'a device on your network (router, Pi-hole, AdGuard Home, home server)' }
                'ThisPC' { $status = 'Info'; 'this PC (a local DNS proxy: VPN, ad blocker, dnscrypt, Docker or WSL)' }
                'Tailscale' { $status = 'Info'; 'Tailscale MagicDNS' }
                'CGNAT' { $status = 'Info'; 'carrier/VPN shared address range' }
                'LinkLocal' { $status = 'Info'; 'link-local address' }
                'Placeholder' { $status = 'Info'; 'Windows placeholder (no real IPv6 DNS server)' }
                'Invalid' { $status = 'Warn'; 'not a valid address' }
                default {
                    if ($known) { "$($known[1]) ($($known[2]))" }
                    elseif ($setBy -eq 'by hand' -and -not $isVpn) { $status = 'Risk'; 'unknown public server, set by hand' }
                    elseif ($isVpn) { $status = 'Info'; 'VPN provider' }
                    else { $status = 'Info'; 'unknown public server, probably your internet provider' }
                }
            }
            # Encryption
            $enc = 'No'
            $dohKey = if ($fam -eq 'IPv6') { 'Doh6' } else { 'Doh' }
            $ifDoh = "$HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$guid\DohInterfaceSettings\$dohKey\$n"
            $flags = Get-RegValue $ifDoh 'DohFlags'
            if ($null -ne $flags -and [int64]$flags -ne 0) { $enc = 'Yes (set for this adapter)' }
            elseif ($dohByIp.ContainsKey($n)) {
                if ((P $dohByIp[$n] 'AutoUpgrade') -eq $true -or [string]$autoDoh -eq '2') { $enc = 'Auto (Windows upgrades it)' } else { $enc = 'Supported, not turned on' }
            }
            $servers.Add([pscustomobject]@{ Adapter = $alias; Description = $desc; Family = $fam; Server = $n; Kind = $kind; Known = $known; Who = $who;
                SetBy = $setBy; IsVpn = $isVpn; Encrypted = $enc; Status = $status })
            Add-Row 'DNS server' "$alias $fam $n" $status "$who; set $setBy; encrypted: $enc"
        }
    }
}
if ($adapters.Count -eq 0) {
    Write-Host '  Could not read network adapters (or none are connected).' -ForegroundColor Yellow
} else {
    Write-Host ('  {0,-5} {1,-22} {2,-4} {3,-28} {4,-14} {5,-26} {6}' -f 'State', 'Adapter', 'IP', 'Server', 'Set by', 'Encrypted', 'Who') -ForegroundColor DarkGray
    foreach ($s in $servers) {
        $a = if ($s.Adapter.Length -gt 22) { $s.Adapter.Substring(0, 21) + '~' } else { $s.Adapter }
        Write-Host ('  {0,-5} {1,-22} {2,-4} {3,-28} {4,-14} {5,-26} {6}' -f $s.Status, $a, ($s.Family -replace 'IP', ''), $s.Server, $s.SetBy, $s.Encrypted, $s.Who) -ForegroundColor $colors[$s.Status]
    }
    foreach ($ad in $adapters) {
        if (-not @($servers | Where-Object { $_.Adapter -eq [string](P $ad 'Name') -and $_.Kind -ne 'Placeholder' }).Count) {
            Write-Line 'Info' "$(P $ad 'Name'): no DNS servers"
        }
    }
}
$real = @($servers | Where-Object { $_.Kind -ne 'Placeholder' })
if ($adapters.Count -and $real.Count -eq 0) {
    Add-Finding 'Warn' 'No connected adapter has a DNS server, so names like websites cannot be looked up.' 'Set DNS back to Automatic (DHCP) in Settings > Network & internet > (your connection) > DNS server assignment > Edit, or restart your router.'
}
foreach ($s in @($servers | Where-Object { $_.Status -eq 'Risk' })) {
    Add-Finding 'Risk' "$($s.Adapter) uses DNS server $($s.Server), which was set by hand and is not your router, your network or a well-known DNS provider." "If you did not set it, change DNS back to Automatic (DHCP) in Settings > Network & internet > $($s.Adapter) > DNS server assignment > Edit, then run a full Microsoft Defender scan. Some malware changes DNS to send you to fake sites."
}
foreach ($s in @($servers | Where-Object { $_.Kind -eq 'Invalid' })) {
    Add-Finding 'Warn' "$($s.Adapter) has an invalid DNS server entry: $($s.Server)." 'Remove it in Settings > Network & internet > (your connection) > DNS server assignment > Edit.'
}
# IPv6 bypassing an IPv4 filter on the same adapter
foreach ($grp in @($real | Group-Object Adapter)) {
    $v4 = @($grp.Group | Where-Object { $_.Family -eq 'IPv4' })
    $v6 = @($grp.Group | Where-Object { $_.Family -eq 'IPv6' })
    $v4Filter = @($v4 | Where-Object { $_.Kind -eq 'LAN' -or $_.Kind -eq 'ThisPC' -or ($_.Known -and $_.Known[2] -match 'blocks|family|filtering depends') })
    if ($v4.Count -and $v6.Count -and $v4Filter.Count -eq $v4.Count) {
        $other = @($v6 | Where-Object { $_.Kind -ne 'LAN' -and $_.Kind -ne 'ThisPC' -and $_.Kind -ne 'LinkLocal' -and -not ($_.Known -and $v4Filter[0].Known -and $_.Known[1] -eq $v4Filter[0].Known[1]) })
        if ($other.Count) {
            Add-Finding 'Warn' "$($grp.Name) sends IPv4 lookups to $($v4[0].Server) ($($v4[0].Who)) but also has IPv6 DNS server(s) $(($other | ForEach-Object { $_.Server }) -join ', '). Windows can use either, so lookups can skip your filter or ad blocker." 'Set the same DNS for IPv6 on this adapter, or stop your router from advertising its own IPv6 DNS server (often called RDNSS or "IPv6 DNS" in router settings).'
        }
    }
}
$canEncrypt = @($real | Where-Object { $_.Encrypted -eq 'Supported, not turned on' })
if ($canEncrypt.Count) {
    $list = ($canEncrypt | ForEach-Object { "$($_.Server) ($($_.Adapter))" } | Select-Object -Unique) -join ', '
    Add-Finding 'Info' "Your DNS provider supports encrypted DNS, but Windows sends lookups in plain text: $list." 'Turn it on in Settings > Network & internet > (your connection) > DNS server assignment > Edit > DNS over HTTPS: On (automatic template).'
}

# ================================================================ 2. Encrypted DNS (Windows policy + browsers)
Write-Section 'Encrypted DNS'
$pol = switch ([string]$dohPolicy) { '1' { 'not allowed by policy' } '2' { 'allowed by policy' } '3' { 'required by policy' } default { 'not set by policy' } }
$autoTxt = if ([string]$autoDoh -eq '2') { 'on' } else { 'off' }
Write-Line 'Info' "Windows: DNS over HTTPS $pol; automatic upgrade $autoTxt; $($dohKnown.Count) provider template(s) known to Windows"
Add-Row 'Encrypted DNS' 'Windows' 'Info' "DoH $pol; auto upgrade $autoTxt"
if ([string]$dohPolicy -eq '1') { Add-Finding 'Info' 'A policy turns off encrypted DNS (DNS over HTTPS) in Windows.' 'Normal on work PCs. On a home PC, check Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > Configure DNS over HTTPS.' }

$filtering = @($real | Where-Object { $_.Kind -eq 'LAN' -or $_.Kind -eq 'ThisPC' }).Count -gt 0
$browsers = @(
    @{ Name = 'Chrome'; Dir = @('Google', 'Chrome', 'User Data'); Pol = 'Google\Chrome' },
    @{ Name = 'Edge'; Dir = @('Microsoft', 'Edge', 'User Data'); Pol = 'Microsoft\Edge' },
    @{ Name = 'Brave'; Dir = @('BraveSoftware', 'Brave-Browser', 'User Data'); Pol = 'BraveSoftware\Brave' },
    @{ Name = 'Vivaldi'; Dir = @('Vivaldi', 'User Data'); Pol = 'Vivaldi' }
)
$bypass = New-Object System.Collections.Generic.List[string]
foreach ($b in $browsers) {
    $mode = $null; $tpl = $null; $src = 'browser setting'
    foreach ($hive in $HKLM, $HKCU) {
        $pm = Get-RegValue "$hive\SOFTWARE\Policies\$($b.Pol)" 'DnsOverHttpsMode'
        if ($pm) { $mode = [string]$pm; $tpl = [string](Get-RegValue "$hive\SOFTWARE\Policies\$($b.Pol)" 'DnsOverHttpsTemplates'); $src = 'policy'; break }
    }
    $installed = $false
    if ($env:LOCALAPPDATA) {
        $ls = [System.IO.Path]::Combine([string[]](@([string]$env:LOCALAPPDATA) + $b.Dir + @('Local State')))
        if ([System.IO.File]::Exists($ls)) {
            $installed = $true
            if (-not $mode) {
                try {
                    $j = [System.IO.File]::ReadAllText($ls) | ConvertFrom-Json
                    $d = P $j 'dns_over_https'
                    if ($d) { $mode = [string](P $d 'mode'); $tpl = [string](P $d 'templates') }
                } catch { }
            }
        }
    }
    if (-not $installed -and -not $mode) { continue }
    if (-not $mode) { $mode = 'automatic' }
    $tplHosts = @([string]$tpl -split '\s+' | Where-Object { $_ } | ForEach-Object { Get-HostOnly ($_ -replace '\{\?dns\}', '') } | Select-Object -Unique)
    if ($mode -eq 'secure') {
        $st = if ($filtering) { 'Warn' } else { 'Info' }
        $where = if ($tplHosts.Count) { $tplHosts -join ', ' } else { 'a provider you picked' }
        Write-Line $st "$($b.Name): always uses its own encrypted DNS ($where), set by $src"
        Add-Row 'Encrypted DNS' $b.Name $st "secure: $where ($src)"
        if ($filtering) { $bypass.Add("$($b.Name) ($where)") }
    } elseif ($mode -eq 'off') {
        Write-Line 'OK' "$($b.Name): secure DNS off, uses Windows DNS ($src)"
        Add-Row 'Encrypted DNS' $b.Name 'OK' "off ($src)"
    } else {
        Write-Line 'OK' "$($b.Name): automatic - encrypts only when your own DNS server supports it, so it still uses Windows DNS ($src)"
        Add-Row 'Encrypted DNS' $b.Name 'OK' "automatic ($src)"
    }
}
# Firefox
$ffPolicy = Get-RegValue "$HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" 'Enabled'
$ffProv = [string](Get-RegValue "$HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" 'ProviderURL')
if ($null -ne $ffPolicy) {
    $st = if ([int]$ffPolicy -eq 1 -and $filtering) { 'Warn' } else { 'Info' }
    $txt = if ([int]$ffPolicy -eq 1) { "on by policy ($(if ($ffProv) { Get-HostOnly $ffProv } else { 'default provider' }))" } else { 'off by policy' }
    Write-Line $st "Firefox: DNS over HTTPS $txt"
    Add-Row 'Encrypted DNS' 'Firefox policy' $st $txt
    if ($st -eq 'Warn') { $bypass.Add("Firefox ($txt)") }
}
$ffRoot = if ($env:APPDATA) { [System.IO.Path]::Combine([string]$env:APPDATA, 'Mozilla', 'Firefox', 'Profiles') } else { '' }
if ($ffRoot -and [System.IO.Directory]::Exists($ffRoot)) {
    foreach ($pd in [System.IO.Directory]::GetDirectories($ffRoot)) {
        $pf = [System.IO.Path]::Combine($pd, 'prefs.js')
        if (-not [System.IO.File]::Exists($pf)) { continue }
        $txt = [System.IO.File]::ReadAllText($pf)
        $m = [regex]::Match($txt, 'user_pref\("network\.trr\.mode",\s*(\d+)\)')
        $u = [regex]::Match($txt, 'user_pref\("network\.trr\.uri",\s*"([^"]*)"\)')
        $mode = if ($m.Success) { [int]$m.Groups[1].Value } else { 0 }
        $prov = if ($u.Success -and $u.Groups[1].Value) { Get-HostOnly $u.Groups[1].Value } else { 'Firefox default provider' }
        $leaf = [System.IO.Path]::GetFileName($pd)
        if ($mode -eq 2 -or $mode -eq 3) {
            $st = if ($filtering) { 'Warn' } else { 'Info' }
            $how = if ($mode -eq 3) { 'only' } else { 'first, Windows DNS as fallback' }
            Write-Line $st "Firefox ($leaf): uses its own encrypted DNS $how ($prov)"
            Add-Row 'Encrypted DNS' "Firefox $leaf" $st "trr mode $mode ($prov)"
            if ($filtering) { $bypass.Add("Firefox ($prov)") }
        } else {
            $txt2 = if ($mode -eq 5) { 'off' } else { 'default (Firefox may turn it on in some countries; check Settings > Privacy & Security > DNS over HTTPS)' }
            Write-Line 'OK' "Firefox ($leaf): DNS over HTTPS $txt2"
            Add-Row 'Encrypted DNS' "Firefox $leaf" 'OK' "trr mode $mode"
        }
    }
}
if ($bypass.Count) {
    Add-Finding 'Warn' "This PC uses a DNS server on your network or this PC (often a Pi-hole, AdGuard Home or another filter), but these browsers use their own encrypted DNS and skip it: $(($bypass | Select-Object -Unique) -join '; ')." 'Chrome/Edge/Brave: Settings > Privacy and security > Security > Use secure DNS: turn off or pick "With your current service provider". Firefox: Settings > Privacy & Security > DNS over HTTPS: Off or Default Protection.'
}

# ================================================================ 3. Hosts file
Write-Section 'Hosts file'
$root = ([string]$env:SystemRoot).TrimEnd('\'); if (-not $root) { $root = 'C:\Windows' }
$etcDefault = "$root\System32\drivers\etc"
$dbRaw = [string](Get-RegValue "$HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" 'DataBasePath')
$hostsFile = "$etcDefault\hosts"
if ($dbRaw) {
    $dbExp = (Expand-Path $dbRaw).TrimEnd('\')
    if ($dbExp.ToLowerInvariant() -ne $etcDefault.ToLowerInvariant()) {
        Write-Line 'Risk' "Windows reads the hosts file from $dbExp instead of $etcDefault"
        Add-Row 'Hosts file' 'Location' 'Risk' $dbExp
        Add-Finding 'Risk' "Windows has been told to read its hosts file from $dbExp instead of the normal $etcDefault. Malware does this to hide fake website entries." 'Set HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath back to %SystemRoot%\System32\drivers\etc (as admin), restart, and run a full Defender scan. Check the hosts file in the other folder too.'
        $hostsFile = "$dbExp\hosts"
    }
}
if ($HostsPath) { $hostsFile = $HostsPath }
$entries = New-Object System.Collections.Generic.List[object]
if (-not [System.IO.File]::Exists($hostsFile)) {
    Write-Line 'Info' "No hosts file at $hostsFile (Windows works fine without one)"
    Add-Row 'Hosts file' 'File' 'Info' 'missing'
} else {
    $fi = New-Object System.IO.FileInfo($hostsFile)
    $lines = @()
    try { $lines = @(Get-Content -LiteralPath $hostsFile -ErrorAction Stop) } catch { Write-Line 'Warn' "Could not read $hostsFile : $($_.Exception.Message)" }
    $ageDays = [math]::Round(((Get-Date) - $fi.LastWriteTime).TotalDays, 1)
    Write-Line 'Info' ("{0}: {1:N0} bytes, {2} lines, last changed {3:yyyy-MM-dd HH:mm} ({4} days ago){5}" -f $hostsFile, $fi.Length, $lines.Count, $fi.LastWriteTime, $ageDays, $(if ($fi.IsReadOnly) { ', read-only' } else { '' }))
    $sensitiveRx = '(^|\.)(microsoft|windows|windowsupdate|live|office|office365|microsoftonline|outlook|google|googleapis|gstatic|youtube|gmail|apple|icloud|amazon|paypal|facebook|instagram|github|chase|bankofamerica|wellsfargo|citi|capitalone|americanexpress|discover|usbank|coinbase|binance|kraken|steampowered|steamcommunity|discord|dropbox)\.[a-z.]+$|bank|login|signin|wallet'
    $securityRx = 'windowsupdate|update\.microsoft|delivery\.mp\.microsoft|wdcp\.microsoft|wd\.microsoft|definitionupdates|smartscreen|malwarebytes|avast|avg\.com|norton|symantec|kaspersky|eset\.com|bitdefender|mcafee|sophos|trendmicro|virustotal|sentinelone|crowdstrike|webroot|f-secure|emsisoft'
    $ncsiRx = '(^|\.)(msftconnecttest\.com|msftncsi\.com)$'
    $localRx = '^[^.]+$|\.(local|lan|home|home\.arpa|internal|localdomain|localhost|test|example|invalid|corp)$'
    $block = ''; $blankRun = 0; $lineNo = 0
    foreach ($raw in $lines) {
        $lineNo++
        $t = $raw.Trim()
        if ($t -match '^#\s*>>>\s*(\S+)\s+START') { $block = $matches[1]; continue }
        if ($t -match '^#\s*<<<\s*(\S+)\s+END') { $block = ''; continue }
        if ($t -eq '') { $blankRun++; continue }
        $body = ($t -replace '#.*$', '').Trim()
        if (-not $body) { $blankRun = 0; continue }
        $hidden = ($blankRun -ge 30) -or (($raw.Length - $raw.TrimStart().Length) -ge 60)
        $blankRun = 0
        $parts = @($body -split '\s+')
        if ($parts.Count -lt 2) { continue }
        $ip = $parts[0]
        foreach ($name in $parts[1..($parts.Count - 1)]) {
            $nm = $name.ToLowerInvariant().TrimEnd('.')
            $kind = if (Test-BlockAddress $ip) { if ($nm -match '^localhost$|^localhost\.localdomain$') { 'Local' } else { 'Block' } }
                    elseif ($nm -match $localRx) { 'Local' } else { 'Redirect' }
            $st = 'OK'; $why = ''
            if ($kind -eq 'Block' -and $nm -match $securityRx) { $st = 'Risk'; $why = 'blocks a Windows Update or security/antivirus site' }
            elseif ($kind -eq 'Block' -and $nm -match $ncsiRx) { $st = 'Warn'; $why = 'blocks the Windows internet check, so Windows shows "No internet"' }
            elseif ($kind -eq 'Redirect' -and $nm -match $sensitiveRx) { $st = 'Risk'; $why = "points a well-known or sign-in site to $ip" }
            elseif ($kind -eq 'Redirect' -and (Get-IpKind $ip) -eq 'Public') { $st = 'Warn'; $why = "points a public site to another public address ($ip)" }
            elseif ($kind -eq 'Redirect') { $st = 'Info'; $why = "points a public name to a local address ($ip) - normal for home labs and development" }
            if ($hidden) { if ($st -eq 'OK' -or $st -eq 'Info') { $st = 'Warn' }; $why = (@($why, 'hidden far down or far to the right in the file') | Where-Object { $_ }) -join '; ' }
            $entries.Add([pscustomobject]@{ Line = $lineNo; Address = $ip; Name = $nm; Kind = $kind; Block = $block; Status = $st; Why = $why })
        }
    }
    $blocked = @($entries | Where-Object { $_.Kind -eq 'Block' })
    $redir = @($entries | Where-Object { $_.Kind -eq 'Redirect' })
    $locals = @($entries | Where-Object { $_.Kind -eq 'Local' })
    Write-Line 'Info' "Active entries: $($entries.Count) ($($blocked.Count) blocked names, $($redir.Count) redirected names, $($locals.Count) local names)"
    foreach ($g in @($entries | Where-Object { $_.Block } | Group-Object Block)) {
        Write-Line 'Info' "$($g.Count) name(s) in a block added by $($g.Name).ps1"
    }
    Add-Row 'Hosts file' 'Summary' 'Info' "$($entries.Count) entries; $($blocked.Count) blocked; $($redir.Count) redirected; $($locals.Count) local; changed $ageDays days ago; read-only: $($fi.IsReadOnly)"
    $show = @(if ($ShowHosts) { $entries } else { $entries | Where-Object { $_.Status -ne 'OK' } })
    foreach ($e in @($show | Select-Object -First 200)) {
        $note = if ($e.Why) { " <- $($e.Why)" } else { '' }
        Write-Line $e.Status ("line {0,-5} {1,-16} {2}{3}" -f $e.Line, $e.Address, $e.Name, $note)
    }
    if ($show.Count -gt 200) { Write-Host "  ... and $($show.Count - 200) more (use -CsvPath to see all)" -ForegroundColor DarkGray }
    foreach ($e in $entries) {
        if ($e.Status -ne 'OK' -or $ShowHosts) {
            $tag = if ($e.Block) { " [$($e.Block)]" } else { '' }
            Add-Row 'Hosts entry' "line $($e.Line) $($e.Name)" $e.Status ("$($e.Address) $($e.Kind) $($e.Why)$tag").Trim()
        }
    }

    $sec = @($entries | Where-Object { $_.Status -eq 'Risk' -and $_.Kind -eq 'Block' })
    if ($sec.Count) { Add-Finding 'Risk' "The hosts file blocks $($sec.Count) Windows Update or security site(s): $((@($sec | Select-Object -First 5) | ForEach-Object { $_.Name }) -join ', '). Malware does this to stop antivirus and updates." 'If you did not add these, open Notepad as admin, edit the hosts file (see the path above) and delete those lines, then run a full Defender scan.' }
    $red = @($entries | Where-Object { $_.Status -eq 'Risk' -and $_.Kind -eq 'Redirect' })
    if ($red.Count) { Add-Finding 'Risk' "The hosts file sends $($red.Count) well-known or sign-in site(s) to a different address: $((@($red | Select-Object -First 5) | ForEach-Object { "$($_.Name) -> $($_.Address)" }) -join ', '). This can send you to a fake site." 'If you did not add these (for example for development or a home lab), delete those lines from the hosts file as admin and run a full Defender scan.' }
    $pub = @($entries | Where-Object { $_.Status -eq 'Warn' -and $_.Kind -eq 'Redirect' -and $_.Why -match 'public address' })
    if ($pub.Count) { Add-Finding 'Warn' "The hosts file points $($pub.Count) public site(s) to other public addresses: $((@($pub | Select-Object -First 5) | ForEach-Object { "$($_.Name) -> $($_.Address)" }) -join ', ')." 'Delete those lines if you do not know why they are there.' }
    $ncsi = @($entries | Where-Object { $_.Why -match 'internet check' })
    if ($ncsi.Count) { Add-Finding 'Warn' "The hosts file blocks $((@($ncsi | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', '), which Windows uses to check that you are online." 'Remove those lines if Windows shows "No internet" while sites still load. Privacy blocklists sometimes include them.' }
    $hid = @($entries | Where-Object { $_.Why -match 'hidden' })
    if ($hid.Count) { Add-Finding 'Warn' "$($hid.Count) hosts file entr$(if ($hid.Count -eq 1) { 'y is' } else { 'ies are' }) hidden after many blank lines or far to the right (from line $($hid[0].Line)), a trick malware uses so you miss them." 'Open the hosts file and scroll all the way down and right; delete entries you did not add.' }
    if ($ageDays -le 7 -and ($redir.Count -or $blocked.Count)) { Add-Finding 'Info' "The hosts file was changed in the last week ($("{0:yyyy-MM-dd}" -f $fi.LastWriteTime))." 'Fine if you or a tool you trust (an ad blocker, Set-FocusMode.ps1, a VPN or dev tool) changed it.' }
    if ($fi.IsReadOnly) { Add-Finding 'Info' 'The hosts file is marked read-only. Some blockers do this to keep their entries; malware does it too.' 'Fine if you set it. Otherwise check the entries above.' }
    if ($entries.Count -gt 20000) { Add-Finding 'Info' "The hosts file has $($entries.Count) entries. Very large hosts files can slow down name lookups." 'Consider a DNS-level blocker (Pi-hole, AdGuard Home or a filtering DNS service) instead.' }
    $dupes = @($entries | Group-Object Name | Where-Object { @($_.Group | ForEach-Object { $_.Address } | Select-Object -Unique).Count -gt 1 })
    if ($dupes.Count) { Add-Finding 'Info' "$($dupes.Count) name(s) appear more than once with different addresses, for example $($dupes[0].Name). Windows uses the first one." 'Delete the line you do not want.' }
}

# ================================================================ 4. Rules and service
Write-Section 'DNS rules and service'
$nrpt = @(try { Get-DnsClientNrptRule -ErrorAction Stop } catch { @() })
if ($nrpt.Count -eq 0) { Write-Line 'OK' 'No Name Resolution Policy (NRPT) rules' }
foreach ($r in $nrpt) {
    $nsList = @(P $r 'Namespace'); $ns = $nsList -join ', '; $srv = @(P $r 'NameServers') -join ', '
    $st = if ($nsList -contains '.') { 'Warn' } else { 'Info' }
    Write-Line $st "NRPT rule: names under '$ns' go to $(if ($srv) { $srv } else { '(no servers listed; DNSSEC or proxy rule)' })"
    Add-Row 'NRPT' $ns $st $srv
    if ($st -eq 'Warn') { Add-Finding 'Warn' "A Name Resolution Policy rule sends every name ('.') to $(if ($srv) { $srv } else { 'special handling' }), whatever your adapter DNS says." 'Normal while a company VPN or DirectAccess is connected. If not, check Group Policy (Computer Configuration > Windows Settings > Name Resolution Policy) or run Get-DnsClientNrptRule to see where it came from.' }
}
$gs = $null; try { $gs = Get-DnsClientGlobalSetting -ErrorAction Stop } catch { }
$suffix = @(P $gs 'SuffixSearchList' | Where-Object { $_ })
if ($suffix.Count) {
    Write-Line 'Info' "DNS suffix search list: $($suffix -join ', ') (short names like 'nas' are also tried as nas.<suffix>)"
    Add-Row 'DNS suffix' 'Search list' 'Info' ($suffix -join ', ')
}
$svc = $null; try { $svc = Get-Service -Name Dnscache -ErrorAction Stop } catch { }
if ($svc) {
    $sst = [string](P $svc 'Status')
    $stt = if ($sst -eq 'Running') { 'OK' } else { 'Risk' }
    Write-Line $stt "DNS Client service (Dnscache): $sst"
    Add-Row 'Service' 'Dnscache' $stt $sst
    if ($stt -eq 'Risk') { Add-Finding 'Risk' "The DNS Client service is $sst. Windows needs it for name lookups, and malware sometimes stops it." 'Restart the PC. If it is still stopped, run "sfc /scannow" as admin and a full Defender scan.' }
}
$cacheCount = $null; try { $cacheCount = @(Get-DnsClientCache -ErrorAction Stop).Count } catch { }
if ($null -ne $cacheCount) { Write-Line 'Info' "DNS cache holds $cacheCount record(s) right now (ipconfig /flushdns clears it)" }

# ================================================================ 5. Live tests
if ($Test) {
    Write-Section 'Live DNS tests'
    $chars = 'abcdefghijklmnopqrstuvwxyz0123456789'.ToCharArray()
    $fake = 'nx' + (-join (1..22 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })) + '.com'
    $inUse = @($real | ForEach-Object { $_.Server })
    $targets = @($real | Where-Object { $_.Kind -ne 'LinkLocal' } | ForEach-Object { $_.Server } | Select-Object -Unique)
    if ($CompareServer -and $targets -notcontains $CompareServer) { $targets += $CompareServer }
    $answers = @{}
    foreach ($srvAddr in $targets) {
        $label = if ($srvAddr -eq $CompareServer -and $inUse -notcontains $CompareServer) { "$srvAddr (compare)" } else { $srvAddr }
        $answers[$srvAddr] = @{}
        $times = @(); $fails = 0
        foreach ($name in $TestName) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $res = @(Resolve-DnsName -Name $name -Server $srvAddr -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
                $sw.Stop(); $times += $sw.ElapsedMilliseconds
                $ips = @($res | ForEach-Object { P $_ 'IPAddress' } | Where-Object { $_ })
                $answers[$srvAddr][$name] = $ips
                $blk = @($ips | Where-Object { (Test-BlockAddress $_) -or (Get-IpKind $_) -eq 'LAN' })
                $st = if ($blk.Count) { 'Info' } else { 'OK' }
                $note = if ($blk.Count) { ' <- blocked or redirected by this server' } else { '' }
                Write-Line $st ("{0,-26} {1,-22} {2,5} ms  {3}{4}" -f $label, $name, $sw.ElapsedMilliseconds, (@($ips | Select-Object -First 3) -join ', '), $note)
                Add-Row 'Live test' "$srvAddr $name" $st "$($sw.ElapsedMilliseconds) ms; $($ips -join ' ')"
                if ($blk.Count -and $inUse -contains $srvAddr) { Add-Finding 'Info' "DNS server $srvAddr answers $name with $($blk[0]), so it is blocked or redirected there." 'Expected if that server is a filter you run (Pi-hole, AdGuard Home, a family filter). If not, check the server''s settings.' }
            } catch {
                $sw.Stop(); $fails++
                $answers[$srvAddr][$name] = @()
                Write-Line 'Warn' ("{0,-26} {1,-22} no answer: {2}" -f $label, $name, $_.Exception.Message)
                Add-Row 'Live test' "$srvAddr $name" 'Warn' "no answer: $($_.Exception.Message)"
            }
        }
        if ($TestName.Count -and $fails -eq $TestName.Count) {
            Add-Finding 'Warn' "DNS server $srvAddr did not answer any test lookup." 'If an adapter uses it, remove or fix it; Windows waits on dead DNS servers, which makes everything feel slow.'
        } elseif ($times.Count) {
            $avg = [math]::Round(($times | Measure-Object -Average).Average)
            if ($avg -gt 250) { Add-Finding 'Info' "DNS server $srvAddr took $avg ms on average to answer." 'Under about 50 ms is typical for your router or a big public provider. Try another server if pages are slow to start loading.' }
        }
        # Made-up name: a good server says "does not exist"
        try {
            $nx = @(Resolve-DnsName -Name $fake -Server $srvAddr -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
            $nxIps = @($nx | ForEach-Object { P $_ 'IPAddress' } | Where-Object { $_ })
            if ($nxIps.Count) {
                Write-Line 'Warn' ("{0,-26} made-up name answered with {1} <- NXDOMAIN hijacking" -f $label, ($nxIps -join ', '))
                Add-Row 'Live test' "$srvAddr made-up name" 'Warn' ($nxIps -join ' ')
                Add-Finding 'Warn' "DNS server $srvAddr answers names that do not exist with an address ($($nxIps[0])). Many internet providers do this to show ad or search pages, and it can break VPNs and apps." 'Turn off "DNS assist" or "error redirect" in your provider account or router, or use a DNS provider that does not do this.'
            } else { Write-Line 'OK' ("{0,-26} made-up name: no address returned" -f $label) }
        } catch {
            Write-Line 'OK' ("{0,-26} made-up name: correctly says it does not exist" -f $label)
            Add-Row 'Live test' "$srvAddr made-up name" 'OK' 'NXDOMAIN'
        }
    }
    if ($CompareServer -and $answers.ContainsKey($CompareServer)) {
        foreach ($srvAddr in @($targets | Where-Object { $_ -ne $CompareServer })) {
            foreach ($name in $TestName) {
                $mine = @($answers[$srvAddr][$name]); $theirs = @($answers[$CompareServer][$name])
                if ($mine.Count -and $theirs.Count -and -not @($mine | Where-Object { $theirs -contains $_ }).Count) {
                    Write-Host "  note: $srvAddr and $CompareServer gave different addresses for $name (normal for big sites that use many servers)" -ForegroundColor DarkGray
                }
            }
        }
    }
}

# ================================================================ findings
Write-Host ''
Write-Host '=== Findings ===' -ForegroundColor White
$sorted = @($findings | Sort-Object @{ Expression = { $rank[$_.Status] }; Descending = $true })
if (@($sorted | Where-Object { $_.Status -in 'Warn', 'Risk' }).Count -eq 0) {
    Write-Host 'No DNS problems or signs of tampering found.' -ForegroundColor Green
}
$n = 0
foreach ($f in $sorted) {
    $n++
    Write-Host ("{0,2}. [{1}] {2}" -f $n, $f.Status, $f.Text) -ForegroundColor $colors[$f.Status]
    if ($f.Fix) { Write-Host "    Fix: $($f.Fix)" -ForegroundColor DarkGray }
}
if (-not $Test) {
    Write-Host ''
    Write-Host 'Note: no lookups were made. Add -Test to time your DNS servers and check for NXDOMAIN hijacking.' -ForegroundColor DarkGray
}
if ($CsvPath) {
    try {
        $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host "Saved CSV: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
