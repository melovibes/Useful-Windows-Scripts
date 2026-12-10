<#
.SYNOPSIS
    Find-RiskyCertificates.ps1 - Check which certificate authorities this PC
    trusts and flag the ones that could let someone read or fake your HTTPS
    traffic, with plain-English findings. Read-only.

.DESCRIPTION
    Every HTTPS padlock in your browser depends on the "trusted root"
    certificates Windows keeps. Adware (Superfish, eDellRoot), antivirus
    HTTPS scanning, company web filters, developer proxies (Fiddler,
    mitmproxy, Burp) and malware all work by adding their own root there.
    Once one is trusted, whoever holds its private key can make a fake
    certificate for any website that your browser accepts without a warning.
    This script lists every trusted root that did not come from Windows'
    own root program and says, for each one, what it probably is and how
    worried to be.

    Checks:
      Trusted roots    Every root in the PC and your user stores, grouped by
                       where it came from: Windows' root program, added to
                       the PC, added only for your user (no admin needed, a
                       common malware trick), or pushed by Group Policy
      Known names      Known-bad adware roots, developer HTTPS proxies,
                       antivirus HTTPS scanning, company or school web
                       filters, and home-lab gear (pfSense, OPNsense, UniFi,
                       Synology and similar)
      Private keys     A trusted root or intermediate CA whose private key
                       is stored on this PC (how Superfish and eDellRoot
                       broke HTTPS for everyone with the same laptop)
      Weak or old      MD5/SHA-1 signatures, RSA keys under 2048 bits,
                       expired roots, roots issued in the last year
      Publishers       Trusted Publishers (code signers Windows trusts
                       without asking in some places) that aren't Microsoft
      Settings         Whether automatic root updates are turned off by
                       policy, when Windows last refreshed its root list,
                       and how many certificates are on the Untrusted list

    Ends with Findings: each problem and how to remove the certificate if
    you don't want it. Names can be faked, so a root that only looks like a
    well-known company is still checked for a private key, weak crypto and
    a recent issue date.

    Safety level : READ-ONLY. Reads the certificate stores (Cert: drive)
                   and the matching SystemCertificates registry keys.
                   Changes nothing, removes nothing, makes no network
                   calls. Writes a file only if you pass -CsvPath.
    Admin        : Not needed.

.PARAMETER All
    Also list every root that came from Windows' root program or ships with
    Windows, not just the ones worth a look.

.PARAMETER CsvPath
    Export every certificate checked (store, source, name, dates, key,
    signature, thumbprint, level and reason) to this CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-RiskyCertificates.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-RiskyCertificates.ps1 -All

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-RiskyCertificates.ps1 -CsvPath "$env:USERPROFILE\Desktop\certs.csv"
#>

[CmdletBinding()]
param(
    [switch]$All,
    [string]$CsvPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$findings = New-Object System.Collections.Generic.List[object]
$rows     = New-Object System.Collections.Generic.List[object]
$now      = Get-Date

function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low')][string]$Level, [string]$Text, [string]$Fix)
    $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text; Fix = $Fix })
}
function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Cyan }

# --- Where certificates live ------------------------------------------------------
# Each registry key below is one physical store. The Cert: path is the logical
# store PowerShell shows it in, used to read the certificate and its private key.
$stores = @(
    [pscustomobject]@{ Kind = 'Root'; Source = 'Windows root program';   Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates';          Cert = 'Cert:\LocalMachine\AuthRoot' }
    [pscustomobject]@{ Kind = 'Root'; Source = 'PC: added';              Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates';              Cert = 'Cert:\LocalMachine\Root' }
    [pscustomobject]@{ Kind = 'Root'; Source = 'PC: Group Policy';       Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates';     Cert = 'Cert:\LocalMachine\Root' }
    [pscustomobject]@{ Kind = 'Root'; Source = 'PC: enterprise';         Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates';          Cert = 'Cert:\LocalMachine\Root' }
    [pscustomobject]@{ Kind = 'Root'; Source = 'Your user: added';       Scope = 'User'; Key = 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates';              Cert = 'Cert:\CurrentUser\Root' }
    [pscustomobject]@{ Kind = 'Root'; Source = 'Your user: Group Policy';Scope = 'User'; Key = 'HKCU:\Software\Policies\Microsoft\SystemCertificates\Root\Certificates';     Cert = 'Cert:\CurrentUser\Root' }
    [pscustomobject]@{ Kind = 'CA';   Source = 'PC: intermediate';       Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\CA\Certificates';                Cert = 'Cert:\LocalMachine\CA' }
    [pscustomobject]@{ Kind = 'CA';   Source = 'Your user: intermediate';Scope = 'User'; Key = 'HKCU:\Software\Microsoft\SystemCertificates\CA\Certificates';                Cert = 'Cert:\CurrentUser\CA' }
    [pscustomobject]@{ Kind = 'Publisher'; Source = 'PC: trusted publisher';        Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher\Certificates'; Cert = 'Cert:\LocalMachine\TrustedPublisher' }
    [pscustomobject]@{ Kind = 'Publisher'; Source = 'Your user: trusted publisher'; Scope = 'User'; Key = 'HKCU:\Software\Microsoft\SystemCertificates\TrustedPublisher\Certificates'; Cert = 'Cert:\CurrentUser\TrustedPublisher' }
    [pscustomobject]@{ Kind = 'Disallowed'; Source = 'PC: untrusted list';   Scope = 'PC';   Key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates';        Cert = 'Cert:\LocalMachine\Disallowed' }
)

# --- Name patterns ----------------------------------------------------------------
$badPattern     = 'Superfish|eDellRoot|DSDTestProvider|Komodia|PrivDog|Sendori'
$devPattern     = 'Fiddler|mitmproxy|Charles Proxy|PortSwigger|\bBurp\b|HTTP Toolkit|Proxyman|mkcert|IIS Express|ASP\.NET Core HTTPS|Telerik'
$avPattern      = 'Avast|\bAVG\b|Kaspersky|ESET SSL Filter|Bitdefender|Norton|Avira|Trend Micro|Sophos|Webroot|Dr\.?Web|Emsisoft|F-Secure|Malwarebytes'
$corpPattern    = 'Zscaler|Netskope|Cisco Umbrella|Fortinet|FortiGate|Palo Alto|Forcepoint|Blue ?Coat|Lightspeed|GoGuardian|Securly|iboss|Menlo Security|Cloudflare for Teams|Cloudflare Gateway|Cato Networks|Check Point|Barracuda|Qustodio|Net Nanny'
$homelabPattern = 'pfSense|OPNsense|UniFi|Ubiquiti|Synology|QNAP|TrueNAS|Proxmox|Home Assistant|Untangle|Firewalla'
$msPattern      = 'Microsoft'
$legacyPattern  = 'Thawte Timestamping CA|VeriSign Time Stamping|NO LIABILITY ACCEPTED|Symantec Enterprise Mobile Root for Microsoft'
$publicPattern  = 'DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|AAA Certificate Services|ISRG|Let.s Encrypt|Go Daddy|GoDaddy|Starfield|Entrust|Amazon|Google Trust|GTS Root|VeriSign|thawte|QuoVadis|IdenTrust|Baltimore|Certum|SSL\.com|Actalis|Buypass|T-TeleSec|D-TRUST|SwissSign|Certigna|HARICA|emSign|Trustwave|SecureTrust|Network Solutions|Cybertrust|Symantec|GeoTrust|XRamp|AffirmTrust|Izenpe|Certainly|Telia|Atos'

function Get-Category {
    param([string]$Text, [bool]$SelfSigned)
    if ($Text -match $badPattern)     { return 'Known bad' }
    if ($Text -match $devPattern)     { return 'Dev proxy' }
    if ($Text -match $avPattern)      { return 'Antivirus' }
    if ($Text -match $corpPattern)    { return 'Web filter' }
    if ($Text -match $homelabPattern) { return 'Home lab' }
    if ($SelfSigned -and $Text -match $msPattern)     { return 'Microsoft' }
    if ($SelfSigned -and $Text -match $legacyPattern) { return 'Legacy' }
    if ($Text -match $publicPattern)  { return 'Public CA' }
    if ($Text -match '^\s*(CN=)?localhost\b') { return 'Dev proxy' }
    return 'Unknown'
}

function Get-CertInfo {
    param($Cert)
    $info = [ordered]@{ Name = '(unreadable)'; Subject = ''; Issuer = ''; NotBefore = $null; NotAfter = $null
                        SelfSigned = $false; IsCA = $null; HasKey = $false; KeyAlg = ''; KeySize = $null; SigAlg = '' }
    if (-not $Cert) { return [pscustomobject]$info }
    try { $info.Name = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) } catch { }
    if (-not $info.Name) { $info.Name = [string]$Cert.Subject }
    $info.Subject    = [string]$Cert.Subject
    $info.Issuer     = [string]$Cert.Issuer
    $info.NotBefore  = $Cert.NotBefore
    $info.NotAfter   = $Cert.NotAfter
    $info.SelfSigned = ($Cert.Subject -eq $Cert.Issuer)
    try { $info.HasKey = [bool]$Cert.HasPrivateKey } catch { }
    try { $info.SigAlg = [string]$Cert.SignatureAlgorithm.FriendlyName } catch { }
    try { $info.KeyAlg = [string]$Cert.PublicKey.Oid.FriendlyName } catch { }
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
        if ($rsa) { $info.KeyAlg = 'RSA'; $info.KeySize = $rsa.KeySize }
    } catch { }
    try {
        foreach ($e in $Cert.Extensions) {
            if ($e -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) { $info.IsCA = $e.CertificateAuthority }
        }
    } catch { }
    return [pscustomobject]$info
}

function Get-StoreEntries {
    param($Store)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in @(Get-ChildItem -LiteralPath $Store.Key -ErrorAction SilentlyContinue)) {
        $thumb = [string]$k.PSChildName
        if ($thumb -notmatch '^[0-9A-Fa-f]{40}$') { continue }
        $c = $null
        try { $c = Get-Item -LiteralPath ($Store.Cert + '\' + $thumb) -ErrorAction Stop } catch { }
        if (-not $c) {
            # Not visible through Cert: (e.g. a policy store): read the stored blob directly.
            try {
                $blob = (Get-ItemProperty -LiteralPath $k.PSPath -Name Blob -ErrorAction Stop).Blob
                $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,[byte[]]$blob)
            } catch { }
        }
        $out.Add([pscustomobject]@{ Thumb = $thumb.ToUpperInvariant(); Cert = $c; Store = $Store })
    }
    return ,$out
}

function Get-RemoveHint {
    param($Store, [string]$Thumb, [string]$Name)
    $folder = switch ($Store.Kind) { 'Root' { 'Trusted Root Certification Authorities' } 'CA' { 'Intermediate Certification Authorities' } 'Publisher' { 'Trusted Publishers' } default { 'Certificates' } }
    if ($Store.Source -match 'Group Policy|enterprise') {
        return "This one is pushed by Group Policy or your organization, so deleting it locally won't stick. On a work or school PC ask IT; on a home PC check for leftover management software or policies (gpedit.msc, or HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates)."
    }
    $tool = if ($Store.Scope -eq 'PC') { 'certlm.msc (as admin)' } else { 'certmgr.msc' }
    return "If you don't want it: open $tool > $folder > Certificates, find '$Name' (thumbprint $Thumb), right-click > All Tasks > Export to keep a copy, then Delete. If an app put it there, uninstall or reconfigure that app first or it may add it back."
}

function Format-Date { param($D) if ($D) { return ('{0:yyyy-MM-dd}' -f $D) } return '?' }

# --- Read every store -------------------------------------------------------------
Write-Host 'Reading certificate stores...' -ForegroundColor DarkGray
$entries = New-Object System.Collections.Generic.List[object]
$counts  = [ordered]@{}
foreach ($s in $stores) {
    $list = Get-StoreEntries $s
    $counts[$s.Source] = $list.Count
    foreach ($e in $list) { $entries.Add($e) }
}

$partOfDomain = $null
try { $partOfDomain = [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { }

# Thumbprints Windows itself vouches for: its root program, and Microsoft's own roots.
$programThumbs = @{}
foreach ($e in $entries) {
    if ($e.Store.Kind -ne 'Root' -or -not $e.Cert) { continue }
    $i = Get-CertInfo $e.Cert
    $cat = Get-Category ($i.Subject) $i.SelfSigned
    if ($e.Store.Source -eq 'Windows root program' -or ($e.Store.Source -eq 'PC: added' -and $cat -in @('Microsoft', 'Legacy'))) {
        if (-not $i.HasKey -and $cat -ne 'Known bad') { $programThumbs[$e.Thumb] = $true }
    }
}

# --- Judge each certificate -------------------------------------------------------
$rank = @{ 'OK' = 0; 'Low' = 1; 'Medium' = 2; 'High' = 3 }
foreach ($e in $entries) {
    $s = $e.Store
    if ($s.Kind -eq 'Disallowed') { continue }
    $i = Get-CertInfo $e.Cert
    $cat = Get-Category ($i.Subject + ' ' + $i.Issuer) $i.SelfSigned
    if ($s.Kind -eq 'Publisher') { $cat = Get-Category $i.Subject $true }
    $level = 'OK'
    $why = New-Object System.Collections.Generic.List[string]
    $raise = { param($To) if ($rank[$To] -gt $rank[$script:level]) { $script:level = $To } }
    $script:level = 'OK'

    if (-not $e.Cert) {
        & $raise 'Low'; $why.Add('could not be read')
    } elseif ($s.Kind -eq 'Root') {
        $trustedByWindows = $programThumbs.ContainsKey($e.Thumb)
        if ($i.HasKey) { & $raise 'High'; $why.Add('its private key is stored on this PC, so anything running here can mint a trusted certificate for any website') }
        if ($cat -eq 'Known bad') { & $raise 'High'; $why.Add('this is a known adware or malicious root that breaks HTTPS security') }
        if ($trustedByWindows -and $cat -ne 'Known bad' -and -not $i.HasKey) {
            if ($s.Source -eq 'Windows root program') { $why.Add('from Windows'' root program') }
            elseif ($cat -in @('Microsoft', 'Legacy')) { $why.Add('ships with Windows') }
            else { $why.Add('same certificate is also in Windows'' root program') }
        } elseif ($cat -ne 'Known bad') {
            switch ($cat) {
                'Dev proxy'  { & $raise 'Medium'; $why.Add('developer HTTPS proxy or test CA: the tool can read and change your HTTPS traffic; fine while you use it, remove it when you''re done') }
                'Antivirus'  { & $raise 'Low';    $why.Add('antivirus HTTPS scanning: expected if you run that antivirus; remove it if you uninstalled it') }
                'Web filter' { & $raise 'Medium'; $why.Add('company, school or parental web filter that can read your HTTPS traffic; expected on a managed PC, surprising on a personal one') }
                'Home lab'   { & $raise 'Low';    $why.Add('home-lab, NAS or firewall CA: fine if it''s your own gear; whoever runs that box can make certificates your PC trusts') }
                'Public CA'  { & $raise 'Low';    $why.Add('named like a public CA but not in Windows'' root list on this PC; usually a copy an installer added (Java, Git, Python and others do this)') }
                'Microsoft'  { & $raise 'Low';    $why.Add('says it is Microsoft but sits outside the usual place for Windows'' own roots') }
                'Legacy'     { & $raise 'Low';    $why.Add('old Windows root in an unusual place') }
                default      { & $raise 'Medium'; $why.Add('unknown root added to this PC; check whether you or an app you trust installed it') }
            }
            if ($s.Scope -eq 'User' -and $s.Source -notmatch 'Group Policy') {
                if ($cat -eq 'Unknown') { $why.Add('added only for your user, which any program you run can do without admin') }
            }
            if ($s.Source -match 'Group Policy|enterprise') {
                if ($partOfDomain -eq $false) { & $raise 'Medium'; $why.Add('pushed by policy, but this PC is not joined to a domain') }
                else { $why.Add('pushed by Group Policy or your organization') }
            }
            if ($i.NotAfter -and $i.NotAfter -lt $now) { $why.Add(('expired {0}' -f (Format-Date $i.NotAfter))) }
            elseif ($i.NotBefore -and ($now - $i.NotBefore).TotalDays -le 365 -and $cat -in @('Unknown', 'Microsoft', 'Public CA')) { & $raise 'Medium'; $why.Add(('issued in the last year ({0})' -f (Format-Date $i.NotBefore))) }
            if ($i.SigAlg -match 'md5|md2') { & $raise 'Medium'; $why.Add("weak signature ($($i.SigAlg))") }
            elseif ($i.SigAlg -match 'sha1') { & $raise 'Low'; $why.Add("old SHA-1 signature") }
            if ($i.KeyAlg -eq 'RSA' -and $i.KeySize -and $i.KeySize -lt 2048) { & $raise 'Low'; $why.Add("small RSA key ($($i.KeySize) bits)") }
        }
    } elseif ($s.Kind -eq 'CA') {
        if ($i.HasKey -and $i.IsCA -ne $false) { & $raise 'High'; $why.Add('certificate authority whose private key is stored on this PC; together with a trusted root it can mint certificates for any website') }
        if ($cat -eq 'Known bad') { & $raise 'High'; $why.Add('known adware or malicious CA') }
        if ($why.Count -eq 0) { $why.Add('intermediate CA') }
    } elseif ($s.Kind -eq 'Publisher') {
        if ($cat -eq 'Microsoft') { $why.Add('Microsoft') }
        elseif ($i.NotAfter -and $i.NotAfter -lt $now) { $why.Add(('expired {0}' -f (Format-Date $i.NotAfter))) }
        else { & $raise 'Low'; $why.Add('code signed by this publisher is trusted without a prompt in some places (PowerShell AllSigned, Office macros, driver and app installs)') }
    }

    $level = $script:level
    $rows.Add([pscustomobject]@{
        Level = $level; Store = $s.Kind; Source = $s.Source; Name = $i.Name; Category = $cat
        IssuedOn = Format-Date $i.NotBefore; Expires = Format-Date $i.NotAfter
        PrivateKeyOnPC = $i.HasKey; Signature = $i.SigAlg; Key = (($i.KeyAlg + ' ' + [string]$i.KeySize).Trim())
        Thumbprint = $e.Thumb; Subject = $i.Subject; Why = ($why -join '; ')
    })
    if ($level -ne 'OK') {
        Add-Finding $level ("{0} '{1}': {2}." -f $s.Source, $i.Name, ($why -join '; ')) (Get-RemoveHint $s $e.Thumb $i.Name)
    }
}

# --- Settings ---------------------------------------------------------------------
$disableAuto = $null
try {
    $pol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot' -ErrorAction Stop
    $p = $pol.PSObject.Properties['DisableRootAutoUpdate']
    if ($p) { $disableAuto = ([int]$p.Value -eq 1) }
} catch { }
$lastSync = $null
try {
    $au = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' -ErrorAction Stop
    $p = $au.PSObject.Properties['LastSyncTime']
    if ($p -and $p.Value -is [byte[]] -and $p.Value.Length -ge 8) {
        $ft = [BitConverter]::ToInt64($p.Value, 0)
        if ($ft -gt 0) { $lastSync = [datetime]::FromFileTime($ft) }
    }
} catch { }
$disallowedCount = 0
if ($counts.Contains('PC: untrusted list')) { $disallowedCount = $counts['PC: untrusted list'] }

if ($disableAuto) {
    Add-Finding 'Medium' 'Automatic root certificate updates are turned off by policy, so Windows won''t pick up new trusted roots or Microsoft''s list of roots it no longer trusts.' 'On a home PC, delete the DisableRootAutoUpdate value under HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot (or set "Turn off Automatic Root Certificates Update" to Not configured in gpedit.msc). On a work PC, ask IT.'
} elseif ($lastSync -and ($now - $lastSync).TotalDays -gt 90) {
    Add-Finding 'Low' ("Windows last refreshed its trusted root list on {0}." -f (Format-Date $lastSync)) 'Usually fixes itself once Windows Update runs; run Get-UpdateHealth.ps1 if updates seem stuck.'
}
if ($disallowedCount -eq 0) {
    Add-Finding 'Low' 'The Untrusted Certificates list is empty, so roots Microsoft has revoked are not blocked here yet.' 'Let Windows Update run; Windows fills this list automatically unless root updates are turned off.'
}

# --- Report -----------------------------------------------------------------------
Write-Section 'Certificate stores'
foreach ($k in $counts.Keys) { Write-Host ("  {0,-30}: {1}" -f $k, $counts[$k]) }
$domainText = if ($null -eq $partOfDomain) { 'unknown' } elseif ($partOfDomain) { 'Yes' } else { 'No' }
Write-Host ("  {0,-30}: {1}" -f 'Joined to a domain', $domainText)
$autoText = if ($disableAuto) { 'OFF (by policy)' } else { 'On' }
Write-Host ("  {0,-30}: {1}" -f 'Automatic root updates', $autoText)
Write-Host ("  {0,-30}: {1}" -f 'Root list last refreshed', $(if ($lastSync) { Format-Date $lastSync } else { 'unknown' }))

$colors = @{ 'High' = 'Red'; 'Medium' = 'Yellow'; 'Low' = 'Gray'; 'OK' = 'DarkGray' }
foreach ($kind in @('Root', 'CA', 'Publisher')) {
    $title = switch ($kind) { 'Root' { 'Trusted roots' } 'CA' { 'Intermediate CAs' } 'Publisher' { 'Trusted publishers' } }
    $show = @($rows | Where-Object { $_.Store -eq $kind -and ($All -or $_.Level -ne 'OK') } |
              Sort-Object @{ Expression = { $rank[$_.Level] }; Descending = $true }, Source, Name)
    $okCount = @($rows | Where-Object { $_.Store -eq $kind -and $_.Level -eq 'OK' }).Count
    Write-Section $title
    if ($show.Count -eq 0) {
        Write-Host ("  Nothing to look at ({0} from Windows or otherwise fine)." -f $okCount) -ForegroundColor Green
        continue
    }
    foreach ($r in $show) {
        $key = if ($r.PrivateKeyOnPC) { ', PRIVATE KEY ON THIS PC' } else { '' }
        Write-Host ("  [{0}] {1}  ({2}, expires {3}{4})" -f $r.Level, $r.Name, $r.Source, $r.Expires, $key) -ForegroundColor $colors[$r.Level]
        Write-Host ("         {0}" -f $r.Why) -ForegroundColor DarkGray
        Write-Host ("         Thumbprint {0}" -f $r.Thumbprint) -ForegroundColor DarkGray
    }
    if (-not $All -and $okCount -gt 0) { Write-Host ("  (+{0} from Windows or otherwise fine; -All lists them)" -f $okCount) -ForegroundColor DarkGray }
}

if ($CsvPath) {
    try {
        $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host ''
        Write-Host "Saved $($rows.Count) certificates to $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}

$order = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2 }
$sorted = @($findings | Sort-Object { $order[$_.Level] })
Write-Section 'Findings'
if ($sorted.Count -eq 0) {
    Write-Host '  Nothing to fix. Every trusted root came from Windows.' -ForegroundColor Green
} else {
    $n = 0
    foreach ($f in $sorted) {
        $n++
        $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } default { 'Gray' } }
        Write-Host ("  {0}. [{1}] {2}" -f $n, $f.Level, $f.Text) -ForegroundColor $color
        Write-Host ("     Fix: {0}" -f $f.Fix) -ForegroundColor DarkGray
    }
    Write-Host ''
    Write-Host '  Firefox keeps its own list and ignores most of these unless "security.enterprise_roots.enabled" is on; Chrome, Edge and most apps use the Windows list.' -ForegroundColor DarkGray
}
Write-Host ''
Write-Host 'Nothing was changed. Fixes above are suggestions only.' -ForegroundColor DarkGray
