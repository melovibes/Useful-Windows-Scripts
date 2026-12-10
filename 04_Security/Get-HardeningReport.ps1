<#
.SYNOPSIS
    Get-HardeningReport.ps1 - Checks the "behind the scenes" Windows security
    settings that protect your passwords and stop an attacker or malware from
    spreading, and explains each one in plain English. Read-only.

.DESCRIPTION
    Test-SecurityPosture.ps1 covers the basics (Defender, firewall, BitLocker,
    UAC, Secure Boot). This script goes one level deeper, into the settings
    that decide how hard it is to steal saved credentials or move from one PC
    to another on the same network. They are off by default on many older or
    upgraded PCs and Windows never mentions them.

      Credentials  LSA protection, Credential Guard, WDigest plain-text
                   passwords, stored LM hashes, NTLM level, cached sign-ins,
                   remote admin with local accounts
      Kernel       Memory integrity (HVCI), vulnerable driver blocklist,
                   Smart App Control, SmartScreen for apps
      Network      LLMNR and NetBIOS name lookups (easy to spoof on public
                   Wi-Fi), SMB signing, insecure guest file sharing,
                   anonymous access, "Automatically detect proxy" (WPAD)
      Scripting    PowerShell 2.0 engine (bypasses modern logging), script
                   block logging, Windows Script Host (.vbs/.js files)

    Each check gets a status: OK, Info (fine for most people, worth knowing),
    Warn (worth fixing) or Risk (fix soon). It ends with numbered findings and
    how to fix each one. Fixes are printed as suggestions only.

    Sources (all local): registry values under HKLM\SYSTEM and HKLM\SOFTWARE
    (including policy keys), Win32_DeviceGuard in root\Microsoft\Windows\
    DeviceGuard, and Get-NetAdapter for adapter names.

    Safety level : READ-ONLY. Changes no settings, makes no network calls and
                   writes nothing unless you pass -CsvPath.
    Admin        : Not required.

.PARAMETER IssuesOnly
    Show only Warn and Risk rows.

.PARAMETER CsvPath
    Also save every check to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Get-HardeningReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Get-HardeningReport.ps1 -IssuesOnly -CsvPath "$env:USERPROFILE\Desktop\hardening.csv"
#>
[CmdletBinding()]
param(
    [switch]$IssuesOnly,
    [string]$CsvPath
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[object]

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $p = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        if ($null -ne $p) { return $p.$Name }
    } catch { }
    return $null
}

function Add-Check {
    param([string]$Area, [string]$Check, [ValidateSet('OK', 'Info', 'Warn', 'Risk', 'Unknown')][string]$Status,
          [string]$Current, [string]$Why = '', [string]$Fix = '')
    $rows.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Current = $Current; Why = $Why; Fix = $Fix })
}

$lsa      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$polSys   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$wks      = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$srv      = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$polWks   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'

# ------------------------------------------------------------ Credentials
$ppl = Get-RegValue $lsa 'RunAsPPL'
if ($ppl -in 1, 2) { Add-Check 'Credentials' 'LSA protection' 'OK' 'On' }
else {
    Add-Check 'Credentials' 'LSA protection' 'Warn' 'Off' 'Without it, malware running as admin can read password hashes and tokens straight out of memory (the classic Mimikatz attack).' 'Windows Security > Device security > Core isolation > turn on "Local Security Authority protection", then restart.'
}

$dg = $null
try { $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop } catch { }
$running = @(); if ($dg) { $running = @($dg.SecurityServicesRunning) }
if (-not $dg) { Add-Check 'Credentials' 'Credential Guard' 'Unknown' 'Could not read Device Guard status' }
elseif ($running -contains 1) { Add-Check 'Credentials' 'Credential Guard' 'OK' 'Running' }
else {
    Add-Check 'Credentials' 'Credential Guard' 'Info' 'Not running' 'Credential Guard walls off saved sign-in secrets in a separate virtualized area. It is on by default only on Enterprise/Education editions; Home cannot use it.' 'On Pro: gpedit.msc > Computer Configuration > Administrative Templates > System > Device Guard > "Turn On Virtualization Based Security" > Credential Guard: Enabled with UEFI lock.'
}

$wd = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
if ($wd -eq 1) {
    Add-Check 'Credentials' 'WDigest plain-text passwords' 'Risk' 'UseLogonCredential = 1' 'Windows keeps your password in memory in readable form. Malware often switches this on to harvest passwords.' 'Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0 (or delete it), restart, and scan the PC.'
} else { Add-Check 'Credentials' 'WDigest plain-text passwords' 'OK' 'Off' }

$nolm = Get-RegValue $lsa 'NoLMHash'
if ($nolm -eq 0) {
    Add-Check 'Credentials' 'Stored LM password hashes' 'Risk' 'NoLMHash = 0' 'LM hashes from the 1990s can be cracked in seconds.' 'Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash to 1, then change your local account passwords.'
} else { Add-Check 'Credentials' 'Stored LM password hashes' 'OK' 'Not stored' }

$lmc = Get-RegValue $lsa 'LmCompatibilityLevel'
$lmcEff = $(if ($null -eq $lmc) { 3 } else { [int]$lmc })
$lmcText = $(if ($null -eq $lmc) { 'Default (3: NTLMv2 only)' } else { "Level $lmc" })
if ($lmcEff -lt 3) {
    Add-Check 'Credentials' 'NTLM authentication level' 'Risk' $lmcText 'Levels below 3 send old LM/NTLMv1 responses that can be cracked or relayed.' 'secpol.msc > Local Policies > Security Options > "Network security: LAN Manager authentication level" > "Send NTLMv2 response only. Refuse LM & NTLM".'
} else { Add-Check 'Credentials' 'NTLM authentication level' 'OK' $lmcText }

$cached = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
$cachedText = $(if ($null -eq $cached) { 'Default (10)' } else { "$cached" })
Add-Check 'Credentials' 'Cached domain sign-ins' 'Info' $cachedText 'Only matters on work/school (domain) PCs: how many past sign-ins can be used offline.'

$latfp = Get-RegValue $polSys 'LocalAccountTokenFilterPolicy'
if ($latfp -eq 1) {
    Add-Check 'Credentials' 'Remote admin with local accounts' 'Risk' 'LocalAccountTokenFilterPolicy = 1' 'Any local admin password works over the network with full rights, which is how malware spreads between home PCs that share a password.' 'Delete LocalAccountTokenFilterPolicy from HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System unless a tool you rely on needs it.'
} else { Add-Check 'Credentials' 'Remote admin with local accounts' 'OK' 'Filtered (default)' }

# ------------------------------------------------------------ Kernel
if (-not $dg) { Add-Check 'Kernel' 'Memory integrity (HVCI)' 'Unknown' 'Could not read Device Guard status' }
elseif ($running -contains 2) { Add-Check 'Kernel' 'Memory integrity (HVCI)' 'OK' 'Running' }
else {
    Add-Check 'Kernel' 'Memory integrity (HVCI)' 'Warn' 'Not running' 'Stops malicious or hijacked drivers from loading code into the Windows kernel.' 'Windows Security > Device security > Core isolation details > Memory integrity: On. If it lists incompatible drivers, update or remove those first.'
}

$vdb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
if ($vdb -eq 0) {
    Add-Check 'Kernel' 'Vulnerable driver blocklist' 'Warn' 'Off' 'Attackers load old signed-but-buggy drivers to switch off antivirus. The blocklist refuses known ones.' 'Windows Security > Device security > Core isolation details > "Microsoft Vulnerable Driver Blocklist": On.'
} else { Add-Check 'Kernel' 'Vulnerable driver blocklist' 'OK' $(if ($null -eq $vdb) { 'On (default)' } else { 'On' }) }

$sac = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
switch ($sac) {
    1 { Add-Check 'Kernel' 'Smart App Control' 'OK' 'On' }
    2 { Add-Check 'Kernel' 'Smart App Control' 'Info' 'Evaluation mode' 'Windows is watching how you use the PC and will turn it on or off by itself.' }
    default { Add-Check 'Kernel' 'Smart App Control' 'Info' 'Off' 'Blocks unknown, unsigned apps. Once off it can only be turned back on by resetting Windows, so this is informational.' }
}

$ssPol = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
$ssExp = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
if ($ssPol -eq 0 -or "$ssExp" -eq 'Off') {
    Add-Check 'Kernel' 'SmartScreen for apps and files' 'Warn' $(if ($ssPol -eq 0) { 'Off by policy' } else { 'Off' }) 'SmartScreen warns before you run a downloaded program that is unknown or reported as malicious.' 'Windows Security > App & browser control > Reputation-based protection > "Check apps and files": On (remove the EnableSmartScreen policy if set).'
} else { Add-Check 'Kernel' 'SmartScreen for apps and files' 'OK' 'On' }

# ------------------------------------------------------------ Network
$llmnr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
if ($llmnr -eq 0) { Add-Check 'Network' 'LLMNR name lookups' 'OK' 'Off' }
else {
    Add-Check 'Network' 'LLMNR name lookups' 'Warn' 'On (default)' 'When DNS fails, Windows asks the whole network "who is this name?" and anyone on the same Wi-Fi can answer and capture a password hash.' 'Pro: gpedit.msc > Computer Configuration > Administrative Templates > Network > DNS Client > "Turn off multicast name resolution": Enabled. Home: set HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast (DWORD) to 0.'
}

$names = @{}
try { Get-NetAdapter -ErrorAction Stop | ForEach-Object { $names["$($_.InterfaceGuid)".Trim('{}').ToLower()] = $_.Name } } catch { }
$nbOn = @()
try {
    foreach ($k in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction Stop)) {
        $guid = ("$($k.PSChildName)" -replace '^Tcpip_', '').Trim('{}').ToLower()
        if (-not $names.ContainsKey($guid)) { continue }   # skip adapters that no longer exist
        if ((Get-RegValue $k.PSPath 'NetbiosOptions') -ne 2) { $nbOn += $names[$guid] }
    }
    if ($nbOn.Count) {
        Add-Check 'Network' 'NetBIOS over TCP/IP' 'Warn' ('On for: ' + ($nbOn -join ', ')) 'An old name-lookup protocol that can be spoofed the same way as LLMNR. Few home networks still need it.' 'ncpa.cpl > adapter > Properties > Internet Protocol Version 4 > Advanced > WINS > "Disable NetBIOS over TCP/IP". Leave it on if an old NAS or printer stops showing up.'
    } else { Add-Check 'Network' 'NetBIOS over TCP/IP' 'OK' 'Off on all adapters' }
} catch { Add-Check 'Network' 'NetBIOS over TCP/IP' 'Unknown' 'Could not read NetBT settings' }

$cliSign = Get-RegValue $wks 'RequireSecuritySignature'
$srvSign = Get-RegValue $srv 'RequireSecuritySignature'
$signText = "Client: $(if ($cliSign -eq 1) { 'required' } else { 'not required' }); sharing (server): $(if ($srvSign -eq 1) { 'required' } else { 'not required' })"
if ($cliSign -eq 1) { Add-Check 'Network' 'SMB signing' 'OK' $signText }
else {
    Add-Check 'Network' 'SMB signing' 'Info' $signText 'Signing stops someone on the network from tampering with or relaying file-sharing traffic. Windows 11 24H2 requires it by default; older builds do not.' 'Requiring it can break very old NAS boxes. To require: secpol.msc > Security Options > "Microsoft network client: Digitally sign communications (always)": Enabled.'
}

$guest = Get-RegValue $polWks 'AllowInsecureGuestAuth'
if ($null -eq $guest) { $guest = Get-RegValue $wks 'AllowInsecureGuestAuth' }
if ($guest -eq 1) {
    Add-Check 'Network' 'Insecure guest file sharing' 'Risk' 'Allowed' 'The PC will connect to shared folders with no password at all, which a fake server on the network can abuse.' 'Give the NAS or share a real user and password, then set AllowInsecureGuestAuth to 0.'
} else { Add-Check 'Network' 'Insecure guest file sharing' 'OK' 'Blocked' }

$ra  = Get-RegValue $lsa 'RestrictAnonymous'
$ras = Get-RegValue $lsa 'RestrictAnonymousSAM'
$eia = Get-RegValue $lsa 'EveryoneIncludesAnonymous'
if ($ras -eq 0 -or $eia -eq 1) {
    Add-Check 'Network' 'Anonymous access' 'Risk' "RestrictAnonymousSAM=$ras; EveryoneIncludesAnonymous=$eia" 'Anyone on the network can list your user accounts or reach files shared with Everyone without signing in.' 'Set RestrictAnonymousSAM to 1 and EveryoneIncludesAnonymous to 0 under HKLM\SYSTEM\CurrentControlSet\Control\Lsa.'
} elseif ($ra -eq 1 -or $ra -eq 2) { Add-Check 'Network' 'Anonymous access' 'OK' 'Restricted (hardened)' }
else { Add-Check 'Network' 'Anonymous access' 'OK' 'Restricted (default)' }

# A byte array comes back from Get-RegValue unrolled, so wrap it in @() and index it
$dcs = @(Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'DefaultConnectionSettings')
if ($dcs.Count -gt 8) {
    if ([int]$dcs[8] -band 0x08) {
        Add-Check 'Network' 'Automatically detect proxy (WPAD)' 'Info' 'On (default)' 'Windows looks for a proxy setup script on the local network. On untrusted Wi-Fi a fake one could route your browsing through someone else.' 'If you never use a proxy: Settings > Network & internet > Proxy > "Automatically detect settings": Off.'
    } else { Add-Check 'Network' 'Automatically detect proxy (WPAD)' 'OK' 'Off' }
} else { Add-Check 'Network' 'Automatically detect proxy (WPAD)' 'Unknown' 'Setting not found' }

# ------------------------------------------------------------ Scripting
$ps2 = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'
if ("$ps2" -like '2.*') {
    Add-Check 'Scripting' 'PowerShell 2.0 engine' 'Warn' 'Installed' 'Attackers start "powershell -version 2" to skip script logging and antimalware scanning (AMSI).' 'Admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'
} else { Add-Check 'Scripting' 'PowerShell 2.0 engine' 'OK' 'Not installed' }

$sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
if ($sbl -eq 1) { Add-Check 'Scripting' 'PowerShell script block logging' 'OK' 'On' }
else { Add-Check 'Scripting' 'PowerShell script block logging' 'Info' 'Off (default)' 'Records the PowerShell code that runs, so you can see afterward what a malicious script did.' 'gpedit.msc > Administrative Templates > Windows Components > Windows PowerShell > "Turn on PowerShell Script Block Logging": Enabled.' }

$wsh = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
if ("$wsh" -eq '0') { Add-Check 'Scripting' 'Windows Script Host (.vbs, .js)' 'OK' 'Off' }
else { Add-Check 'Scripting' 'Windows Script Host (.vbs, .js)' 'Info' 'On (default)' 'Double-clicking a .vbs or .js file runs it. Malicious email attachments often use this. Few people need it.' 'Set HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled (string) to 0. Some old installers and login scripts use it.' }

# ------------------------------------------------------------ Output
$order = @{ Risk = 0; Warn = 1; Unknown = 2; Info = 3; OK = 4 }
$counts = $rows | Group-Object Status | ForEach-Object { "$($_.Name): $($_.Count)" }
Write-Host ''
Write-Host "Windows hardening report - $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor Cyan
Write-Host ('Checks: {0}   {1}' -f $rows.Count, ($counts -join '   '))

$show = $(if ($IssuesOnly) { $rows | Where-Object { $_.Status -in 'Warn', 'Risk' } } else { $rows })
foreach ($area in 'Credentials', 'Kernel', 'Network', 'Scripting') {
    $part = @($show | Where-Object Area -eq $area)
    if (-not $part.Count) { continue }
    Write-Host ''
    Write-Host "== $area ==" -ForegroundColor Cyan
    foreach ($r in $part) {
        $color = switch ($r.Status) { 'Risk' { 'Red' } 'Warn' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
        Write-Host ('  [{0,-7}] {1,-36} {2}' -f $r.Status, $r.Check, $r.Current) -ForegroundColor $color
    }
}

$issues = @($rows | Where-Object { $_.Status -in 'Risk', 'Warn' } | Sort-Object { $order[$_.Status] })
Write-Host ''
Write-Host '== Findings ==' -ForegroundColor Cyan
if (-not $issues.Count) { Write-Host '  Nothing to fix. Info rows above are optional extra hardening.' -ForegroundColor Green }
$i = 0
foreach ($r in $issues) {
    $i++
    Write-Host ('  {0}. [{1}] {2}: {3}' -f $i, $r.Status, $r.Check, $r.Why) -ForegroundColor $(if ($r.Status -eq 'Risk') { 'Red' } else { 'Yellow' })
    if ($r.Fix) { Write-Host "     Fix: $($r.Fix)" }
}
Write-Host ''
Write-Host 'Nothing was changed. Fixes above are suggestions; restart after changing security settings.'

if ($CsvPath) {
    $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "Saved $($rows.Count) checks to $CsvPath"
}
