<#
.SYNOPSIS
    Get-FirewallReport.ps1 - Answers "Is my firewall actually protecting
    me?" Checks each Windows Defender Firewall profile, which profile your
    network uses, and every enabled inbound allow rule, flags the risky and
    leftover rules, then says what to fix. Read-only.

.DESCRIPTION
    Windows Security shows a green tick when the firewall is "on", but the
    tick hides the rules: an app you uninstalled years ago that still has a
    hole open, a rule that lets anyone reach Remote Desktop or file sharing,
    or a custom "allow everything" rule from an old troubleshooting session.
    This script reads the firewall's own settings and rules and puts them in
    one report.

    Checks:
      Profiles         Domain, Private and Public: on or off, default
                       inbound and outbound action, "block all incoming",
                       notifications, logging (dropped / allowed packets,
                       log file and size) and whether Group Policy sets them
      Networks         Each connected network's category (Public, Private,
                       Domain) and the firewall profile it uses. Network
                       names and Wi-Fi SSIDs are never printed.
      Other firewalls  Third-party firewall products registered with
                       Windows Security Center, and whether they're on
      Managed settings Profile settings set by Group Policy, rules that come
                       from Group Policy or MDM, and whether local rules are
                       ignored by policy
      Inbound rules    Every enabled inbound allow rule, grouped, flagging
                       rules that apply on Public networks, risky ports
                       (FTP, SSH, Telnet, RPC, NetBIOS, SMB, RDP, VNC,
                       WinRM) open to any remote address, rules whose
                       program no longer exists (left over from uninstalled
                       apps), rules that allow any program on any port, and
                       custom or third-party rules
      Outbound rules   With -IncludeOutbound: counts, custom outbound rules
                       and outbound rules for programs that no longer exist

    Ends with Findings: each problem in plain English with what to do. Any
    fix is printed as a command for you to run yourself. What is actually
    listening right now is left to Get-ListeningPorts.ps1, and Remote
    Desktop and remote-control apps to Find-RemoteAccess.ps1.

    Safety level : READ-ONLY. Only reads firewall settings and rules
                   (Get-NetFirewallProfile, Get-NetFirewallRule and their
                   filters), network categories and Security Center.
                   Changes no settings, disables or deletes no rules and
                   makes no network calls. Suggested commands (for example
                   Disable-NetFirewallRule) are printed, never run. Writes
                   a file only if you pass -CsvPath.
    Admin        : Optional. Without it, the firewall log file's size shows
                   as "Admin needed", programs inside other users' folders
                   can't be checked (shown as "unknown", never "missing"),
                   and on some PCs the Group Policy settings can't be read.

.PARAMETER All
    Also print every enabled inbound allow rule, not just the groups and the
    rules worth a look.

.PARAMETER IncludeOutbound
    Also read enabled outbound rules: counts by action, custom outbound
    rules and outbound rules whose program no longer exists.

.PARAMETER CsvPath
    Export profiles, networks, firewall products, rules and findings to this
    CSV file, one row set with a Section column.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-FirewallReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-FirewallReport.ps1 -All -IncludeOutbound
    (run from an admin PowerShell to also see the log file size)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-FirewallReport.ps1 -CsvPath "$env:USERPROFILE\Desktop\firewall.csv"
#>
[CmdletBinding()]
param(
    [switch]$All,
    [switch]$IncludeOutbound,
    [string]$CsvPath
)

function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

# GpoBoolean: False = 0, True = 1, NotConfigured = 2 (Windows default applies)
function ConvertTo-Bool {
    param($Value, [bool]$Default)
    $s = "$Value"
    if ($s -eq 'True' -or $s -eq '1') { return $true }
    if ($s -eq 'False' -or $s -eq '0') { return $false }
    return $Default
}
function Test-Configured { param($Value) $s = "$Value"; return ($s -ne '' -and $s -ne 'NotConfigured' -and $s -ne '2') }
function Format-Bool {
    param($Value, [bool]$Default, [string]$On = 'On', [string]$Off = 'Off')
    $b = ConvertTo-Bool $Value $Default
    $t = $Off; if ($b) { $t = $On }
    if (-not (Test-Configured $Value)) { $t += ' (default)' }
    return $t
}
# Action: NotConfigured = 0, Allow = 2, Block = 4
function Get-ActionValue {
    param($Value, [string]$Default)
    $s = "$Value"
    if ($s -eq '2') { $s = 'Allow' } elseif ($s -eq '4') { $s = 'Block' }
    if ($s -eq 'Allow' -or $s -eq 'Block') { return $s }
    return $Default
}

$allProfiles = @('Domain', 'Private', 'Public')
function Get-ProfileNames {
    param($Value)
    $s = "$Value".Trim()
    if ($s -match '^\d+$') {
        $n = [int64]$s
        if ($n -eq 0 -or $n -eq 2147483647) { return $allProfiles }
        $o = @()
        if ($n -band 1) { $o += 'Domain' }
        if ($n -band 2) { $o += 'Private' }
        if ($n -band 4) { $o += 'Public' }
        return $o
    }
    if ($s -eq '' -or $s -match 'Any|All') { return $allProfiles }
    return @($s -split '\s*,\s*' | Where-Object { $_ })
}
function Format-Profiles { param([string[]]$Names) if (@($Names).Count -ge 3) { return 'All' } return (@($Names) -join ', ') }

function Get-CategoryProfile {
    param($Category)
    switch ("$Category") {
        { $_ -in 'Public', '0' } { return 'Public' }
        { $_ -in 'Private', '1' } { return 'Private' }
        { $_ -in 'DomainAuthenticated', '2' } { return 'Domain' }
    }
    return 'n/a'
}

# Ports worth flagging when open to any remote address
$riskyPorts = @{ 21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 135 = 'RPC endpoint mapper'; 137 = 'NetBIOS name'; 138 = 'NetBIOS datagram'
    139 = 'NetBIOS session'; 445 = 'SMB file sharing'; 3389 = 'Remote Desktop'; 5900 = 'VNC'; 5985 = 'WinRM (HTTP)'; 5986 = 'WinRM (HTTPS)' }
function Get-RiskyHits {
    param([string[]]$LocalPorts)
    $hits = @()
    foreach ($lp in @($LocalPorts)) {
        $s = "$lp".Trim()
        if ($s -eq 'RPCEPMap') { $s = '135' }
        if ($s -match '^(\d+)\s*-\s*(\d+)$') { $lo = [int]$Matches[1]; $hi = [int]$Matches[2] }
        elseif ($s -match '^\d+$') { $lo = [int]$s; $hi = $lo }
        else { continue }
        foreach ($k in $riskyPorts.Keys) { if ($k -ge $lo -and $k -le $hi -and $hits -notcontains $k) { $hits += $k } }
    }
    return @($hits | Sort-Object)
}

function Get-RuleOrigin {
    param([string]$Group)
    if ([string]::IsNullOrWhiteSpace($Group)) { return 'Custom' }
    if ($Group -match '^@\{(Microsoft|MicrosoftWindows|Windows)\.') { return 'Microsoft' }
    if ($Group -match '^@\{') { return 'Store app' }
    if ($Group -match '^@' -and $Group -notmatch '(?i)Program Files|ProgramData|\\Users\\') { return 'Microsoft' }
    return 'Third-party'
}

$isAdmin = Test-IsAdmin
$userProfileDir = "$env:USERPROFILE"
function Get-ProgramState {
    param([string]$Program)
    if (-not $Program -or $Program -eq 'Any' -or $Program -eq '*') { return 'Any' }
    if ($Program -eq 'System') { return 'System' }
    $p = [Environment]::ExpandEnvironmentVariables($Program.Trim().Trim('"'))
    if ($p -match '%') { return 'Unknown' }
    if (-not $isAdmin -and $p -match '^[A-Za-z]:\\Users\\[^\\]+\\' -and -not ($userProfileDir -and $p.StartsWith($userProfileDir + '\', [StringComparison]::OrdinalIgnoreCase))) { return 'Unknown' }
    try {
        if (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction Stop) { return 'Exists' }
        return 'Missing'
    } catch { return 'Unknown' }
}

function Get-Quoted { param([string]$Text) return ("'" + ($Text -replace "'", "''") + "'") }

$rows = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]

function Add-Row {
    param([string]$Section, [string]$Item, [string]$RuleName = '', [string]$ProfileName = '', [string]$Group = '', [string]$Origin = '', [string]$Action = '',
          [string]$Protocol = '', [string]$LocalPort = '', [string]$RemoteAddress = '', [string]$Program = '', [string]$Source = '', [string]$Flags = '',
          [string]$Text = '', [string]$Fix = '')
    $rows.Add([pscustomobject]@{ Section = $Section; Item = $Item; RuleName = $RuleName; Profile = $ProfileName; Group = $Group; Origin = $Origin; Action = $Action
        Protocol = $Protocol; LocalPort = $LocalPort; RemoteAddress = $RemoteAddress; Program = $Program; Source = $Source; Flags = $Flags; Text = $Text; Fix = $Fix })
}

function Add-Finding { param([string]$Text, [string]$Fix, [string[]]$Commands = @()) $findings.Add([pscustomobject]@{ Text = $Text; Fix = $Fix; Commands = @($Commands) }) }

# ---------- Reading rules and their filters ----------
$script:useActiveStore = $true
$script:filterProblem = $false
$filterMaps = @{}

function Get-EnabledRules {
    param([string]$Direction, [string]$Action)
    $p = @{ Direction = $Direction; Enabled = 'True'; ErrorAction = 'Stop' }
    if ($Action) { $p['Action'] = $Action }
    if ($script:useActiveStore) {
        try { return ,@(Get-NetFirewallRule -PolicyStore ActiveStore @p) } catch { $script:useActiveStore = $false }
    }
    try { return ,@(Get-NetFirewallRule @p) } catch { return $null }
}

function Get-FilterMap {
    param([string]$Kind)
    if ($filterMaps.ContainsKey($Kind)) { return $filterMaps[$Kind] }
    $p = @{ All = $true; ErrorAction = 'Stop' }
    if ($script:useActiveStore) { $p['PolicyStore'] = 'ActiveStore' }
    $map = $null
    try {
        $items = switch ($Kind) {
            'App' { Get-NetFirewallApplicationFilter @p }
            'Port' { Get-NetFirewallPortFilter @p }
            'Address' { Get-NetFirewallAddressFilter @p }
            'Service' { Get-NetFirewallServiceFilter @p }
        }
        $map = @{}
        foreach ($f in @($items)) {
            $id = [string](Get-Prop $f 'InstanceID')
            if ($id -and -not $map.ContainsKey($id)) { $map[$id] = $f }
        }
    } catch { $map = $null }
    $filterMaps[$Kind] = $map
    return $map
}

function Get-RuleFilter {
    param([string]$Kind, $Rule, [string]$Id)
    $map = Get-FilterMap $Kind
    if ($null -ne $map -and $map.ContainsKey($Id)) { return $map[$Id] }
    try {
        $f = switch ($Kind) {
            'App' { $Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop }
            'Port' { $Rule | Get-NetFirewallPortFilter -ErrorAction Stop }
            'Address' { $Rule | Get-NetFirewallAddressFilter -ErrorAction Stop }
            'Service' { $Rule | Get-NetFirewallServiceFilter -ErrorAction Stop }
        }
        $f = @($f) | Select-Object -First 1
        if ($null -ne $f) { return $f }
    } catch { }
    $script:filterProblem = $true
    return $null
}

function ConvertTo-RuleInfo {
    param($Rule)
    $name = [string](Get-Prop $Rule 'Name')
    $id = [string](Get-Prop $Rule 'InstanceID'); if (-not $id) { $id = $name }
    $display = [string](Get-Prop $Rule 'DisplayName'); if (-not $display) { $display = $name }
    $af = Get-RuleFilter 'App' $Rule $id
    $pf = Get-RuleFilter 'Port' $Rule $id
    $adf = Get-RuleFilter 'Address' $Rule $id
    $sf = Get-RuleFilter 'Service' $Rule $id

    $prog = '?'; $pkg = ''; if ($null -ne $af) { $prog = [string](Get-Prop $af 'Program'); if (-not $prog) { $prog = 'Any' }; $pkg = [string](Get-Prop $af 'Package') }
    $hasPkg = [bool]($pkg -and $pkg -ne 'Any' -and $pkg -ne '*')
    $svc = ''; if ($null -ne $sf) { $svc = [string](Get-Prop $sf 'Service') }
    $hasSvc = [bool]($svc -and $svc -ne 'Any' -and $svc -ne '*')
    $proto = '?'; $lports = @('?')
    if ($null -ne $pf) {
        $proto = [string](Get-Prop $pf 'Protocol'); if (-not $proto) { $proto = 'Any' }
        if ($proto -eq '6') { $proto = 'TCP' } elseif ($proto -eq '17') { $proto = 'UDP' }
        $lports = @(Get-Prop $pf 'LocalPort' | Where-Object { "$_" -ne '' } | ForEach-Object { "$_" })
        if ($lports.Count -eq 0) { $lports = @('Any') }
    }
    $remote = @('?')
    if ($null -ne $adf) {
        $remote = @(Get-Prop $adf 'RemoteAddress' | Where-Object { "$_" -ne '' } | ForEach-Object { "$_" })
        if ($remote.Count -eq 0) { $remote = @('Any') }
    }
    $profiles = @(Get-ProfileNames (Get-Prop $Rule 'Profile'))
    $group = [string](Get-Prop $Rule 'Group')
    $dgroup = [string](Get-Prop $Rule 'DisplayGroup'); if (-not $dgroup) { $dgroup = $group }
    if (-not $dgroup) { $dgroup = '(no group: custom rule)' }
    $origin = Get-RuleOrigin $group
    $source = [string](Get-Prop $Rule 'PolicyStoreSourceType'); if (-not $source) { $source = 'Local' }
    $edge = [string](Get-Prop $Rule 'EdgeTraversalPolicy')
    $action = [string](Get-Prop $Rule 'Action')
    $progState = '?'; if ($prog -ne '?') { $progState = Get-ProgramState $prog }
    $displayProg = $prog
    if ($hasSvc -and $prog -in 'Any', 'System') { $displayProg = "$prog (service $svc)" }
    elseif ($hasPkg -and $prog -eq 'Any') { $displayProg = 'Store app (package)' }
    if ($progState -eq 'Missing') { $displayProg += ' (MISSING)' }
    elseif ($progState -eq 'Unknown') { $displayProg += ' (not checked: admin needed)' }

    $onPublic = $profiles -contains 'Public'
    $remoteAnyone = [bool](@($remote | Where-Object { $_ -in 'Any', '*', 'Internet' }).Count)
    $ipProto = $proto -in 'Any', 'TCP', 'UDP'
    $risky = @(); if ($remoteAnyone -and $ipProto) { $risky = @(Get-RiskyHits $lports) }
    $anyAny = ($progState -eq 'Any' -and -not $hasPkg -and -not $hasSvc -and $proto -eq 'Any' -and ($lports -contains 'Any'))
    if (-not $anyAny -and $progState -eq 'Any' -and -not $hasPkg -and -not $hasSvc -and $ipProto -and ($lports -contains 'Any')) { $anyAny = $true }
    $nonMs = $origin -in 'Custom', 'Third-party'

    $flags = New-Object System.Collections.Generic.List[string]
    foreach ($k in $risky) { $flags.Add(('Port {0} ({1}) open to any address' -f $k, $riskyPorts[$k])) }
    if ($anyAny) { $flags.Add('Any program, any port') }
    if ($progState -eq 'Missing') { $flags.Add('Program no longer exists') }
    if ($nonMs) { $flags.Add(('{0} rule' -f $origin)) }
    if ($nonMs -and $edge -eq 'Allow') { $flags.Add('Edge traversal allowed') }
    if ($onPublic) { $flags.Add('Public') }
    if ($source -ne 'Local' -and $source -ne 'PersistentStore') { $flags.Add("From $source") }
    $review = ($risky.Count -gt 0 -or $anyAny -or $progState -eq 'Missing' -or $nonMs)

    return [pscustomobject]@{ Name = $name; DisplayName = $display; Group = $dgroup; Origin = $origin; Profiles = $profiles; ProfileText = (Format-Profiles $profiles)
        Protocol = $proto; LocalPort = ($lports -join ','); Remote = ($remote -join ','); Program = $prog; ProgramShown = $displayProg; ProgramState = $progState
        Source = $source; Action = $action; OnPublic = $onPublic; Risky = $risky; AnyAny = $anyAny; NonMs = $nonMs; Review = $review; Flags = $flags.ToArray()
        Fix = ('Disable-NetFirewallRule -Name {0}' -f (Get-Quoted $name)) }
}

Write-Host ''
Write-Host 'Firewall report (read-only, nothing is changed)' -ForegroundColor Cyan
if (-not $isAdmin) { Write-Host '[i] Not admin: the log file size shows as "Admin needed", programs in other users'' folders show as unknown, and Group Policy settings may not be readable.' -ForegroundColor DarkGray }

# ---------- Networks ----------
Write-Section 'Connected networks'
$activeProfiles = @()
$conns = $null
try { $conns = @(Get-NetConnectionProfile -ErrorAction Stop) } catch { }
if ($null -eq $conns) { Write-Host 'Networks: n/a (could not read Get-NetConnectionProfile)' -ForegroundColor DarkGray }
elseif ($conns.Count -eq 0) { Write-Host 'No connected networks right now.' -ForegroundColor DarkGray }
else {
    $netList = @()
    $n = 0
    foreach ($c in $conns) {
        $n++
        $prof = Get-CategoryProfile (Get-Prop $c 'NetworkCategory')
        if ($prof -ne 'n/a' -and $activeProfiles -notcontains $prof) { $activeProfiles += $prof }
        $cat = [string](Get-Prop $c 'NetworkCategory'); if ($cat -eq 'DomainAuthenticated') { $cat = 'Domain' }
        $ipv4 = [string](Get-Prop $c 'IPv4Connectivity'); if (-not $ipv4) { $ipv4 = 'n/a' }
        $alias = [string](Get-Prop $c 'InterfaceAlias'); if (-not $alias) { $alias = 'n/a' }
        $netList += [pscustomobject]@{ Network = "Network $n (name hidden)"; Adapter = $alias; Category = $cat; 'Firewall profile' = $prof; IPv4 = $ipv4 }
        Add-Row 'Network' ("Network $n") '' $prof '' '' '' '' '' '' '' '' '' ("Adapter: $alias; category: $cat; IPv4: $ipv4")
    }
    $netList | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    Write-Host 'Network names and Wi-Fi SSIDs are hidden on purpose.' -ForegroundColor DarkGray
}

# ---------- Profiles ----------
Write-Section 'Firewall profiles'
$profiles = $null
try { $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) } catch { try { $profiles = @(Get-NetFirewallProfile -ErrorAction Stop) } catch { } }
$gpoProfiles = $null
try { $gpoProfiles = @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction Stop) } catch { }
$profInfo = @()
if ($null -eq $profiles -or $profiles.Count -eq 0) { Write-Host 'Profiles: n/a (could not read Get-NetFirewallProfile; is the Windows Defender Firewall service, mpssvc, running?)' -ForegroundColor DarkGray }
else {
    $logFiles = @{}
    foreach ($p in $profiles) {
        $pn = [string](Get-Prop $p 'Name')
        $g = $null; if ($gpoProfiles) { $g = $gpoProfiles | Where-Object { [string](Get-Prop $_ 'Name') -eq $pn } | Select-Object -First 1 }
        $gpoSet = @()
        if ($g) {
            foreach ($prop in 'Enabled', 'DefaultInboundAction', 'DefaultOutboundAction', 'AllowInboundRules', 'NotifyOnListen', 'AllowLocalFirewallRules', 'LogBlocked', 'LogAllowed') {
                if (Test-Configured (Get-Prop $g $prop)) { $gpoSet += $prop }
            }
        }
        $policyText = 'n/a'; if ($null -ne $gpoProfiles) { $policyText = 'No'; if ($gpoSet.Count) { $policyText = 'Yes (' + ($gpoSet -join ', ') + ')' } }
        $enabled = ConvertTo-Bool (Get-Prop $p 'Enabled') $true
        $inbound = Get-ActionValue (Get-Prop $p 'DefaultInboundAction') 'Block'
        $outbound = Get-ActionValue (Get-Prop $p 'DefaultOutboundAction') 'Allow'
        $inText = $inbound; if (-not (Test-Configured (Get-Prop $p 'DefaultInboundAction'))) { $inText += ' (default)' }
        $outText = $outbound; if (-not (Test-Configured (Get-Prop $p 'DefaultOutboundAction'))) { $outText += ' (default)' }
        $allowIn = ConvertTo-Bool (Get-Prop $p 'AllowInboundRules') $true
        $notify = ConvertTo-Bool (Get-Prop $p 'NotifyOnListen') $true
        $logBlocked = ConvertTo-Bool (Get-Prop $p 'LogBlocked') $false
        $logAllowed = ConvertTo-Bool (Get-Prop $p 'LogAllowed') $false
        $localRules = ConvertTo-Bool (Get-Prop $p 'AllowLocalFirewallRules') $true
        $logFile = [string](Get-Prop $p 'LogFileName'); $logMax = Get-Prop $p 'LogMaxSizeKilobytes'
        if ($logFile) { $logFiles[$logFile] = $logMax }
        $inUse = $activeProfiles -contains $pn
        $profInfo += [pscustomobject]@{ Name = $pn; Enabled = $enabled; Inbound = $inbound; Outbound = $outbound; AllowIn = $allowIn; Notify = $notify
            LogBlocked = $logBlocked; LogAllowed = $logAllowed; LocalRules = $localRules; InUse = $inUse; GpoSet = $gpoSet; EnabledByGpo = ($gpoSet -contains 'Enabled')
            Row = [pscustomobject]@{ Profile = $pn; Firewall = (Format-Bool (Get-Prop $p 'Enabled') $true); 'In use now' = $(if ($inUse) { 'Yes' } else { 'No' })
                Inbound = $inText; Outbound = $outText; 'Block all incoming' = (Format-Bool (Get-Prop $p 'AllowInboundRules') $true 'No' 'YES')
                Notify = (Format-Bool (Get-Prop $p 'NotifyOnListen') $true); 'Log dropped' = (Format-Bool (Get-Prop $p 'LogBlocked') $false)
                'Log allowed' = (Format-Bool (Get-Prop $p 'LogAllowed') $false); 'Set by policy' = $policyText } }
        Add-Row 'Profile' $pn '' $pn '' '' '' '' '' '' '' $policyText '' ('Firewall {0}; inbound {1}; outbound {2}; block all incoming {3}; notify {4}; log dropped {5}; log allowed {6}; in use now {7}' -f
            $(if ($enabled) { 'On' } else { 'Off' }), $inbound, $outbound, $(if ($allowIn) { 'No' } else { 'Yes' }), $(if ($notify) { 'On' } else { 'Off' }),
            $(if ($logBlocked) { 'On' } else { 'Off' }), $(if ($logAllowed) { 'On' } else { 'Off' }), $(if ($inUse) { 'Yes' } else { 'No' }))
    }
    $profInfo | ForEach-Object { $_.Row } | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    foreach ($lf in $logFiles.Keys) {
        $maxText = 'n/a'; if ($logFiles[$lf]) { $maxText = '{0:N0} KB' -f [double]$logFiles[$lf] }
        $sizeText = 'Admin needed'
        if ($isAdmin) {
            $sizeText = 'not created yet'
            try {
                $full = [Environment]::ExpandEnvironmentVariables($lf)
                if (Test-Path -LiteralPath $full -PathType Leaf -ErrorAction Stop) { $sizeText = '{0:N0} KB now' -f ((Get-Item -LiteralPath $full -ErrorAction Stop).Length / 1KB) }
            } catch { $sizeText = 'n/a' }
        }
        Write-Host ('Log file       : {0} (max {1}; {2})' -f $lf, $maxText, $sizeText)
        Add-Row 'Profile' 'Log file' '' '' '' '' '' '' '' '' $lf '' '' ("Max $maxText; $sizeText")
    }
}

# ---------- Third-party firewalls ----------
Write-Section 'Firewall products (Windows Security Center)'
$products = @()
$fwProducts = $null
try { $fwProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'FirewallProduct' -ErrorAction Stop) } catch { }
if ($null -eq $fwProducts) { Write-Host 'Security Center: n/a (not available here; Windows Server has no Security Center)' -ForegroundColor DarkGray }
elseif ($fwProducts.Count -eq 0) { Write-Host 'No third-party firewall is registered. Windows Defender Firewall is the only firewall.' }
else {
    foreach ($fp in $fwProducts) {
        $nm = [string](Get-Prop $fp 'displayName'); if (-not $nm) { $nm = 'Unknown product' }
        $state = 'n/a'; $on = $null
        $ps = Get-Prop $fp 'productState'
        if ($null -ne $ps) {
            try { $hex = '{0:X6}' -f [int64]$ps; $on = ($hex.Substring(2, 2) -in '10', '11'); $state = $(if ($on) { 'On' } else { 'Off' }) } catch { }
        }
        $products += [pscustomobject]@{ Product = $nm; State = $state; On = $on }
        Add-Row 'Product' $nm '' '' '' 'Third-party' '' '' '' '' '' 'Security Center' '' ("State: $state")
    }
    $products | Select-Object Product, State | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
}
$thirdPartyOn = @($products | Where-Object { $_.On -eq $true } | ForEach-Object { $_.Product })

# ---------- Inbound rules ----------
Write-Section 'Inbound allow rules (enabled)'
Write-Host 'Reading firewall rules (can take a few seconds)...' -ForegroundColor DarkGray
$inRules = Get-EnabledRules 'Inbound' 'Allow'
$inInfo = @()
if ($null -eq $inRules) { Write-Host 'Rules: n/a (could not read Get-NetFirewallRule)' -ForegroundColor DarkGray }
else {
    $inInfo = @($inRules | ForEach-Object { ConvertTo-RuleInfo $_ })
    if (-not $script:useActiveStore) { Write-Host '[i] Could not read the active policy; showing local rules only (Group Policy rules are not included).' -ForegroundColor DarkGray }
    if ($script:filterProblem) { Write-Host '[i] Some rule details (program, ports or addresses) could not be read and show as "?"; those rules are not flagged.' -ForegroundColor DarkGray }
    $byOrigin = $inInfo | Group-Object Origin | Sort-Object Count -Descending | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name }
    Write-Host ('Total          : {0} enabled inbound allow rule(s)' -f $inInfo.Count)
    if ($inInfo.Count) {
        Write-Host ('By origin      : {0}' -f ($byOrigin -join ', '))
        Write-Host ('On Public      : {0}' -f @($inInfo | Where-Object OnPublic).Count)
        $groups = @($inInfo | Group-Object Group | ForEach-Object {
            [pscustomobject]@{ Group = $_.Name; Origin = (@($_.Group | ForEach-Object Origin | Sort-Object -Unique) -join '/'); Rules = $_.Count
                'On Public' = @($_.Group | Where-Object OnPublic).Count; 'To review' = @($_.Group | Where-Object Review).Count } } |
            Sort-Object @{ E = 'To review'; Descending = $true }, @{ E = 'Rules'; Descending = $true }, Group)
        $maxGroups = 25
        $shownGroups = $groups; if (-not $All -and $groups.Count -gt $maxGroups) { $shownGroups = @($groups | Select-Object -First $maxGroups) }
        $shownGroups | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
        if ($shownGroups.Count -lt $groups.Count) { Write-Host ('... and {0} more group(s). Use -All to see every group and rule.' -f ($groups.Count - $shownGroups.Count)) -ForegroundColor DarkGray }

        $reviewRules = @($inInfo | Where-Object Review)
        Write-Section ('Rules worth a look ({0})' -f $reviewRules.Count)
        if ($reviewRules.Count -eq 0) { Write-Host 'None: every enabled inbound allow rule is a Windows or Store app rule with a known program and no risky open port.' -ForegroundColor Green }
        else {
            $reviewRules | Sort-Object @{ E = { $_.Risky.Count + [int]$_.AnyAny }; Descending = $true }, DisplayName |
                Format-Table @{ N = 'Rule'; E = { $_.DisplayName } }, @{ N = 'Profiles'; E = { $_.ProfileText } }, @{ N = 'Proto'; E = { $_.Protocol } },
                    @{ N = 'Port'; E = { $_.LocalPort } }, @{ N = 'From'; E = { $_.Remote } }, @{ N = 'Program'; E = { $_.ProgramShown } },
                    @{ N = 'Why'; E = { ($_.Flags | Where-Object { $_ -ne 'Public' }) -join '; ' } } -AutoSize -Wrap | Out-String -Width 240 | Write-Host
        }
        if ($All) {
            Write-Section ('Every enabled inbound allow rule ({0})' -f $inInfo.Count)
            $inInfo | Sort-Object Group, DisplayName |
                Format-Table @{ N = 'Group'; E = { $_.Group } }, @{ N = 'Rule'; E = { $_.DisplayName } }, @{ N = 'Profiles'; E = { $_.ProfileText } },
                    @{ N = 'Proto'; E = { $_.Protocol } }, @{ N = 'Port'; E = { $_.LocalPort } }, @{ N = 'From'; E = { $_.Remote } },
                    @{ N = 'Program'; E = { $_.ProgramShown } }, @{ N = 'Flags'; E = { $_.Flags -join '; ' } } -AutoSize -Wrap | Out-String -Width 260 | Write-Host
        }
    }
    foreach ($r in $inInfo) {
        $fix = ''; if ($r.Review) { $fix = $r.Fix }
        Add-Row 'InboundRule' $r.DisplayName $r.Name $r.ProfileText $r.Group $r.Origin 'Allow' $r.Protocol $r.LocalPort $r.Remote $r.Program $r.Source ($r.Flags -join '; ') '' $fix
    }
}

# ---------- Managed settings ----------
Write-Section 'Group Policy and managed settings'
$gpoRules = @($inInfo | Where-Object { $_.Source -eq 'GroupPolicy' })
$mdmRules = @($inInfo | Where-Object { $_.Source -eq 'MDM' })
if ($null -eq $gpoProfiles) { Write-Host 'Group Policy profile settings: n/a (could not read the RSOP policy store)' -ForegroundColor DarkGray }
else {
    $managed = @($profInfo | Where-Object { $_.GpoSet.Count -gt 0 })
    if ($managed.Count -eq 0) { Write-Host 'Profile settings : none set by Group Policy' }
    else { foreach ($m in $managed) { Write-Host ('Profile settings : {0} - {1}' -f $m.Name, ($m.GpoSet -join ', ')) } }
}
Write-Host ('Rules from policy: {0} from Group Policy, {1} from MDM (Intune or similar)' -f $gpoRules.Count, $mdmRules.Count)
$localIgnored = @($profInfo | Where-Object { -not $_.LocalRules } | ForEach-Object { $_.Name })
if ($localIgnored.Count) { Write-Host ('Local rules      : IGNORED on {0} (policy only applies its own rules)' -f ($localIgnored -join ', ')) -ForegroundColor Yellow }
Add-Row 'Policy' 'Rules from Group Policy' '' '' '' '' '' '' '' '' '' 'GroupPolicy' '' ([string]$gpoRules.Count)
Add-Row 'Policy' 'Rules from MDM' '' '' '' '' '' '' '' '' '' 'MDM' '' ([string]$mdmRules.Count)

# ---------- Outbound ----------
$outInfo = @()
if ($IncludeOutbound) {
    Write-Section 'Outbound rules (enabled)'
    $outRules = Get-EnabledRules 'Outbound' ''
    if ($null -eq $outRules) { Write-Host 'Outbound rules: n/a (could not read Get-NetFirewallRule)' -ForegroundColor DarkGray }
    else {
        $outInfo = @($outRules | ForEach-Object { ConvertTo-RuleInfo $_ })
        $allowN = @($outInfo | Where-Object { $_.Action -in 'Allow', '2' }).Count
        $blockN = @($outInfo | Where-Object { $_.Action -in 'Block', '4' }).Count
        Write-Host ('Total          : {0} enabled outbound rule(s): {1} allow, {2} block' -f $outInfo.Count, $allowN, $blockN)
        $blockDefault = @($profInfo | Where-Object { $_.Outbound -eq 'Block' } | ForEach-Object { $_.Name })
        if ($blockDefault.Count) { Write-Host ('Outbound default is Block on {0}, so only the allow rules let apps out there.' -f ($blockDefault -join ', ')) }
        else { Write-Host 'Outbound default is Allow, so outbound allow rules change nothing; block rules are what matter.' -ForegroundColor DarkGray }
        $outShow = @($outInfo | Where-Object { $_.NonMs -or $_.ProgramState -eq 'Missing' })
        if ($outShow.Count) {
            $outShow | Sort-Object Action, DisplayName |
                Format-Table @{ N = 'Rule'; E = { $_.DisplayName } }, @{ N = 'Action'; E = { $_.Action } }, @{ N = 'Profiles'; E = { $_.ProfileText } },
                    @{ N = 'Proto'; E = { $_.Protocol } }, @{ N = 'Program'; E = { $_.ProgramShown } }, @{ N = 'Origin'; E = { $_.Origin } } -AutoSize -Wrap | Out-String -Width 220 | Write-Host
        } else { Write-Host 'No custom outbound rules and none for missing programs.' }
        foreach ($r in $outInfo) {
            $fix = ''; if ($r.ProgramState -eq 'Missing') { $fix = $r.Fix }
            Add-Row 'OutboundRule' $r.DisplayName $r.Name $r.ProfileText $r.Group $r.Origin $r.Action $r.Protocol $r.LocalPort $r.Remote $r.Program $r.Source (($r.Flags | Where-Object { $_ -notlike 'Port *' -and $_ -ne 'Any program, any port' }) -join '; ') '' $fix
        }
    }
}

# ---------- Build findings ----------
$maxCmds = 10
function Get-RuleCommands {
    param([object[]]$Rules, [string]$Verb = 'Disable-NetFirewallRule')
    $c = @($Rules | Select-Object -First $maxCmds | ForEach-Object { '{0} -Name {1}    # {2}' -f $Verb, (Get-Quoted $_.Name), $_.DisplayName })
    if (@($Rules).Count -gt $maxCmds) { $c += ('# ...and {0} more; run with -CsvPath to get every rule name' -f (@($Rules).Count - $maxCmds)) }
    return ,$c
}
function Get-PolicyNote {
    param([object[]]$Rules)
    $managed = @($Rules | Where-Object { $_.Source -in 'GroupPolicy', 'MDM' })
    if ($managed.Count -eq 0) { return '' }
    return (' {0} of these come from Group Policy or MDM ({1}); change those in the policy or ask IT, a local command won''t stick.' -f $managed.Count, (Format-RuleList $managed))
}
function Format-RuleList { param([object[]]$Rules) $n = @($Rules | Select-Object -First 5 | ForEach-Object { '"' + $_.DisplayName + '"' }); $t = $n -join ', '; if (@($Rules).Count -gt 5) { $t += (' and {0} more' -f (@($Rules).Count - 5)) }; return $t }

$offProfiles = @($profInfo | Where-Object { -not $_.Enabled })
if ($offProfiles.Count) {
    $names = @($offProfiles | ForEach-Object { $_.Name })
    $usedOff = @($offProfiles | Where-Object InUse | ForEach-Object { $_.Name })
    $usedText = ''; if ($usedOff.Count) { $usedText = (' Your current network uses the {0} profile, so it has no Windows firewall right now.' -f ($usedOff -join ' and ')) }
    if ($thirdPartyOn.Count) {
        Add-Finding ('Windows Defender Firewall is off for the {0} profile(s), but {1} is registered as your firewall and is on.{2}' -f ($names -join ', '), ($thirdPartyOn -join ', '), $usedText) ('That is normal while {0} is in charge. If you uninstall it, turn Windows Defender Firewall back on.' -f ($thirdPartyOn -join ', ')) @()
    } else {
        $fix = 'Turn it back on in Windows Security > Firewall & network protection, or run this in an admin PowerShell:'
        if (@($offProfiles | Where-Object EnabledByGpo).Count) { $fix = 'Group Policy turns it off on this PC: ask whoever manages it (IT), or fix the policy in gpedit.msc > Computer Configuration > Windows Settings > Security Settings > Windows Defender Firewall. The local command is:' }
        Add-Finding ('Windows Defender Firewall is OFF for the {0} profile(s) and no other firewall is registered.{1}' -f ($names -join ', '), $usedText) $fix @('Set-NetFirewallProfile -Profile {0} -Enabled True' -f ($names -join ','))
    }
}
$allowDefault = @($profInfo | Where-Object { $_.Enabled -and $_.Inbound -eq 'Allow' })
if ($allowDefault.Count) {
    $names = @($allowDefault | ForEach-Object { $_.Name })
    Add-Finding ('The {0} profile(s) allow all incoming connections by default, so anything not blocked by a rule gets in. Windows'' default is Block.' -f ($names -join ', ')) 'Set the default back to Block in an admin PowerShell (or ask IT if Group Policy sets it):' @('Set-NetFirewallProfile -Profile {0} -DefaultInboundAction Block' -f ($names -join ','))
}
if ($localIgnored.Count) {
    Add-Finding ('Group Policy tells the firewall to ignore rules made on this PC for the {0} profile(s). Apps that add their own rules (games, file sharing, remote tools) may silently not work.' -f ($localIgnored -join ', ')) 'This is usually a deliberate work or school setting. Ask IT if an app you need can''t accept connections.' @()
}

$riskyRules = @($inInfo | Where-Object { $_.Risky.Count -gt 0 })
if ($riskyRules.Count) {
    $pub = @($riskyRules | Where-Object OnPublic)
    $ports = @($riskyRules | ForEach-Object { $_.Risky } | Sort-Object -Unique | ForEach-Object { '{0} ({1})' -f $_, $riskyPorts[$_] })
    $pubText = ''; if ($pub.Count) { $pubText = (' {0} of them apply on Public networks too (cafes, hotels, airports).' -f $pub.Count) }
    Add-Finding ('{0} inbound rule(s) let any address reach a risky port: {1}. Rules: {2}.{3}' -f $riskyRules.Count, ($ports -join ', '), (Format-RuleList $riskyRules), $pubText) ('If you don''t use the feature, disable the rule. If you do, limit it to your own network instead (Set-NetFirewallRule -Name <name> -RemoteAddress LocalSubnet). Remote Desktop, SSH and remote-control apps are covered in more depth by Find-RemoteAccess.ps1; Get-ListeningPorts.ps1 shows whether anything is actually listening on these ports.' + (Get-PolicyNote $riskyRules) + ' Commands to disable (admin PowerShell):') (Get-RuleCommands $riskyRules)
}
$anyRules = @($inInfo | Where-Object AnyAny)
if ($anyRules.Count) {
    Add-Finding ('{0} inbound rule(s) allow ANY program on ANY port, which punches a hole for everything: {1}.' -f $anyRules.Count, (Format-RuleList $anyRules)) 'These are usually left over from troubleshooting ("just let it through"). Disable them, then add a narrower rule for the one app that needs it if something stops working. Commands (admin PowerShell):' (Get-RuleCommands $anyRules)
}
$publicCustom = @($inInfo | Where-Object { $_.OnPublic -and $_.NonMs })
if ($publicCustom.Count) {
    Add-Finding ('{0} custom or third-party inbound rule(s) apply on Public networks, where you trust nobody nearby: {1}.' -f $publicCustom.Count, (Format-RuleList $publicCustom)) 'If the app only needs to be reachable at home or work, take Public off the rule (keep Domain and Private), or disable it. Example: Set-NetFirewallRule -Name <name> -Profile Domain,Private. Commands to disable (admin PowerShell):' (Get-RuleCommands $publicCustom)
}
$stale = @(@($inInfo) + @($outInfo) | Where-Object { $_.ProgramState -eq 'Missing' })
if ($stale.Count) {
    Add-Finding ('{0} firewall rule(s) point to programs that no longer exist, usually left over from apps you uninstalled: {1}.' -f $stale.Count, (Format-RuleList $stale)) 'They are harmless until something new appears at that path. Disable them first; once nothing breaks, you can delete them with Remove-NetFirewallRule -Name <name>. Commands (admin PowerShell):' (Get-RuleCommands $stale)
}
$customOther = @($inInfo | Where-Object { $_.NonMs -and -not $_.OnPublic -and $_.Risky.Count -eq 0 -and -not $_.AnyAny -and $_.ProgramState -ne 'Missing' })
if ($customOther.Count) {
    Add-Finding ('{0} other custom or third-party inbound rule(s) are enabled (Domain/Private only): {1}.' -f $customOther.Count, (Format-RuleList $customOther)) 'Check that you still use each app. Disable any you don''t recognise with Disable-NetFirewallRule -Name <name> (names are in the table above or in -CsvPath).' @()
}
$quietProfiles = @($profInfo | Where-Object { $_.Enabled -and $_.InUse -and -not $_.Notify })
if ($quietProfiles.Count) {
    $names = @($quietProfiles | ForEach-Object { $_.Name })
    Add-Finding ('Notifications are off for the {0} profile your network uses, so you won''t be told when the firewall blocks a new app.' -f ($names -join ', ')) 'Optional: turn them on in Windows Security > Firewall & network protection > Firewall notification settings, or in an admin PowerShell:' @('Set-NetFirewallProfile -Profile {0} -NotifyOnListen True' -f ($names -join ','))
}
$noLog = @($profInfo | Where-Object { $_.Enabled -and $_.InUse -and -not $_.LogBlocked })
if ($noLog.Count) {
    $names = @($noLog | ForEach-Object { $_.Name })
    Add-Finding ('Dropped connections are not logged for the {0} profile your network uses (Windows'' default). Without the log you can''t see what the firewall blocked when an app misbehaves.' -f ($names -join ', ')) 'Optional, handy for troubleshooting. In an admin PowerShell:' @('Set-NetFirewallProfile -Profile {0} -LogBlocked True -LogMaxSizeKilobytes 16384' -f ($names -join ','))
}
$offProducts = @($products | Where-Object { $_.On -eq $false })
if ($offProducts.Count) {
    Add-Finding ('Security Center reports the third-party firewall {0} as off.' -f (@($offProducts | ForEach-Object Product) -join ', ')) 'Open that product and turn its firewall on, or uninstall it if you no longer use it so Windows Defender Firewall takes over.' @()
}

# ---------- Findings ----------
Write-Section 'Findings'
if ($profInfo.Count -eq 0 -and $null -eq $inRules) { Write-Host 'Could not read the firewall settings or rules, so there is nothing to judge. Check that the Windows Defender Firewall service (mpssvc) is running and try again from an admin PowerShell.' -ForegroundColor Yellow }
elseif ($findings.Count -eq 0) { Write-Host 'The firewall looks fine: on for every profile, blocking incoming by default and no risky or leftover inbound rules.' -ForegroundColor Green }
else {
    $i = 0
    foreach ($f in $findings) {
        $i++
        Write-Host ("$i. " + $f.Text)
        if ($f.Fix) { Write-Host ('   Fix: ' + $f.Fix) -ForegroundColor DarkCyan }
        foreach ($c in $f.Commands) { Write-Host ('     ' + $c) -ForegroundColor Gray }
        Add-Row 'Finding' ("Finding $i") '' '' '' '' '' '' '' '' '' '' '' $f.Text (@(@($f.Fix) + @($f.Commands) | Where-Object { $_ }) -join ' | ')
    }
}
Write-Host ''
Write-Host 'Nothing was changed. The commands above are for you to run yourself in an admin PowerShell. Get-ListeningPorts.ps1 shows what is actually listening; Find-RemoteAccess.ps1 covers Remote Desktop and remote-control apps.' -ForegroundColor DarkGray

if ($CsvPath) {
    try {
        $rows | Select-Object Section, Item, RuleName, Profile, Group, Origin, Action, Protocol, LocalPort, RemoteAddress, Program, Source, Flags, Text, Fix |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}
