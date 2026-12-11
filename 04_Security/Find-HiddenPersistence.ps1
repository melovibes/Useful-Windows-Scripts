<#
.SYNOPSIS
    Find-HiddenPersistence.ps1 - Checks the lesser-known places where a program
    can set itself to start automatically with Windows, beyond the Run keys,
    Startup folders, services and scheduled tasks. Read-only.

.DESCRIPTION
    Task Manager's Startup tab and the usual startup lists only show the Run
    keys and Startup folders. Malware, adware and some "optimizer" tools also
    use older, quieter places that those lists never show. This script checks
    those places and flags anything that is not a Windows default:

      Winlogon            Shell (normally explorer.exe) and Userinit (normally
                          userinit.exe); extra programs added here start at
                          every sign-in
      Logon scripts       UserInitMprLogonScript and Group Policy startup,
                          shutdown, logon and logoff scripts
      Debugger hijacks    Image File Execution Options "Debugger" values, which
                          run another program whenever a chosen program starts.
                          Used for the classic "sticky keys" backdoor on sethc.exe,
                          utilman.exe and other sign-in screen tools, and for
                          SilentProcessExit monitor programs
      DLLs loaded widely  AppInit_DLLs (loaded into most programs that use
                          user32.dll), AppCertDlls, and the Winlogon Notify list
      Early boot          BootExecute and SetupExecute (normally only
                          "autocheck autochk *")
      Sign-in packages    LSA authentication, notification and security packages,
                          LSA extensions, and SecurityProviders
      Helpers             Print monitors, Netsh helper DLLs, time providers
      Active Setup        StubPath programs run once per user at sign-in
      Other logon spots   Legacy Explorer Load and Run values, policy Run keys,
                          Terminal Server initial program
      Screensaver         A .scr file is a program; it runs when the screensaver
                          starts
      WMI subscriptions   Permanent WMI event consumers (command line or script)
                          that run when an event happens, for example at startup

    For each entry it finds the program file behind it, checks whether the file
    exists and who signed it, and whether it sits in Temp, Downloads, a user
    profile, the Public folder or a network share. Known Windows defaults are
    marked OK. Entries left behind by uninstalled apps (file missing) are Warn.
    Unsigned programs, programs in user-writable folders, extra Winlogon
    programs, early-boot changes and sign-in packages that are not from
    Microsoft are raised to Warn or Risk. Each row is rated OK, Info, Warn or
    Risk, and numbered findings come last, worst first, with fixes you apply
    yourself.

    The normal startup places are covered elsewhere: Run / RunOnce keys, Startup
    folders, services and scheduled tasks by Find-SuspiciousStartup.ps1 and
    Get-StartupImpact.ps1.

    Safety level : READ-ONLY. Reads the registry and the WMI repository. Changes
                   nothing, makes no network calls and writes nothing unless you
                   pass -CsvPath.
    Admin        : Optional. Without admin, the permanent WMI event
                   subscriptions usually can't be read and show as
                   "Admin needed".

.PARAMETER All
    Also list the known Windows defaults and Microsoft's built-in entries (hidden
    by default).

.PARAMETER CsvPath
    Save every entry found, including built-in ones, with its status, program
    file, signature and issues to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Find-HiddenPersistence.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\04_Security\Find-HiddenPersistence.ps1 -All -CsvPath "$env:USERPROFILE\Desktop\hidden-persistence.csv"
#>
[CmdletBinding()]
param(
    [switch]$All,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

$rank = @{ OK = 0; Info = 1; Warn = 2; Risk = 3 }
$colors = @{ OK = 'Green'; Info = 'Cyan'; Warn = 'Yellow'; Risk = 'Red' }
$rows = New-Object System.Collections.Generic.List[object]

$winRoot = ([string]$env:SystemRoot).TrimEnd('\')
if (-not $winRoot) { $winRoot = 'C:\Windows' }
$sys32 = $winRoot + '\System32'
$sysWow = $winRoot + '\SysWOW64'

$HKLM = 'Registry::HKEY_LOCAL_MACHINE'
$HKCU = 'Registry::HKEY_CURRENT_USER'
$WinlogonLM = "$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$SessionMgr = "$HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"

$accessibilityExes = @('sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe')

# ---------------------------------------------------------------- registry helpers
function Get-RegKey([string]$Path) {
    try { return Get-Item -LiteralPath $Path -ErrorAction Stop } catch { return $null }
}
function Get-RegValue([string]$Path, [string]$Name = '') {
    $k = Get-RegKey $Path
    if ($null -eq $k) { return $null }
    try { return $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } catch { return $null }
}
function Get-RegSubKeys([string]$Path) {
    if ($null -eq (Get-RegKey $Path)) { return @() }
    try { return @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop) } catch { return @() }
}
function Get-RegValueNames([string]$Path) {
    $k = Get-RegKey $Path
    if ($null -eq $k) { return @() }
    try { return @($k.GetValueNames() | Where-Object { $_ -ne '' }) } catch { return @() }
}
function ConvertTo-StringList($v) {
    if ($null -eq $v) { return @() }
    if ($v -is [array]) { return @($v | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -ne '' }) }
    $s = [string]$v
    if ($s.Trim() -eq '') { return @() }
    return @($s)
}

# ---------------------------------------------------------------- file helpers
function Get-ProgramFromCommand([string]$raw) {
    # Pulls the program out of a command like "C:\Program Files\App\app.exe" /x
    if ([string]::IsNullOrWhiteSpace($raw)) { return '' }
    $s = $raw.Trim()
    try { $s = [Environment]::ExpandEnvironmentVariables($s) } catch { }
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -gt 1) { return $s.Substring(1, $end - 1) }
        return $s.Trim('"')
    }
    if ($s -match '^(.*?\.(exe|dll|com|bat|cmd|vbs|vbe|js|jse|ps1|scr|msc|wsf|hta))(\s|,|$)') { return $matches[1] }
    if ($s -match '^(\S+)') { return $matches[1] }
    return $s
}

function Resolve-ProgramPath([string]$prog) {
    # Bare names (explorer.exe, scecli) are looked up in System32, then SysWOW64.
    if ([string]::IsNullOrWhiteSpace($prog)) { return '' }
    $p = $prog.Trim().Trim('"')
    try { $p = [Environment]::ExpandEnvironmentVariables($p) } catch { }
    if ($p -match '^\\\\\.\\') { $p = $p.Substring(4) }           # \.\C:\... device prefix
    if ($p -match '^\\SystemRoot\\') { $p = $winRoot + $p.Substring(11) }
    if ($p -match '[\\/]') { return $p }
    $names = @($p)
    if ($p -notmatch '\.') { $names += "$p.exe"; $names += "$p.dll" }
    foreach ($dir in @($sys32, $sysWow, $winRoot)) {
        foreach ($n in $names) {
            $cand = $dir.TrimEnd('\') + '\' + $n
            if (Test-FileExists $cand) { return $cand }
        }
    }
    if ($p -notmatch '\.') { return ($sys32 + '\' + $p + '.exe') }
    return ($sys32 + '\' + $p)
}

function Get-LaunchedFile([string]$command) {
    # For script hosts (rundll32, wscript, powershell ...) return the DLL or script they run.
    $prog = Get-ProgramFromCommand $command
    $leaf = ''
    if ($prog) { $leaf = ($prog -split '[\\/]')[-1].ToLowerInvariant() }
    $rest = $command.Trim()
    if ($rest.StartsWith('"')) {
        $end = $rest.IndexOf('"', 1)
        if ($end -ge 0) { $rest = $rest.Substring($end + 1) } else { $rest = '' }
    } elseif ($prog -and $rest.Length -ge $prog.Length) {
        $rest = $rest.Substring([Math]::Min($prog.Length, $rest.Length))
    }
    if ($leaf -eq 'rundll32.exe') {
        if ($rest -match '^\s*"?([^,"]+?\.dll)') { return $matches[1].Trim() }
    } elseif ($leaf -in @('wscript.exe', 'cscript.exe', 'mshta.exe')) {
        if ($rest -match '^\s*"([^"]+\.(vbs|vbe|js|jse|wsf|hta))"' -or $rest -match '^\s*(\S+\.(vbs|vbe|js|jse|wsf|hta))') { return $matches[1] }
    } elseif ($leaf -in @('powershell.exe', 'pwsh.exe')) {
        if ($rest -match '(?i)-file\s+"([^"]+)"' -or $rest -match '(?i)-file\s+(\S+)') { return $matches[1] }
    }
    return $prog
}

function Test-FileExists([string]$file) {
    if ([string]::IsNullOrWhiteSpace($file)) { return $false }
    try { return [bool](Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop) } catch { return $false }
}

$sigCache = @{}
function Get-SigInfo([string]$file) {
    $res = @{ Exists = $null; Signature = ''; Signer = '' }
    if ([string]::IsNullOrWhiteSpace($file)) { return $res }
    $key = $file.ToLowerInvariant()
    if ($sigCache.ContainsKey($key)) { return $sigCache[$key] }
    $exists = Test-FileExists $file
    $res.Exists = $exists
    if ($exists) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
            $res.Signature = [string]$sig.Status
            if ($sig.SignerCertificate) { $res.Signer = $sig.SignerCertificate.GetNameInfo('SimpleName', $false) }
        } catch { $res.Signature = 'Unknown' }
    } else { $res.Signature = 'Missing file' }
    $sigCache[$key] = $res
    return $res
}

function Test-InWindows([string]$file) {
    if (-not $file) { return $false }
    $f = $file.ToLowerInvariant()
    $w = $winRoot.ToLowerInvariant()
    return ($f.StartsWith($w + '\') -and $f -notmatch '\\windows\\temp\\')
}

function Get-WritableNote([string]$file) {
    if (-not $file) { return '' }
    $f = $file.ToLowerInvariant()
    if ($f -match '^\\\\') { return 'runs from a network share' }
    if ($f -match '\\appdata\\local\\temp\\|\\windows\\temp\\') { return 'in a Temp folder' }
    if ($f -match '\\downloads\\') { return 'in a Downloads folder' }
    if ($f -match '\\users\\public\\') { return 'in the Public folder' }
    if ($f -match '\\users\\') { return "inside a user's profile" }
    if ($f -match '\\programdata\\') { return 'in ProgramData' }
    return ''
}

function Test-ScriptHost([string]$command) {
    return ($command -match '(?i)(powershell|pwsh|cmd(\.exe)?\s+/c|wscript|cscript|mshta|rundll32|regsvr32|\bnode(\.exe)?\b|python)')
}
function Test-Encoded([string]$command) {
    return ($command -match '(?i)\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|-w(indowstyle)?\s+hidden')
}

function Get-Prop($obj, [string]$name) {
    if ($null -eq $obj) { return $null }
    $p = $obj.PSObject.Properties[$name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# ---------------------------------------------------------------- rows
function Add-Row {
    param(
        [string]$Location,
        [string]$Entry,
        [string]$Command,
        [string]$RegPath,
        [string]$Kind = 'program',      # program | package | builtin-name | info
        [switch]$BuiltIn,
        [string]$Note = ''
    )
    $binary = ''
    $sig = @{ Exists = $null; Signature = ''; Signer = '' }
    if ($Kind -ne 'info') {
        $prog = Get-LaunchedFile $Command
        $binary = Resolve-ProgramPath $prog
        $sig = Get-SigInfo $binary
    }
    $isMs = ($sig.Signer -match '^Microsoft')
    $rows.Add([pscustomobject]@{
        Location = $Location; Entry = $Entry; Command = $Command; Binary = $binary
        Exists = $sig.Exists; Signature = $sig.Signature; Signer = $sig.Signer
        Microsoft = [bool]$isMs; BuiltIn = [bool]$BuiltIn; Kind = $Kind
        Writable = (Get-WritableNote $binary)
        Status = 'OK'; Issues = (New-Object System.Collections.Generic.List[string])
        Fix = ''; RegPath = $RegPath; Note = $Note
    })
}

function Set-RowStatus($row, [string]$Status, [string]$Issue, [string]$Fix = '') {
    if ($rank[$Status] -gt $rank[$row.Status]) { $row.Status = $Status }
    if ($Issue) { $row.Issues.Add($Issue) }
    if ($Fix -and -not $row.Fix) { $row.Fix = $Fix }
}

# ---------------------------------------------------------------- 1. Winlogon
$winlogonReadable = ($null -ne (Get-RegKey $WinlogonLM))
$shell = [string](Get-RegValue $WinlogonLM 'Shell')
if (-not $shell.Trim() -and $winlogonReadable) { $shell = 'explorer.exe' }
$shellParts = @($shell -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($part in $shellParts) {
    $leaf = ((Get-ProgramFromCommand $part) -split '[\\/]')[-1]
    if ($leaf -ieq 'explorer.exe') {
        Add-Row 'Winlogon' 'Shell' $part $WinlogonLM -BuiltIn
    } else {
        Add-Row 'Winlogon' 'Shell (extra)' $part $WinlogonLM -Note 'Winlogon starts this instead of, or in addition to, Explorer'
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Risk' 'Winlogon Shell is not the normal explorer.exe' 'If you did not set this on purpose (for example a kiosk shell), change Shell back to explorer.exe under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon (export the key first) and scan with Microsoft Defender.'
    }
}
foreach ($pol in @("$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "$HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System")) {
    $ps = [string](Get-RegValue $pol 'Shell')
    if ($ps.Trim()) {
        $scope = if ($pol -like "$HKCU*") { 'policy, your user' } else { 'policy, all users' }
        Add-Row 'Winlogon' "Shell ($scope)" $ps $pol -Note 'A policy shell replaces Explorer for this account'
        $r = $rows[$rows.Count - 1]
        $leaf = ((Get-ProgramFromCommand $ps) -split '[\\/]')[-1]
        if ($leaf -ine 'explorer.exe') {
            Set-RowStatus $r 'Warn' 'a policy sets a different shell' 'Normal on locked-down kiosk or company PCs. On a home PC, check who set it.'
        } else { $r.BuiltIn = $true }
    }
}

$userinit = [string](Get-RegValue $WinlogonLM 'Userinit')
if (-not $userinit.Trim() -and $winlogonReadable) { $userinit = "$sys32\userinit.exe," }
$userinitParts = @($userinit -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($part in $userinitParts) {
    $leaf = ((Get-ProgramFromCommand $part) -split '[\\/]')[-1]
    if ($leaf -ieq 'userinit.exe') {
        Add-Row 'Winlogon' 'Userinit' $part $WinlogonLM -BuiltIn
    } else {
        Add-Row 'Winlogon' 'Userinit (extra)' $part $WinlogonLM -Note 'Runs at every sign-in, before Explorer'
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Risk' 'extra program added to Winlogon Userinit' 'The normal value is C:\Windows\system32\userinit.exe, with nothing after the comma. If you do not recognize this program, scan with Microsoft Defender, then remove it from Userinit (export the key first).'
    }
}

foreach ($v in 'Taskman', 'AppSetup', 'GinaDLL') {
    $val = [string](Get-RegValue $WinlogonLM $v)
    if ($val.Trim()) {
        Add-Row 'Winlogon' $v $val $WinlogonLM
        $r = $rows[$rows.Count - 1]
        if ($v -eq 'Taskman') { Set-RowStatus $r 'Warn' 'replaces Task Manager' 'Remove the Taskman value to get the normal Task Manager back (export the key first).' }
        elseif ($v -eq 'GinaDLL') { Set-RowStatus $r 'Warn' 'custom sign-in DLL (GinaDLL)' 'GinaDLL is a legacy sign-in hook. Remove it unless you know which software needs it.' }
        else { Set-RowStatus $r 'Warn' 'Winlogon AppSetup runs this at sign-in' 'Check which program this is; AppSetup is empty on a normal PC.' }
    }
}

# Winlogon Notify (legacy, ignored by Windows 7 and later, but still a known hiding place)
foreach ($n in (Get-RegSubKeys "$WinlogonLM\Notify")) {
    $np = "$WinlogonLM\Notify\$($n.PSChildName)"
    $dll = [string](Get-RegValue $np 'DllName')
    if ($dll.Trim()) {
        Add-Row 'Winlogon' "Notify: $($n.PSChildName)" $dll $np
    }
}

# Logon script for this user
$mpr = [string](Get-RegValue "$HKCU\Environment" 'UserInitMprLogonScript')
if ($mpr.Trim()) {
    Add-Row 'Logon scripts' 'UserInitMprLogonScript' $mpr "$HKCU\Environment"
    $r = $rows[$rows.Count - 1]
    Set-RowStatus $r 'Warn' 'a logon script runs for your user' 'Company PCs use this for mapped drives. On a home PC, check what it runs; remove the value under HKCU\Environment if it is unwanted.'
}

# ---------------------------------------------------------------- 2. Group Policy scripts
function Read-GpScripts([string]$base, [string]$type, [string]$label) {
    $typeKey = "$base\$type"
    foreach ($gpo in (Get-RegSubKeys $typeKey)) {
        $gp = "$typeKey\$($gpo.PSChildName)"
        $fsPath = [string](Get-RegValue $gp 'FileSysPath')
        $gpoName = [string](Get-RegValue $gp 'DisplayName')
        foreach ($s in (Get-RegSubKeys $gp)) {
            $sp = "$gp\$($s.PSChildName)"
            $script = [string](Get-RegValue $sp 'Script')
            $params = [string](Get-RegValue $sp 'Parameters')
            if (-not $script.Trim()) { continue }
            $full = $script
            if ($script -notmatch '^(\\\\|[A-Za-z]:\\)' -and $fsPath) { $full = $fsPath.TrimEnd('\') + '\' + $type + '\' + $script }
            $cmd = $full
            if ($params.Trim()) { $cmd = "$full $params" }
            $entry = $label
            if ($gpoName) { $entry = "$label ($gpoName)" }
            Add-Row 'Logon scripts' $entry $cmd $sp
            $r = $rows[$rows.Count - 1]
            Set-RowStatus $r 'Info' 'Group Policy script' 'Company and school PCs often use these. On a home PC, check what the script does (open it in Notepad).'
        }
    }
}
Read-GpScripts "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts" 'Startup' 'Startup script (all users)'
Read-GpScripts "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts" 'Shutdown' 'Shutdown script (all users)'
Read-GpScripts "$HKCU\Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts" 'Logon' 'Logon script (your user)'
Read-GpScripts "$HKCU\Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts" 'Logoff' 'Logoff script (your user)'
Read-GpScripts "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Scripts" 'Startup' 'Startup script (policy)'
Read-GpScripts "$HKCU\Software\Policies\Microsoft\Windows\System\Scripts" 'Logon' 'Logon script (policy)'

# ---------------------------------------------------------------- 3. Debugger hijacks (IFEO, SilentProcessExit)
foreach ($ifeo in @("$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                    "$HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")) {
    $wow = if ($ifeo -match 'WOW6432Node') { ' (32-bit)' } else { '' }
    foreach ($exe in (Get-RegSubKeys $ifeo)) {
        $ep = "$ifeo\$($exe.PSChildName)"
        $dbg = [string](Get-RegValue $ep 'Debugger')
        if (-not $dbg.Trim()) { continue }
        $target = $exe.PSChildName
        Add-Row 'Debugger hijacks' "$target$wow" $dbg $ep -Note "Runs instead of $target whenever $target starts"
        $r = $rows[$rows.Count - 1]
        if ($accessibilityExes -contains $target.ToLowerInvariant()) {
            Set-RowStatus $r 'Risk' "debugger on the sign-in screen tool $target (the 'sticky keys' backdoor trick)" 'A debugger on sethc.exe, utilman.exe and similar lets anyone at the sign-in screen open a command prompt as SYSTEM. Unless you set this yourself, delete the Debugger value (export the key first) and run a full Microsoft Defender scan, ideally Microsoft Defender Offline.'
        } else {
            Set-RowStatus $r 'Warn' "a debugger runs whenever $target starts" 'Some antivirus, game launchers and developer tools use this. If you do not recognize the debugger program, delete the Debugger value (export the key first) and scan with Defender.'
        }
    }
}
foreach ($spe in (Get-RegSubKeys "$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit")) {
    $sxp = "$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$($spe.PSChildName)"
    $mon = [string](Get-RegValue $sxp 'MonitorProcess')
    if (-not $mon.Trim()) { continue }
    Add-Row 'Debugger hijacks' "SilentProcessExit: $($spe.PSChildName)" $mon $sxp -Note "Runs when $($spe.PSChildName) exits"
    $r = $rows[$rows.Count - 1]
    Set-RowStatus $r 'Warn' "a monitor program runs when $($spe.PSChildName) exits" 'Crash-reporting tools sometimes use this. If you do not recognize the monitor program, remove the SilentProcessExit key for this program (export it first).'
}

# ---------------------------------------------------------------- 4. DLLs loaded into many processes
foreach ($w in @("$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "$HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows")) {
    $wow = if ($w -match 'WOW6432Node') { ' (32-bit)' } else { '' }
    $appInit = [string](Get-RegValue $w 'AppInit_DLLs')
    $load = Get-RegValue $w 'LoadAppInit_DLLs'
    $reqSigned = Get-RegValue $w 'RequireSignedAppInit_DLLs'
    $dlls = @($appInit -split '[,\s]+' | Where-Object { $_ })
    foreach ($d in $dlls) {
        Add-Row 'DLLs loaded widely' "AppInit_DLLs$wow" $d $w
        $r = $rows[$rows.Count - 1]
        if ($null -ne $load -and [int]$load -eq 0) {
            Set-RowStatus $r 'Info' 'listed, but LoadAppInit_DLLs is 0 so it is not loaded' 'Nothing runs from this list while LoadAppInit_DLLs is 0. You can clear the AppInit_DLLs value if it is unwanted.'
        } else {
            Set-RowStatus $r 'Warn' 'loaded into most programs that use user32.dll' 'AppInit_DLLs is empty on a normal PC. Check which app installed this DLL; if unknown, set LoadAppInit_DLLs to 0 or clear AppInit_DLLs (export the key first).'
            if ($null -ne $reqSigned -and [int]$reqSigned -eq 0) { $r.Issues.Add('unsigned AppInit DLLs are allowed') }
        }
    }
}
foreach ($n in (Get-RegValueNames "$SessionMgr\AppCertDlls")) {
    $dll = [string](Get-RegValue "$SessionMgr\AppCertDlls" $n)
    if ($dll.Trim()) {
        Add-Row 'DLLs loaded widely' "AppCertDlls: $n" $dll "$SessionMgr\AppCertDlls"
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Warn' 'loaded into processes that start other programs' 'AppCertDlls is empty on a normal PC. If you do not recognize this DLL, remove the value (export the key first) and scan with Defender.'
    }
}

# ---------------------------------------------------------------- 5. Early boot
foreach ($v in 'BootExecute', 'SetupExecute', 'Execute') {
    $vals = ConvertTo-StringList (Get-RegValue $SessionMgr $v)
    foreach ($e in $vals) {
        $t = $e.Trim()
        if ($v -eq 'BootExecute' -and $t -match '^(?i)autocheck\s+autochk(\s+/k:\S+)?\s+\*$') {
            Add-Row 'Early boot' $v $t $SessionMgr -BuiltIn
        } else {
            Add-Row 'Early boot' $v $t $SessionMgr -Note 'Runs before Windows fully starts'
            $r = $rows[$rows.Count - 1]
            Set-RowStatus $r 'Risk' "$v has an entry other than the normal disk check" 'The normal BootExecute is only "autocheck autochk *", and SetupExecute / Execute are normally empty. Disk and encryption tools sometimes add themselves here. If you do not recognize the entry, restore the default (export the key first) and scan with Defender.'
        }
    }
}

# ---------------------------------------------------------------- 6. Sign-in (LSA) packages
$lsaDefaults = @{
    'Authentication Packages' = @('msv1_0')
    'Notification Packages'   = @('scecli', 'rassfm')
    'Security Packages'       = @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp')
}
$lsaKey = "$HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
foreach ($v in 'Authentication Packages', 'Notification Packages', 'Security Packages') {
    foreach ($p in (ConvertTo-StringList (Get-RegValue $lsaKey $v))) {
        $name = $p.Trim().Trim('"')
        if ($lsaDefaults[$v] -contains $name.ToLowerInvariant()) {
            Add-Row 'Sign-in packages' $v $name $lsaKey -Kind 'package' -BuiltIn
        } else {
            Add-Row 'Sign-in packages' $v $name $lsaKey -Kind 'package' -Note 'Loaded into the Windows sign-in process (LSASS)'
            $r = $rows[$rows.Count - 1]
            Set-RowStatus $r 'Warn' 'not one of the Windows default LSA packages' 'Security software, smart-card and fingerprint tools add LSA packages. If unknown, remove it from the list (export the key first) and scan with Defender. Removing a needed package can stop sign-in, so check first.'
        }
    }
}
foreach ($p in (ConvertTo-StringList (Get-RegValue "$lsaKey\OSConfig" 'Security Packages'))) {
    $name = $p.Trim()
    if ($lsaDefaults['Security Packages'] -contains $name.ToLowerInvariant()) {
        Add-Row 'Sign-in packages' 'Security Packages (OSConfig)' $name "$lsaKey\OSConfig" -Kind 'package' -BuiltIn
    } elseif ($name) {
        Add-Row 'Sign-in packages' 'Security Packages (OSConfig)' $name "$lsaKey\OSConfig" -Kind 'package'
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Warn' 'not one of the Windows default LSA packages' 'Check which software added this package.'
    }
}
foreach ($n in (Get-RegValueNames "$lsaKey\LsaExtensions")) {
    Add-Row 'Sign-in packages' 'LSA extension' $n "$lsaKey\LsaExtensions" -Kind 'package'
    $r = $rows[$rows.Count - 1]
    Set-RowStatus $r 'Info' 'extra LSA extension' 'Check which software added this extension.'
}
$spKey = "$HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders"
foreach ($p in (([string](Get-RegValue $spKey 'SecurityProviders')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $leaf = ($p -split '[\\/]')[-1].ToLowerInvariant()
    if ($leaf -in @('credssp.dll', 'schannel.dll')) {
        Add-Row 'Sign-in packages' 'SecurityProviders' $p $spKey -BuiltIn
    } else {
        Add-Row 'Sign-in packages' 'SecurityProviders' $p $spKey
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Info' 'extra security provider' 'Check which software added this provider.'
    }
}

# ---------------------------------------------------------------- 7. Print monitors, Netsh helpers, time providers
$knownMonitors = @('local port', 'standard tcp/ip port', 'usb monitor', 'wsd port', 'microsoft shared fax monitor', 'bj language monitor / usb',
                   'appmon', 'lpr port', 'microsoft document imaging writer monitor', 'nul port', 'xps port', 'microsoft xps document writer port')
foreach ($m in (Get-RegSubKeys "$HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors")) {
    $mp = "$HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\$($m.PSChildName)"
    $dll = [string](Get-RegValue $mp 'Driver')
    if (-not $dll.Trim()) { continue }
    Add-Row 'Helpers' "Print monitor: $($m.PSChildName)" $dll $mp
    $r = $rows[$rows.Count - 1]
    if ($knownMonitors -contains $m.PSChildName.ToLowerInvariant()) { $r.BuiltIn = $true; continue }
    Set-RowStatus $r 'Info' 'third-party print monitor (printer software, PDF printers)' 'Normal for printer software and PDF printers. If you removed that printer software, the leftover monitor can be removed by uninstalling the software.'
}
foreach ($n in (Get-RegValueNames "$HKLM\SOFTWARE\Microsoft\Netsh")) {
    $dll = [string](Get-RegValue "$HKLM\SOFTWARE\Microsoft\Netsh" $n)
    if (-not $dll.Trim()) { continue }
    Add-Row 'Helpers' 'Netsh helper' $dll "$HKLM\SOFTWARE\Microsoft\Netsh"
    $r = $rows[$rows.Count - 1]
    if ($r.Microsoft) { $r.BuiltIn = $true }
    else { Set-RowStatus $r 'Info' 'Netsh helper not signed by Microsoft' 'Check which software added this Netsh helper.' }
}
foreach ($tp in (Get-RegSubKeys "$HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders")) {
    $tpp = "$HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\$($tp.PSChildName)"
    $dll = [string](Get-RegValue $tpp 'DllName')
    if (-not $dll.Trim()) { continue }
    Add-Row 'Helpers' "Time provider: $($tp.PSChildName)" $dll $tpp
    $r = $rows[$rows.Count - 1]
    if ($tp.PSChildName -in @('NtpClient', 'NtpServer', 'VMICTimeProvider')) { $r.BuiltIn = $true }
    elseif (-not $r.Microsoft) { Set-RowStatus $r 'Info' 'time provider not signed by Microsoft' 'Check which software added this time provider.' }
}

# ---------------------------------------------------------------- 8. Active Setup
foreach ($base in @("$HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components",
                    "$HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components",
                    "$HKCU\Software\Microsoft\Active Setup\Installed Components")) {
    $scope = if ($base -like "$HKCU*") { 'your user' } else { 'all users' }
    foreach ($c in (Get-RegSubKeys $base)) {
        $cp = "$base\$($c.PSChildName)"
        $stub = [string](Get-RegValue $cp 'StubPath')
        if (-not $stub.Trim()) { continue }
        $name = [string](Get-RegValue $cp)
        if (-not $name) { $name = $c.PSChildName }
        $disabled = Get-RegValue $cp 'IsInstalled'
        Add-Row 'Active Setup' "$name ($scope)" $stub $cp
        $r = $rows[$rows.Count - 1]
        if ($null -ne $disabled -and "$disabled" -eq '0') { $r.Note = 'turned off (IsInstalled = 0)' }
        if ($r.Microsoft -or ((Test-InWindows $r.Binary) -and $r.Exists)) { $r.BuiltIn = $true }
        else { Set-RowStatus $r 'Info' 'third-party Active Setup program' 'Runs once for each user at sign-in. Normal for some apps; check it if you do not recognize it.' }
    }
}

# ---------------------------------------------------------------- 9. Legacy Explorer Load / Run, policy Run, Terminal Server
foreach ($pair in @(@("$HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows", 'your user'), @("$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", 'all users'))) {
    foreach ($v in 'Load', 'Run') {
        $val = [string](Get-RegValue $pair[0] $v)
        if ($val.Trim()) {
            Add-Row 'Other logon spots' "Explorer $v ($($pair[1]))" $val $pair[0]
            $r = $rows[$rows.Count - 1]
            Set-RowStatus $r 'Info' "legacy Explorer $v value" 'An old startup spot that Task Manager does not always show. Check what it runs.'
        }
    }
}
foreach ($pol in @("$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "$HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")) {
    $scope = if ($pol -like "$HKCU*") { 'your user' } else { 'all users' }
    foreach ($n in (Get-RegValueNames $pol)) {
        $val = [string](Get-RegValue $pol $n)
        if ($val.Trim()) {
            Add-Row 'Other logon spots' "Policy Run ($scope): $n" $val $pol
            $r = $rows[$rows.Count - 1]
            Set-RowStatus $r 'Info' 'startup program set by policy' 'Company PCs use this. On a home PC, check which program it is.'
        }
    }
}
foreach ($pair in @(@("$HKCU\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server", 'your user'), @("$HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server", 'all users'))) {
    $val = [string](Get-RegValue $pair[0] 'InitialProgram')
    if ($val.Trim()) {
        Add-Row 'Other logon spots' "Terminal Server initial program ($($pair[1]))" $val $pair[0]
        $r = $rows[$rows.Count - 1]
        Set-RowStatus $r 'Warn' 'a program starts with every Remote Desktop session' 'Check which program this is; remove the InitialProgram value if unwanted.'
    }
}

# ---------------------------------------------------------------- 10. Screensaver
$scr = [string](Get-RegValue "$HKCU\Control Panel\Desktop" 'SCRNSAVE.EXE')
if ($scr.Trim()) {
    Add-Row 'Screensaver' 'SCRNSAVE.EXE' $scr "$HKCU\Control Panel\Desktop"
    $r = $rows[$rows.Count - 1]
    if ((Test-InWindows $r.Binary) -and ($r.Microsoft -or $r.Exists)) { $r.BuiltIn = $true }
    else { Set-RowStatus $r 'Info' 'screensaver outside the Windows folder' 'A .scr file is a program. If you did not install this screensaver, check it.' }
}

# ---------------------------------------------------------------- 11. WMI event subscriptions
$wmiState = ''
if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
    $wmiState = 'unavailable'
} else {
    try {
        $consumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction Stop)
        $bindings = @()
        try { $bindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop) } catch { }
        $filters = @()
        try { $filters = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction Stop) } catch { }
        foreach ($c in $consumers) {
            $cls = ''
            try { $cls = [string]$c.CimClass.CimClassName } catch { }
            $name = [string](Get-Prop $c 'Name')
            $cmd = ''
            if ($cls -eq 'CommandLineEventConsumer') {
                $cmd = [string](Get-Prop $c 'CommandLineTemplate')
                if (-not $cmd) { $cmd = [string](Get-Prop $c 'ExecutablePath') }
            } elseif ($cls -eq 'ActiveScriptEventConsumer') {
                $sf = [string](Get-Prop $c 'ScriptFileName')
                $cmd = if ($sf) { $sf } else { '(inline script) ' + (([string](Get-Prop $c 'ScriptText')) -replace '\s+', ' ') }
                if ($cmd.Length -gt 160) { $cmd = $cmd.Substring(0, 160) + '...' }
            } else {
                $cmd = "($cls)"
            }
            $query = ''
            foreach ($b in $bindings) {
                if ([string](Get-Prop $b 'Consumer') -match [regex]::Escape("Name=`"$name`"")) {
                    $fref = [string](Get-Prop $b 'Filter')
                    if ($fref -match 'Name="([^"]+)"') {
                        $fname = $matches[1]
                        $f = $filters | Where-Object { [string](Get-Prop $_ 'Name') -eq $fname } | Select-Object -First 1
                        if ($f) { $query = [string](Get-Prop $f 'Query') }
                    }
                }
            }
            $note = if ($query) { "Trigger: $query" } else { '' }
            Add-Row 'WMI subscriptions' "$cls`: $name" $cmd 'root\subscription' -Note $note
            $r = $rows[$rows.Count - 1]
            if ($cls -in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
                if ($name -match '^(?i)SCM Event Log') { $r.BuiltIn = $true }
                else { Set-RowStatus $r 'Warn' 'permanent WMI event consumer that runs a command or script' 'Permanent WMI event consumers are rare on home PCs and a known malware hiding place. If you do not recognize it, scan with Microsoft Defender. To remove it, an admin can list the consumers with Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer and remove the one you checked with Remove-CimInstance.' }
            } else {
                Set-RowStatus $r 'Info' 'WMI event consumer that only logs' ''
            }
        }
        $wmiState = 'read'
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg -match '(?i)access|denied|0x80041003') { $wmiState = 'admin' } else { $wmiState = 'unavailable' }
    }
}

# ---------------------------------------------------------------- rating for non-built-in entries (file checks)
foreach ($r in $rows) {
    if ($r.Kind -eq 'info') { continue }
    if ($r.BuiltIn) { continue }
    if ($r.Binary -and $r.Exists -eq $false) {
        Set-RowStatus $r 'Warn' 'program file is missing (leftover from an uninstalled app?)' "Leftover entry. Remove it from $($r.RegPath) (export the key first), or reinstall the app if you still use it."
    } elseif ($r.Signature -in @('HashMismatch', 'NotTrusted', 'NotSupportedFileFormat')) {
        Set-RowStatus $r 'Risk' "signature problem ($($r.Signature))" 'The file may be damaged or tampered with. Run a full Microsoft Defender scan.'
    } elseif ($r.Signature -eq 'NotSigned' -and -not $r.Microsoft) {
        Set-RowStatus $r 'Warn' 'not digitally signed' "Not signed is normal for some small tools; if you don't recognize it, check which app installed it."
    }
    if ($r.Writable) {
        if ($r.Writable -match 'Temp|Downloads|network') {
            Set-RowStatus $r 'Risk' $r.Writable 'Programs that start with Windows should not run from Temp, Downloads or a network share. Scan with Microsoft Defender.'
        } elseif ($r.Writable -eq 'in the Public folder') {
            Set-RowStatus $r 'Warn' $r.Writable 'Check which app installed this; the Public folder is writable by every user.'
        } else {
            Set-RowStatus $r 'Info' $r.Writable 'Normal for per-user installs; unexpected entries here deserve a closer look.'
        }
    }
    if ($r.Command -and (Test-Encoded $r.Command)) {
        Set-RowStatus $r 'Risk' 'encoded or hidden command line' 'Encoded PowerShell and hidden windows are common in malware. Scan with Microsoft Defender and check the command.'
    } elseif ($r.Command -and (Test-ScriptHost $r.Command) -and -not $r.Microsoft -and $r.Location -ne 'Active Setup') {
        Set-RowStatus $r 'Warn' 'started through a script host (PowerShell, cmd, wscript, rundll32 ...)' ''
    }
}

# ---------------------------------------------------------------- output
$locationOrder = @('Winlogon', 'Logon scripts', 'Debugger hijacks', 'DLLs loaded widely', 'Early boot', 'Sign-in packages',
                   'Helpers', 'Active Setup', 'Other logon spots', 'Screensaver', 'WMI subscriptions')

Write-Host ''
Write-Host '=== Hidden persistence check ===' -ForegroundColor White
Write-Host 'Places a program can start with Windows that the Startup tab and Run keys do not show.' -ForegroundColor DarkGray

foreach ($loc in $locationOrder) {
    $list = @($rows | Where-Object Location -eq $loc)
    if ($loc -eq 'WMI subscriptions' -and $list.Count -eq 0) {
        Write-Host ''
        Write-Host '=== WMI subscriptions (0) ===' -ForegroundColor White
        if ($wmiState -eq 'admin') { Write-Host '  Admin needed: run as administrator to read permanent WMI event subscriptions.' -ForegroundColor DarkGray }
        elseif ($wmiState -eq 'unavailable') { Write-Host '  Could not read the WMI repository on this PC.' -ForegroundColor DarkGray }
        else { Write-Host '  (none found)' -ForegroundColor DarkGray }
        continue
    }
    $shown = @($list | Where-Object { $All -or -not $_.BuiltIn })
    $hidden = $list.Count - $shown.Count
    Write-Host ''
    Write-Host ("=== {0} ({1}) ===" -f $loc, $list.Count) -ForegroundColor White
    if ($shown.Count -eq 0) {
        if ($list.Count -eq 0) { Write-Host '  (none found)' -ForegroundColor DarkGray }
        else { Write-Host "  Only Windows defaults ($hidden hidden; use -All to show)" -ForegroundColor DarkGray }
        continue
    }
    foreach ($r in $shown) {
        $signer = if ($r.Signer) { $r.Signer } elseif ($r.Signature -eq 'NotSigned') { '(not signed)' } elseif ($r.Signature -eq 'Missing file') { '(file missing)' } else { '' }
        Write-Host ('  {0,-5} {1,-34} {2}' -f $r.Status, $r.Entry, $r.Command) -ForegroundColor $colors[$r.Status]
        $detail = @()
        if ($r.Binary -and $r.Binary -ne $r.Command) { $detail += $r.Binary }
        if ($r.Signer) { $detail += "signed by $($r.Signer)" }
        elseif ($signer) { $detail += $signer }
        if ($r.Note) { $detail += $r.Note }
        if ($detail.Count) { Write-Host ('         ' + ($detail -join ' | ')) -ForegroundColor DarkGray }
        $iss = @($r.Issues | Select-Object -Unique)
        if ($iss.Count) { Write-Host ('         <- ' + ($iss -join '; ')) -ForegroundColor DarkGray }
    }
    if ($hidden -gt 0) { Write-Host "  ... $hidden Windows default entr$(if ($hidden -eq 1) { 'y' } else { 'ies' }) hidden (use -All)" -ForegroundColor DarkGray }
}

$nonBuiltIn = @($rows | Where-Object { -not $_.BuiltIn })
Write-Host ''
Write-Host ("Summary: {0} entries checked, {1} Windows defaults, {2} other entr{3}." -f $rows.Count, ($rows.Count - $nonBuiltIn.Count), $nonBuiltIn.Count, $(if ($nonBuiltIn.Count -eq 1) { 'y' } else { 'ies' }))
if ($wmiState -eq 'admin') { Write-Host 'WMI subscriptions: Admin needed.' -ForegroundColor DarkGray }

# ---------------------------------------------------------------- findings
Write-Host ''
Write-Host '=== Findings ===' -ForegroundColor White
$flagged = @($rows | Where-Object { -not $_.BuiltIn -and $_.Status -in 'Info', 'Warn', 'Risk' })
$sorted = @($flagged | Sort-Object @{ Expression = { $rank[$_.Status] }; Descending = $true })
$real = @($sorted | Where-Object { $_.Status -in 'Warn', 'Risk' })
if ($real.Count -eq 0) { Write-Host 'No suspicious hidden startup entries found.' -ForegroundColor Green }
$n = 0
foreach ($r in $sorted) {
    $n++
    $iss = @($r.Issues | Select-Object -Unique) -join '; '
    Write-Host ("{0,2}. [{1}] {2} - {3}: {4}" -f $n, $r.Status, $r.Location, $r.Entry, $iss) -ForegroundColor $colors[$r.Status]
    Write-Host "    Entry: $($r.Command)" -ForegroundColor DarkGray
    if ($r.Fix) { Write-Host "    Fix: $($r.Fix)" -ForegroundColor DarkGray }
}
if ($wmiState -eq 'admin') {
    $n++
    Write-Host ("{0,2}. [Info] WMI subscriptions were not checked (Admin needed)." -f $n) -ForegroundColor Cyan
    Write-Host '    Fix: run this script again from Terminal (Admin).' -ForegroundColor DarkGray
}

if ($CsvPath) {
    try {
        $rows | Select-Object Location, Entry, Status, @{ n = 'BuiltIn'; e = { $_.BuiltIn } }, Command, Binary, Exists, Signature, Signer,
            @{ n = 'Issues'; e = { (@($_.Issues | Select-Object -Unique)) -join '; ' } }, Note, RegPath |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host "Saved CSV: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
