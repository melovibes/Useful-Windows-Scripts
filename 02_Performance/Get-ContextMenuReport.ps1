<#
.SYNOPSIS
    Get-ContextMenuReport.ps1 - Lists every program that adds entries to the
    File Explorer right-click menu and which ones are broken, leftover,
    unsigned or turned off, and shows whether the classic full menu is on.
    Read-only.

.DESCRIPTION
    Archive tools, cloud sync apps, graphics programs, antivirus and more add
    entries to the right-click menu in File Explorer. Each one loads its own
    DLL into Explorer when you right-click. When one of those DLLs is slow,
    broken, left behind by an uninstalled app, or unsigned, right-clicking
    can hang, crash Explorer or feel sluggish. Windows 11's shorter menu also
    hides most older entries behind "Show more options".

    The script reads the right-click registrations in the registry:

      Menu entries (shell extensions)
        Context menu handlers for all files, files and folders, folders,
        folder backgrounds and drives (including 32-bit registrations on
        64-bit Windows). -AllFileTypes also scans handlers registered for
        single file types such as .zip or .pdf.

      Menu commands (registry verbs)
        Plain registry commands under ...\shell\<verb>, such as
        "Open with ..." or "Scan with ...". Built-in Windows commands are
        hidden unless you pass -ShowBuiltIn.

      Icon overlays
        The small badges on icons (sync status, shortcuts, sharing). Windows
        loads at most 15 overlay handlers across the whole PC, so extras
        never show up.

    For each entry it finds the program file (DLL or EXE) behind it and
    checks whether that file still exists, whether it is digitally signed
    and by whom, whether it sits in a folder normal users can write to
    (Temp, Downloads, a user profile, Public), and whether Windows has it
    on its blocked shell extensions list.

    It also shows which right-click menu you get (the Windows 11 menu or the
    classic full menu) and whether a policy makes Explorer load only
    approved shell extensions.

    Each row is rated OK, Info, Warn or Risk, and it ends with numbered
    findings, worst first, with fixes you apply yourself.

    Sources (all local): HKEY_CLASSES_ROOT (merged HKLM and HKCU\Software\
    Classes), HKCU and HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell
    Extensions (Approved and Blocked), and file signatures via
    Get-AuthenticodeSignature.

    Safety level : READ-ONLY. Never changes the registry, never turns menu
                   entries on or off, makes no network calls and writes
                   nothing unless you pass -CsvPath.
    Admin        : Not required.

.PARAMETER AllFileTypes
    Also list context menu handlers registered for single file types
    (for example .zip, .pdf, Directory.Image) under HKEY_CLASSES_ROOT and
    SystemFileAssociations.

.PARAMETER ShowBuiltIn
    Also show Windows' own built-in menu commands (Open, Print, Pin to
    Start and so on), which are hidden by default.

.PARAMETER CsvPath
    Also save every entry with its checks to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\02_Performance\Get-ContextMenuReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\02_Performance\Get-ContextMenuReport.ps1 -AllFileTypes -CsvPath "$env:USERPROFILE\Desktop\context-menu.csv"
#>
[CmdletBinding()]
param(
    [switch]$AllFileTypes,
    [switch]$ShowBuiltIn,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

$rank = @{ OK = 0; Info = 1; Warn = 2; Risk = 3 }
$colors = @{ OK = 'Green'; Info = 'Cyan'; Warn = 'Yellow'; Risk = 'Red' }
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding { param([string]$Status, [string]$Text, [string]$Fix)
    $findings.Add([pscustomobject]@{ Status = $Status; Text = $Text; Fix = $Fix }) }

$CR = 'Registry::HKEY_CLASSES_ROOT'
$guidRx = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'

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
    try { return @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop) } catch { return @() }
}
function Get-RegValueNames([string]$Path) {
    $k = Get-RegKey $Path
    if ($null -eq $k) { return @() }
    try { return @($k.GetValueNames()) } catch { return @() }
}

# ---------------------------------------------------------------- file helpers
function Get-ProgramFromCommand([string]$raw) {
    # Pulls the program out of a registry value like "C:\Program Files\App\app.exe" "%1"
    if ([string]::IsNullOrWhiteSpace($raw)) { return '' }
    $s = [Environment]::ExpandEnvironmentVariables($raw.Trim())
    if ($s.StartsWith('@')) { $s = $s.Substring(1).TrimStart() }   # indirect strings are rare here
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -gt 1) { return $s.Substring(1, $end - 1) }
        return $s.Trim('"')
    }
    if ($s -match '^(.*?\.(exe|dll|com|bat|cmd|vbs|js|ps1|msc|scr))(\s|,|$)') { return $matches[1] }
    if ($s -match '^(\S+)') { return $matches[1] }
    return $s
}

$sigCache = @{}
function Get-SigInfo([string]$file) {
    $res = @{ Exists = $null; Signature = ''; Signer = '' }
    if ([string]::IsNullOrWhiteSpace($file)) { return $res }
    $key = $file.ToLowerInvariant()
    if ($sigCache.ContainsKey($key)) { return $sigCache[$key] }
    $exists = $false
    try { $exists = [bool](Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop) } catch { $exists = $false }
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

$winRoot = ([string]$env:SystemRoot).TrimEnd('\').ToLowerInvariant()
if (-not $winRoot) { $winRoot = 'c:\windows' }
function Test-InWindows([string]$file) {
    if (-not $file) { return $false }
    $f = $file.ToLowerInvariant()
    return ($f.StartsWith($winRoot + '\') -and $f -notmatch '\\windows\\temp\\')
}

# Folders a normal (non-admin) user can usually write to
function Get-WritableNote([string]$file) {
    if (-not $file) { return '' }
    $f = $file.ToLowerInvariant()
    if ($f -match '^\\\\') { return 'runs from a network share' }
    if ($f -match '\\appdata\\local\\temp\\|\\windows\\temp\\') { return 'in a Temp folder' }
    if ($f -match '\\downloads\\') { return 'in a Downloads folder' }
    if ($f -match '\\users\\public\\') { return 'in the Public folder' }
    if ($f -match '\\users\\') { return "inside a user's profile" }
    return ''
}

# ---------------------------------------------------------------- CLSID resolution
$clsidCache = @{}
function Resolve-Clsid([string]$clsid) {
    $out = @{ Name = ''; Binary = ''; Server = '' }
    if ($clsid -notmatch $guidRx) { return $out }
    $c = $clsid.ToUpperInvariant()
    if ($clsidCache.ContainsKey($c)) { return $clsidCache[$c] }
    $bases = @("$CR\CLSID\$c", "$CR\WOW6432Node\CLSID\$c",
               "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$c",
               "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\WOW6432Node\CLSID\$c",
               "Registry::HKEY_CURRENT_USER\Software\Classes\CLSID\$c")
    foreach ($b in $bases) {
        if ($null -eq (Get-RegKey $b)) { continue }
        if (-not $out.Name) { $n = Get-RegValue $b; if ($n) { $out.Name = [string]$n } }
        foreach ($srv in 'InprocServer32', 'LocalServer32') {
            if ($out.Binary) { break }
            $v = Get-RegValue "$b\$srv"
            if ($v) { $out.Binary = Get-ProgramFromCommand ([string]$v); $out.Server = $srv }
        }
        if ($out.Binary) { break }
    }
    $clsidCache[$c] = $out
    return $out
}

# Approved / blocked shell extension lists (value names are CLSIDs)
$approved = @{}
foreach ($n in (Get-RegValueNames 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved')) { $approved[$n.ToUpperInvariant()] = $true }
$blocked = @{}
foreach ($p in 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked',
              'Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked') {
    foreach ($n in (Get-RegValueNames $p)) { $blocked[$n.ToUpperInvariant()] = $true }
}

$rows = New-Object System.Collections.Generic.List[object]
function Add-Row {
    param([string]$Kind, [string]$Scope, [string]$Name, [string]$Clsid, [string]$Binary,
          [string]$RegPath, [string]$Extra = '', [bool]$BuiltIn = $false)
    $sig = Get-SigInfo $Binary
    $isMs = ($sig.Signer -match '^Microsoft') -or ((-not $sig.Signer) -and (Test-InWindows $Binary))
    $cl = $Clsid.ToUpperInvariant()
    $rows.Add([pscustomobject]@{
        Kind = $Kind; Scope = $Scope; Name = $Name; Clsid = $Clsid; Binary = $Binary
        Exists = $sig.Exists; Signature = $sig.Signature; Signer = $sig.Signer
        Microsoft = [bool]$isMs; BuiltIn = $BuiltIn
        Approved = $(if ($cl) { $approved.ContainsKey($cl) } else { $false })
        Blocked = $(if ($cl) { $blocked.ContainsKey($cl) } else { $false })
        Writable = (Get-WritableNote $Binary)
        Status = 'OK'; Issues = (New-Object System.Collections.Generic.List[string]); Extra = $Extra; RegPath = $RegPath
    })
}

# ---------------------------------------------------------------- menu style
$classicClsid = '{86CA1AA0-34AA-4E8B-A509-50C905BAE2A2}'
$classicOn = $false
foreach ($p in "Registry::HKEY_CURRENT_USER\Software\Classes\CLSID\$classicClsid\InprocServer32",
               "$CR\CLSID\$classicClsid\InprocServer32") {
    if ($null -ne (Get-RegKey $p)) { $classicOn = $true }
}
$enforceApproved = $false
$ea = Get-RegValue 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'EnforceShellExtensionSecurity'
if ($null -ne $ea -and [int]$ea -eq 1) { $enforceApproved = $true }

# ---------------------------------------------------------------- context menu handlers
$handlerScopes = [ordered]@{
    '*'                    = 'All files'
    'AllFilesystemObjects' = 'Files and folders'
    'Directory'            = 'Folders'
    'Directory\Background' = 'Folder background'
    'Folder'               = 'Folder objects (incl. virtual)'
    'Drive'                = 'Drives'
}
$seenHandler = @{}
function Read-Handlers([string]$classPath, [string]$scopeLabel) {
    $base = "$CR\$classPath\shellex\ContextMenuHandlers"
    foreach ($k in (Get-RegSubKeys $base)) {
        $keyName = [string]$k.PSChildName
        $def = ''
        try { $v = $k.GetValue('', $null, 'DoNotExpandEnvironmentNames'); if ($null -ne $v) { $def = [string]$v } } catch { }
        $clsid = ''
        if ($def.Trim() -match $guidRx) { $clsid = $def.Trim() }
        elseif ($keyName -match $guidRx) { $clsid = $keyName }
        $info = Resolve-Clsid $clsid
        $name = $keyName
        if ($keyName -match $guidRx) { if ($info.Name) { $name = $info.Name } }
        # Skip the same handler found twice through the merged HKCR view
        $dedupe = ('{0}|{1}|{2}' -f $scopeLabel, $keyName, $clsid).ToLowerInvariant()
        if ($seenHandler.ContainsKey($dedupe)) { continue }
        $seenHandler[$dedupe] = $true
        $extra = ''
        if (-not $clsid) { $extra = 'no CLSID recorded' }
        Add-Row -Kind 'Menu entry' -Scope $scopeLabel -Name $name -Clsid $clsid -Binary $info.Binary -RegPath "$base\$keyName" -Extra $extra
    }
}
foreach ($s in $handlerScopes.Keys) { Read-Handlers $s $handlerScopes[$s] }

if ($AllFileTypes) {
    $global = @($handlerScopes.Keys | ForEach-Object { $_.ToLowerInvariant() })
    foreach ($k in (Get-RegSubKeys $CR)) {
        $n = [string]$k.PSChildName
        if ($global -contains $n.ToLowerInvariant()) { continue }
        if ($n -ieq 'SystemFileAssociations') {
            foreach ($s in (Get-RegSubKeys "$CR\SystemFileAssociations")) {
                Read-Handlers "SystemFileAssociations\$($s.PSChildName)" "File type: $($s.PSChildName)"
            }
            continue
        }
        if ($n -match '^(CLSID|Interface|TypeLib|AppID|AppId|WOW6432Node|Record|Component Categories|Installer|PROTOCOLS|MIME|Extensions|Local Settings|Licenses)$') { continue }
        Read-Handlers $n "File type: $n"
    }
}

# ---------------------------------------------------------------- registry verbs
$verbScopes = [ordered]@{
    '*'                    = 'All files'
    'AllFilesystemObjects' = 'Files and folders'
    'Directory'            = 'Folders'
    'Directory\Background' = 'Folder background'
    'Folder'               = 'Folder objects (incl. virtual)'
    'Drive'                = 'Drives'
}
$stockVerbs = '^(open|opennew|opennewprocess|opennewwindow|explore|find|print|printto|runas|runasuser|edit|play|preview|enqueue|properties|pintohome|pintostartscreen|removeproperties|undelete|cut|copy|paste|delete|link|rename|cmd|powershell|Windows\..*|.*\|.*)$'
foreach ($s in $verbScopes.Keys) {
    $base = "$CR\$s\shell"
    foreach ($k in (Get-RegSubKeys $base)) {
        $verb = [string]$k.PSChildName
        $label = ''
        foreach ($vn in 'MUIVerb', '') {
            $v = Get-RegValue "$base\$verb" $vn
            if ($v -and -not ([string]$v).StartsWith('@')) { $label = [string]$v; break }
        }
        if (-not $label) { $label = $verb }
        $label = $label.Replace('&', '')
        $cmd = Get-RegValue "$base\$verb\command"
        $delegate = Get-RegValue "$base\$verb\command" 'DelegateExecute'
        $binary = ''
        $clsid = ''
        if ($delegate -and ([string]$delegate).Trim() -match $guidRx) {
            $clsid = ([string]$delegate).Trim()
            $binary = (Resolve-Clsid $clsid).Binary
        } elseif ($cmd) {
            $binary = Get-ProgramFromCommand ([string]$cmd)
        }
        $flags = @()
        foreach ($f in 'LegacyDisable', 'ProgrammaticAccessOnly') { if ($null -ne (Get-RegValue "$base\$verb" $f)) { $flags += 'hidden' } }
        if ($null -ne (Get-RegValue "$base\$verb" 'Extended')) { $flags += 'Shift+right-click only' }
        $builtIn = ($verb -match $stockVerbs) -or ((Test-InWindows $binary) -and ((Get-SigInfo $binary).Signer -match '^Microsoft'))
        $extra = ($flags | Select-Object -Unique) -join ', '
        if (-not $binary -and -not $clsid) { if ($extra) { $extra += '; ' }; $extra += 'no command' }
        Add-Row -Kind 'Menu command' -Scope $verbScopes[$s] -Name $label -Clsid $clsid -Binary $binary -RegPath "$base\$verb" -Extra $extra -BuiltIn ([bool]$builtIn)
    }
}

# ---------------------------------------------------------------- icon overlays
$overlayBase = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers'
$overlayNames = @(Get-RegSubKeys $overlayBase | ForEach-Object { [string]$_.PSChildName })
# Windows sorts overlay handler names alphabetically; leading spaces sort first and win a slot
$overlaySorted = @($overlayNames | Sort-Object -Culture '' -CaseSensitive)
$pos = 0
foreach ($n in $overlaySorted) {
    $pos++
    $def = Get-RegValue "$overlayBase\$n"
    $clsid = if ($def) { ([string]$def).Trim() } else { '' }
    $info = Resolve-Clsid $clsid
    Add-Row -Kind 'Icon overlay' -Scope "Overlay slot $pos" -Name $n -Clsid $clsid -Binary $info.Binary -RegPath "$overlayBase\$n" -Extra $(if ($pos -gt 15) { 'past the 15-overlay limit' } else { '' })
}

# ---------------------------------------------------------------- rating
foreach ($r in $rows) {
    $st = 'OK'
    if ($r.Blocked) { $r.Issues.Add('blocked by Windows (never loads)'); $st = 'Info' }
    if ($r.Extra -match 'no CLSID recorded') { $r.Issues.Add('no CLSID recorded'); if ($rank['Info'] -gt $rank[$st]) { $st = 'Info' } }
    if ($r.Clsid -and -not $r.Binary -and -not $r.Blocked) {
        $r.Issues.Add('CLSID is not registered (no program file recorded)')
        if ($rank['Warn'] -gt $rank[$st]) { $st = 'Warn' }
    }
    if ($r.Binary -and $r.Exists -eq $false) {
        if ($r.Blocked) { $r.Issues.Add('program file is gone') }
        else { $r.Issues.Add('program file is missing (leftover from an uninstalled app?)'); if ($rank['Warn'] -gt $rank[$st]) { $st = 'Warn' } }
    }
    if ($r.Binary -and $r.Exists -eq $true) {
        if ($r.Signature -in 'HashMismatch', 'NotTrusted') { $r.Issues.Add("signature problem: $($r.Signature)"); $st = 'Risk' }
        elseif ($r.Signature -eq 'NotSigned' -and -not $r.Microsoft) { $r.Issues.Add('not signed'); if ($rank['Warn'] -gt $rank[$st]) { $st = 'Warn' } }
    }
    if ($r.Writable -and -not $r.Microsoft) {
        $r.Issues.Add($r.Writable)
        $lvl = if ($r.Writable -match 'Temp|Downloads|network') { 'Risk' } else { 'Warn' }
        if ($rank[$lvl] -gt $rank[$st]) { $st = $lvl }
    }
    if ($r.Kind -eq 'Icon overlay' -and $r.Extra -match 'past the 15') { if ($rank['Info'] -gt $rank[$st]) { $st = 'Info' } }
    $r.Status = $st
    if ($r.Extra -and $r.Extra -notmatch 'no CLSID recorded|past the 15') { $r.Issues.Add($r.Extra) }
    elseif ($r.Extra -match 'past the 15') { $r.Issues.Add('past the 15-overlay limit') }
}

# ---------------------------------------------------------------- output
function Show-Rows($list, [string]$title) {
    Write-Host ''
    Write-Host ("=== {0} ({1}) ===" -f $title, @($list).Count) -ForegroundColor White
    if (@($list).Count -eq 0) { Write-Host '  (none found)' -ForegroundColor DarkGray; return }
    Write-Host ('  {0,-5} {1,-26} {2,-30} {3,-22} {4}' -f 'Rate', 'Where', 'Name', 'Signed by', 'Program file') -ForegroundColor DarkGray
    foreach ($r in $list) {
        $signer = if ($r.Signer) { $r.Signer } elseif ($r.Signature -eq 'NotSigned') { '(not signed)' } else { '' }
        $bin = if ($r.Binary) { $r.Binary } else { '(unknown)' }
        $name = $r.Name
        if ($name.Length -gt 30) { $name = $name.Substring(0, 29) + [char]0x2026 }
        Write-Host ('  {0,-5} {1,-26} {2,-30} {3,-22} {4}' -f $r.Status, $r.Scope, $name, $signer, $bin) -ForegroundColor $colors[$r.Status]
        if ($r.Issues.Count) { Write-Host ('         <- ' + ($r.Issues -join '; ')) -ForegroundColor DarkGray }
    }
}

$handlers = @($rows | Where-Object Kind -eq 'Menu entry')
$verbs = @($rows | Where-Object Kind -eq 'Menu command')
$verbsShown = @($verbs | Where-Object { $ShowBuiltIn -or -not $_.BuiltIn })
$overlays = @($rows | Where-Object Kind -eq 'Icon overlay')

Write-Host ''
Write-Host '=== Right-click menu report ===' -ForegroundColor White
if ($classicOn) {
    Write-Host 'Menu style: classic full menu is turned on (right-click shows every entry at once).' -ForegroundColor Cyan
} else {
    Write-Host 'Menu style: Windows 11 menu (default). Older entries from desktop programs are under "Show more options".' -ForegroundColor Cyan
}
if ($enforceApproved) {
    Write-Host 'Policy: only approved shell extensions are loaded (EnforceShellExtensionSecurity = 1).' -ForegroundColor Cyan
}

Show-Rows $handlers 'Menu entries from programs (shell extensions)'
$hiddenVerbs = $verbs.Count - $verbsShown.Count
Show-Rows $verbsShown 'Menu commands (registry verbs)'
if ($hiddenVerbs -gt 0) { Write-Host "  ... $hiddenVerbs built-in Windows command(s) hidden (use -ShowBuiltIn)" -ForegroundColor DarkGray }
Show-Rows $overlays 'Icon overlay handlers'

# Third-party program count (distinct binaries)
$thirdParty = @($handlers + $verbs | Where-Object { -not $_.Microsoft -and -not $_.BuiltIn -and -not $_.Blocked })
$tpPrograms = @($thirdParty | Where-Object { $_.Binary } | ForEach-Object { $_.Binary.ToLowerInvariant() } | Select-Object -Unique)
Write-Host ''
Write-Host ("Summary: {0} menu entries, {1} menu commands ({2} built-in), {3} overlay handlers; {4} non-Microsoft program(s) add right-click items." -f `
    $handlers.Count, $verbs.Count, @($verbs | Where-Object BuiltIn).Count, $overlays.Count, $tpPrograms.Count)

# ---------------------------------------------------------------- findings
foreach ($r in $rows) {
    if ($r.Status -eq 'OK') { continue }
    $label = "'$($r.Name)' ($($r.Kind.ToLowerInvariant()), $($r.Scope))"
    $issues = @($r.Issues)
    $text = ''; $fix = ''
    if (@($issues | Where-Object { $_ -match '^blocked by Windows' }).Count) {
        $text = "$label is on the blocked shell extensions list, so Explorer never loads it."
        $fix = 'Nothing to do unless you want it back; then remove its CLSID from the Shell Extensions\Blocked key.'
    } elseif (@($issues | Where-Object { $_ -match '^program file is missing' }).Count) {
        $text = "$label points to $($r.Binary), which no longer exists."
        $fix = "Leftover from an uninstalled app. Remove the registry key $($r.RegPath) (export it first), or reinstall the app if you still use it."
    } elseif (@($issues | Where-Object { $_ -match '^CLSID is not registered' }).Count) {
        $text = "$label uses CLSID $($r.Clsid), which isn't registered to any program file."
        $fix = "Leftover registration. Remove the registry key $($r.RegPath) (export it first)."
    } else {
        $quals = New-Object System.Collections.Generic.List[string]; $fixes = New-Object System.Collections.Generic.List[string]
        if (@($issues | Where-Object { $_ -match '^signature problem' }).Count) {
            $quals.Add("its digital signature is broken or untrusted ($($r.Signature))")
            $fixes.Add('The file may be damaged or tampered with. Scan it with Microsoft Defender and reinstall or update the app it belongs to.')
        } elseif (@($issues | Where-Object { $_ -match '^not signed' }).Count) {
            $quals.Add('not digitally signed')
            $fixes.Add("Not signed is normal for some small open-source tools; if you don't recognize it, check which app installed it.")
        }
        $loc = @($issues | Where-Object { $_ -match '^(in a Temp folder|in a Downloads folder|in the Public folder|inside a user''s profile|runs from a network share)' })
        if ($loc.Count) {
            $quals.Add($loc[0])
            if ($loc[0] -match 'Temp|Downloads|network') {
                $fixes.Add('Programs should not load into Explorer from Temp, Downloads or a network share. If you do not recognize it, scan it with Defender; otherwise reinstall the app to its normal folder.')
            } else {
                $fixes.Add('Normal for per-user installs (for example some sync or editor apps); unexpected entries here deserve a closer look.')
            }
        }
        if ($quals.Count -eq 0) { continue }
        $text = "$label loads $($r.Binary) (" + ($quals -join '; ') + ').'
        $fix = ($fixes -join ' ')
    }
    Add-Finding $r.Status $text $fix
}

if ($overlays.Count -gt 15) {
    $over = @($overlays | Select-Object -Skip 15 | ForEach-Object { "'$($_.Name)'" }) -join ', '
    Add-Finding 'Warn' "$($overlays.Count) icon overlay handlers are registered, but Windows loads only 15, so these never show: $over." 'Uninstall overlay-heavy apps you no longer use (cloud sync, version control), or rename a handler you care about with leading spaces so it sorts first. Needs admin; back up the key first.'
}
if ($tpPrograms.Count -ge 6) {
    Add-Finding 'Info' "$($tpPrograms.Count) non-Microsoft programs add right-click entries. Each one loads into Explorer when you right-click, which can make the menu slow to open." 'Turn off entries you never use in that app''s own settings (most archive, sync and graphics tools have a "shell integration" option).'
} elseif ($tpPrograms.Count -gt 0) {
    Add-Finding 'Info' "$($tpPrograms.Count) non-Microsoft program(s) add right-click entries." 'If right-click is slow, try turning off shell integration in those apps one at a time.'
}
if ($enforceApproved) {
    $unapproved = @($handlers | Where-Object { $_.Clsid -and -not $_.Approved -and -not $_.Microsoft })
    if ($unapproved.Count) {
        Add-Finding 'Info' "A policy loads only approved shell extensions, and $($unapproved.Count) non-Microsoft menu entr$(if ($unapproved.Count -eq 1) { 'y is' } else { 'ies are' }) not on the approved list, so they will not appear." 'If you need one, an admin can add its CLSID to HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved.'
    }
}

if (-not $AllFileTypes) {
    Write-Host 'Note: handlers registered only for single file types (like .zip or .pdf) were not scanned. Use -AllFileTypes to include them.' -ForegroundColor DarkGray
}

Write-Host ''
Write-Host '=== Findings ===' -ForegroundColor White
$sorted = @($findings | Sort-Object @{ Expression = { $rank[$_.Status] }; Descending = $true })
$real = @($sorted | Where-Object { $_.Status -in 'Warn', 'Risk' })
if ($real.Count -eq 0) { Write-Host 'No broken, unsigned or suspicious right-click entries found.' -ForegroundColor Green }
$n = 0
foreach ($f in $sorted) {
    $n++
    Write-Host ("{0,2}. [{1}] {2}" -f $n, $f.Status, $f.Text) -ForegroundColor $colors[$f.Status]
    if ($f.Fix) { Write-Host "    Fix: $($f.Fix)" -ForegroundColor DarkGray }
}

if ($CsvPath) {
    try {
        $rows | Select-Object Kind, Scope, Status, Name, Clsid, Binary, Exists, Signature, Signer, Microsoft, BuiltIn, Approved, Blocked,
            @{ n = 'Issues'; e = { $_.Issues -join '; ' } }, RegPath |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host "Saved CSV: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
