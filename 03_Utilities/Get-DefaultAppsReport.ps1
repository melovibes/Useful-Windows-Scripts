<#
.SYNOPSIS
    Get-DefaultAppsReport.ps1 - Shows which app opens each common file type
    and link type (browser, PDF, photos, video, music, email, archives),
    where that choice is stored, and whether it is broken or points to an
    app that is gone. Read-only.

.DESCRIPTION
    Answers "why do my PDFs open in Edge?" and "what opens my photos now?".
    Windows 11 keeps your default apps in the registry, and newer builds
    keep a second copy: alongside the old UserChoice key there is now a
    UserChoiceLatest key, and on PCs where Windows has switched to the new
    format (HashVersion = 1) only UserChoiceLatest counts. The two can
    disagree, which is why some tools report the wrong default.

    For each file type (.pdf, .jpg, .docx ...) and link type (http, https,
    mailto ...) the script shows:

      Opens with    The app Windows actually uses, and the program file
                    behind it
      ProgID        The internal name of the handler (for example
                    ChromeHTML or AppXk0g4vb8gvt7b93tg50ybcy892pge6jmt)
      Stored in     Which key the choice came from: UserChoiceLatest,
                    UserChoice, or the system default when you never
                    picked an app
      Old choice    The other key's ProgID, only when the two disagree
      Also can open How many other apps are registered for that type
      Signed by     Who signed the program file (or "not signed" / "missing")

    It also tells you which default-app format this PC uses, whether a
    company policy or the PC maker set default associations, and it flags
    defaults that point to an app that is no longer installed, handlers
    that are not signed, and handlers in Temp, Downloads or a user folder.

    By default it checks a list of common types. -All adds every file type
    where you picked an app yourself. -Extension and -Protocol add your own.

    Each row is rated OK, Info, Warn or Risk, and it ends with numbered
    findings, worst first, with fixes you apply yourself (in Settings >
    Apps > Default apps).

    Sources (all local): HKCU\Software\Microsoft\Windows\CurrentVersion\
    Explorer\FileExts (file types), HKCU\Software\Microsoft\Windows\Shell\
    Associations\UrlAssociations (link types), HKEY_CLASSES_ROOT (ProgID
    names and open commands), HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
    SystemProtectedUserData (HashVersion), default-association policies,
    and file signatures via Get-AuthenticodeSignature.

    Safety level : READ-ONLY. Never changes a default app or the registry,
                   makes no network calls and writes nothing unless you
                   pass -CsvPath. It does not check or repair the hashes
                   Windows uses to protect these keys.
    Admin        : Not required.

.PARAMETER Extension
    Extra file types to check, for example '.psd','.mkv'.

.PARAMETER Protocol
    Extra link types to check, for example 'spotify','zoommtg'.

.PARAMETER All
    Also check every file and link type where you picked a default app
    yourself (anything with a UserChoice or UserChoiceLatest key).

.PARAMETER CsvPath
    Also save every row with its details to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-DefaultAppsReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-DefaultAppsReport.ps1 -All -Extension '.psd' -CsvPath "$env:USERPROFILE\Desktop\default-apps.csv"
#>
[CmdletBinding()]
param(
    [string[]]$Extension,
    [string[]]$Protocol,
    [switch]$All,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'

$rank = @{ OK = 0; Info = 1; Warn = 2; Risk = 3 }
$colors = @{ OK = 'Green'; Info = 'Cyan'; Warn = 'Yellow'; Risk = 'Red' }
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding { param([string]$Status, [string]$Text, [string]$Fix)
    $findings.Add([pscustomobject]@{ Status = $Status; Text = $Text; Fix = $Fix }) }

$HKCU = 'Registry::HKEY_CURRENT_USER'
$HKLM = 'Registry::HKEY_LOCAL_MACHINE'
$CR = 'Registry::HKEY_CLASSES_ROOT'
$FileExtsBase = "$HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
$UrlBase = "$HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations"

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
function Get-RegSubKeyNames([string]$Path) {
    return @(Get-RegSubKeys $Path | ForEach-Object { [string]$_.PSChildName })
}
function Get-RegValueNames([string]$Path) {
    $k = Get-RegKey $Path
    if ($null -eq $k) { return @() }
    try { return @($k.GetValueNames() | Where-Object { $_ }) } catch { return @() }
}

# ---------------------------------------------------------------- which format does this PC use?
# HashVersion = 1 under SystemProtectedUserData\<...>\AnyoneRead\AppDefaults means Windows
# only honours UserChoiceLatest. The middle part of the path varies, so look under each subkey.
$hashVersion = $null
$spud = "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SystemProtectedUserData"
foreach ($cand in @("$spud\AnyoneRead\AppDefaults") + @(Get-RegSubKeyNames $spud | ForEach-Object { "$spud\$_\AnyoneRead\AppDefaults" })) {
    $hv = Get-RegValue $cand 'HashVersion'
    if ($null -ne $hv) { try { $hashVersion = [int]$hv } catch { }; break }
}
$latestFoundAnywhere = $false

# ---------------------------------------------------------------- file helpers
function Get-ProgramFromCommand([string]$raw) {
    # Pulls the program out of a registry command like "C:\Program Files\App\app.exe" "%1"
    if ([string]::IsNullOrWhiteSpace($raw)) { return '' }
    $s = [Environment]::ExpandEnvironmentVariables($raw.Trim())
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"', 1)
        if ($end -gt 1) { return $s.Substring(1, $end - 1) }
        return $s.Trim('"')
    }
    if ($s -match '^(.*?\.(exe|dll|com|bat|cmd|vbs|js|ps1|msc|scr))(\s|,|$)') { return $matches[1] }
    if ($s -match '^(\S+)') { return $matches[1] }
    return $s
}

function Get-BaseName([string]$p) {
    # Works for Windows paths even when running on Linux (where \ is not a separator)
    $leaf = ($p -split '[\\/]')[-1]
    return ($leaf -replace '\.[^.\\/]+$', '')
}

function Expand-Path([string]$p) {
    if (-not $p) { return '' }
    return [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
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
function Test-StoreApp([string]$file) {
    return ($file -and $file.ToLowerInvariant() -match '\\program files\\windowsapps\\')
}

function Get-WritableNote([string]$file) {
    if (-not $file) { return '' }
    $f = $file.ToLowerInvariant()
    if (Test-StoreApp $f) { return '' }
    if ($f -match '^\\\\') { return 'runs from a network share' }
    if ($f -match '\\appdata\\local\\temp\\|\\windows\\temp\\') { return 'in a Temp folder' }
    if ($f -match '\\downloads\\') { return 'in a Downloads folder' }
    if ($f -match '\\users\\public\\') { return 'in the Public folder' }
    if ($f -match '\\users\\') { return "inside a user's profile" }
    return ''
}

# ---------------------------------------------------------------- ProgID resolution
$guidRx = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
function Resolve-Clsid([string]$clsid) {
    if ($clsid -notmatch $guidRx) { return '' }
    foreach ($b in "$CR\CLSID\$clsid", "$CR\WOW6432Node\CLSID\$clsid") {
        foreach ($srv in 'LocalServer32', 'InprocServer32') {
            $v = Get-RegValue "$b\$srv"
            if ($v) { return (Get-ProgramFromCommand ([string]$v)) }
        }
    }
    return ''
}

function Get-AppNameFromAumid([string]$aumid) {
    # Store apps: HKCR\AppX...\Application has AppUserModelID "<PackageFamily>!App"; the Start Menu
    # lists the app under that ID with a display name.
    if (-not $aumid) { return '' }
    $disp = Get-RegValue "$HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$($aumid.Split('!')[0])\$($aumid.Split('!')[-1])" 'DisplayName'
    if ($disp -and -not ([string]$disp).StartsWith('@')) { return [string]$disp }
    return ''
}

$progIdCache = @{}
function Resolve-ProgId([string]$progId) {
    $out = @{ Registered = $false; Name = ''; Binary = ''; Packaged = $false }
    if (-not $progId) { return $out }
    $ck = $progId.ToLowerInvariant()
    if ($progIdCache.ContainsKey($ck)) { return $progIdCache[$ck] }

    $base = ''
    foreach ($b in "$CR\$progId", "$HKCU\Software\Classes\$progId", "$HKLM\SOFTWARE\Classes\$progId") {
        if ($null -ne (Get-RegKey $b)) { $base = $b; break }
    }
    if ($base) {
        $out.Registered = $true
        $n = Get-RegValue $base
        if ($n -and -not ([string]$n).StartsWith('@')) { $out.Name = [string]$n }
        $fn = Get-RegValue "$base\Application" 'ApplicationName'
        if ($fn -and -not ([string]$fn).StartsWith('@')) { $out.Name = [string]$fn }
        if ($progId -like 'AppX*') { $out.Packaged = $true }
        $aumid = Get-RegValue "$base\Application" 'AppUserModelID'
        if ($aumid) {
            $out.Packaged = $true
            if (-not $out.Name -or $out.Name -eq $progId) {
                $an = Get-AppNameFromAumid ([string]$aumid)
                if ($an) { $out.Name = $an }
            }
        }
        # open command: try a few verbs
        foreach ($verb in 'open', 'Open', 'edit', 'play', 'Read') {
            if ($out.Binary) { break }
            $cmdKey = "$base\shell\$verb\command"
            $cmd = Get-RegValue $cmdKey
            $delegate = Get-RegValue $cmdKey 'DelegateExecute'
            if ($cmd) { $out.Binary = Get-ProgramFromCommand ([string]$cmd) }
            if (-not $out.Binary -and $delegate) { $out.Binary = Resolve-Clsid ([string]$delegate).Trim() }
        }
        if (-not $out.Binary) {
            # any verb with a command
            foreach ($v in (Get-RegSubKeyNames "$base\shell")) {
                $cmd = Get-RegValue "$base\shell\$v\command"
                if ($cmd) { $out.Binary = Get-ProgramFromCommand ([string]$cmd); break }
            }
        }
        if (-not $out.Binary) {
            $icon = Get-RegValue "$base\DefaultIcon"
            if ($icon) {
                $p = Expand-Path (([string]$icon) -replace ',-?\d+\s*$', '')
                if ($p -match '\.(exe|dll)$') { $out.Binary = $p }
            }
        }
    }
    if (-not $out.Name) { $out.Name = $progId }
    $progIdCache[$ck] = $out
    return $out
}

# ---------------------------------------------------------------- user choices
function Get-Choices([string]$base) {
    # Returns the ProgID from UserChoiceLatest (direct value or nested ProgId subkey) and from UserChoice
    $latest = Get-RegValue "$base\UserChoiceLatest" 'ProgId'
    if (-not $latest) { $latest = Get-RegValue "$base\UserChoiceLatest\ProgId" 'ProgId' }
    $old = Get-RegValue "$base\UserChoice" 'ProgId'
    $hasLatestKey = ($null -ne (Get-RegKey "$base\UserChoiceLatest"))
    return @{ Latest = [string]$latest; Old = [string]$old; HasLatestKey = $hasLatestKey }
}

# ---------------------------------------------------------------- is the registry readable?
$registryOk = ($null -ne (Get-RegKey $HKCU)) -and ($null -ne (Get-RegKey $CR))

# ---------------------------------------------------------------- what to check
$common = @(
    @{ Kind = 'Protocol'; Type = 'http';   Group = 'Web' }
    @{ Kind = 'Protocol'; Type = 'https';  Group = 'Web' }
    @{ Kind = 'File';     Type = '.htm';   Group = 'Web' }
    @{ Kind = 'File';     Type = '.html';  Group = 'Web' }
    @{ Kind = 'Protocol'; Type = 'mailto'; Group = 'Email and chat' }
    @{ Kind = 'File';     Type = '.eml';   Group = 'Email and chat' }
    @{ Kind = 'File';     Type = '.pdf';   Group = 'Documents' }
    @{ Kind = 'File';     Type = '.txt';   Group = 'Documents' }
    @{ Kind = 'File';     Type = '.docx';  Group = 'Documents' }
    @{ Kind = 'File';     Type = '.xlsx';  Group = 'Documents' }
    @{ Kind = 'File';     Type = '.pptx';  Group = 'Documents' }
    @{ Kind = 'File';     Type = '.csv';   Group = 'Documents' }
    @{ Kind = 'File';     Type = '.jpg';   Group = 'Photos' }
    @{ Kind = 'File';     Type = '.png';   Group = 'Photos' }
    @{ Kind = 'File';     Type = '.heic';  Group = 'Photos' }
    @{ Kind = 'File';     Type = '.gif';   Group = 'Photos' }
    @{ Kind = 'File';     Type = '.svg';   Group = 'Photos' }
    @{ Kind = 'File';     Type = '.mp4';   Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.mkv';   Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.mov';   Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.mp3';   Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.wav';   Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.flac';  Group = 'Video and music' }
    @{ Kind = 'File';     Type = '.zip';   Group = 'Archives' }
    @{ Kind = 'File';     Type = '.7z';    Group = 'Archives' }
    @{ Kind = 'File';     Type = '.rar';   Group = 'Archives' }
)
$groupOrder = @('Web', 'Email and chat', 'Documents', 'Photos', 'Video and music', 'Archives', 'Other')

$items = New-Object System.Collections.Generic.List[object]
$seen = @{}
function Add-Item([string]$kind, [string]$type, [string]$group) {
    if ($kind -eq 'File' -and -not $type.StartsWith('.')) { $type = '.' + $type }
    $type = $type.Trim().ToLowerInvariant()
    if ($kind -eq 'Protocol') { $type = $type.TrimEnd(':').TrimEnd('/') }
    $k = "$kind|$type"
    if ($seen.ContainsKey($k)) { return }
    $seen[$k] = $true
    $items.Add([pscustomobject]@{ Kind = $kind; Type = $type; Group = $group })
}
foreach ($c in $common) { Add-Item $c.Kind $c.Type $c.Group }
foreach ($e in @($Extension)) { if ($e) { Add-Item 'File' $e 'Other' } }
foreach ($p in @($Protocol)) { if ($p) { Add-Item 'Protocol' $p 'Other' } }

if ($All) {
    foreach ($n in (Get-RegSubKeyNames $FileExtsBase)) {
        if ($n -notlike '.*') { continue }
        $b = "$FileExtsBase\$n"
        if ((Get-RegValue "$b\UserChoice" 'ProgId') -or (Get-RegValue "$b\UserChoiceLatest\ProgId" 'ProgId') -or (Get-RegValue "$b\UserChoiceLatest" 'ProgId')) {
            Add-Item 'File' $n 'Other'
        }
    }
    foreach ($n in (Get-RegSubKeyNames $UrlBase)) {
        $b = "$UrlBase\$n"
        if ((Get-RegValue "$b\UserChoice" 'ProgId') -or (Get-RegValue "$b\UserChoiceLatest\ProgId" 'ProgId') -or (Get-RegValue "$b\UserChoiceLatest" 'ProgId')) {
            Add-Item 'Protocol' $n 'Other'
        }
    }
}

# ---------------------------------------------------------------- build rows
$rows = New-Object System.Collections.Generic.List[object]
foreach ($it in $items) {
    $base = if ($it.Kind -eq 'File') { "$FileExtsBase\$($it.Type)" } else { "$UrlBase\$($it.Type)" }
    $ch = Get-Choices $base
    if ($ch.HasLatestKey) { $script:latestFoundAnywhere = $true }

    # Decide which choice Windows uses.
    #   HashVersion >= 1 : only UserChoiceLatest counts; an old UserChoice is ignored by Windows.
    #   HashVersion 0    : classic format, UserChoice counts.
    #   flag unreadable  : prefer UserChoiceLatest when present (it is the newer format).
    $progId = ''
    $source = ''
    $other = ''
    $ignoredOld = $false
    if ($null -ne $hashVersion -and $hashVersion -ge 1) {
        if ($ch.Latest) { $progId = $ch.Latest; $source = 'UserChoiceLatest' }
        if ($ch.Old -and $ch.Old -ne $progId) { $other = $ch.Old; $ignoredOld = $true }
    } elseif ($null -ne $hashVersion) {
        if ($ch.Old) { $progId = $ch.Old; $source = 'UserChoice' }
        elseif ($ch.Latest) { $progId = $ch.Latest; $source = 'UserChoiceLatest' }
        if ($ch.Latest -and $ch.Latest -ne $progId) { $other = $ch.Latest }
    } else {
        if ($ch.Latest) { $progId = $ch.Latest; $source = 'UserChoiceLatest' }
        elseif ($ch.Old) { $progId = $ch.Old; $source = 'UserChoice' }
        if ($ch.Latest -and $ch.Old -and $ch.Latest -ne $ch.Old) {
            $other = if ($source -eq 'UserChoiceLatest') { $ch.Old } else { $ch.Latest }
        }
    }

    $directCmd = ''
    if (-not $progId) {
        if ($it.Kind -eq 'File') {
            $sd = Get-RegValue "$CR\$($it.Type)"
            if ($sd) { $progId = [string]$sd; $source = 'System default' }
        } else {
            # URL protocols: the protocol key itself usually holds shell\open\command
            $cmd = Get-RegValue "$CR\$($it.Type)\shell\open\command"
            if ($cmd) { $directCmd = [string]$cmd; $source = 'System default' }
        }
    }

    $info = Resolve-ProgId $progId
    $binary = $info.Binary
    $appName = $info.Name
    if ($directCmd) {
        $binary = Get-ProgramFromCommand $directCmd
        $appName = if ($binary) { Get-BaseName $binary } else { '' }
    }
    $registered = $info.Registered -or [bool]$directCmd -or ($source -eq 'System default' -and $it.Kind -eq 'Protocol' -and $null -ne (Get-RegKey "$CR\$($it.Type)"))
    $sig = Get-SigInfo $binary

    # other apps that can open this type
    $alts = @()
    if ($it.Kind -eq 'File') {
        $alts += Get-RegValueNames "$FileExtsBase\$($it.Type)\OpenWithProgids"
        $alts += Get-RegSubKeyNames "$CR\$($it.Type)\OpenWithProgids"
    } else {
        $alts += Get-RegSubKeyNames "$UrlBase\$($it.Type)" | Where-Object { $_ -notlike 'UserChoice*' }
    }
    $altCount = @($alts | Where-Object { $_ -and $_ -ne $progId } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique).Count

    $rows.Add([pscustomobject]@{
        Group = $it.Group; Kind = $it.Kind; Type = $it.Type
        App = $appName; ProgId = $progId; Source = $source; OtherChoice = $other
        Binary = $binary; Registered = $registered; Packaged = $info.Packaged; IgnoredOld = $ignoredOld
        Exists = $sig.Exists; Signature = $sig.Signature; Signer = $sig.Signer
        Alternatives = $altCount
        Status = 'OK'; Issues = (New-Object System.Collections.Generic.List[string])
    })
}

# ---------------------------------------------------------------- rating
foreach ($r in $rows) {
    $st = 'OK'
    if (-not $registryOk) { $r.Status = 'OK'; continue }
    if (-not $r.ProgId -and -not $r.Binary) {
        $r.Issues.Add('no default app set')
        $st = 'Info'
    } elseif ($r.ProgId -and -not $r.Registered) {
        $r.Issues.Add('handler is not registered (app uninstalled?)')
        $st = 'Warn'
    }
    if ($r.Binary -and $r.Exists -eq $false -and -not (Test-StoreApp $r.Binary) -and -not $r.Packaged) {
        $r.Issues.Add('program file is missing')
        if ($rank['Warn'] -gt $rank[$st]) { $st = 'Warn' }
    }
    if ($r.Binary -and $r.Exists -eq $true) {
        if ($r.Signature -in 'HashMismatch', 'NotTrusted') { $r.Issues.Add("signature problem: $($r.Signature)"); $st = 'Risk' }
        elseif ($r.Signature -eq 'NotSigned' -and -not (Test-InWindows $r.Binary) -and $r.Signer -notmatch '^Microsoft') {
            $r.Issues.Add('not signed'); if ($rank['Warn'] -gt $rank[$st]) { $st = 'Warn' }
        }
    }
    $w = Get-WritableNote $r.Binary
    if ($w -and $r.Signer -notmatch '^Microsoft') {
        $r.Issues.Add($w)
        $lvl = if ($w -match 'Temp|Downloads|network') { 'Risk' } else { 'Info' }
        if ($rank[$lvl] -gt $rank[$st]) { $st = $lvl }
    }
    if ($r.OtherChoice -and $r.IgnoredOld) {
        $r.Issues.Add("old UserChoice still says $($r.OtherChoice), but Windows ignores it on this PC")
        if ($rank['Info'] -gt $rank[$st]) { $st = 'Info' }
    } elseif ($r.OtherChoice) {
        $r.Issues.Add("old and new choice differ (other key: $($r.OtherChoice))")
        if ($rank['Info'] -gt $rank[$st]) { $st = 'Info' }
    }
    $r.Status = $st
}

# ---------------------------------------------------------------- output
$formatText = ''
if ($null -ne $hashVersion -and $hashVersion -ge 1) {
    $formatText = "This PC uses the new default-app format (HashVersion = $hashVersion): Windows honours UserChoiceLatest and ignores UserChoice."
} elseif ($null -ne $hashVersion) {
    $formatText = "This PC uses the classic default-app format (HashVersion = $hashVersion): Windows honours UserChoice."
} elseif ($latestFoundAnywhere) {
    $formatText = 'UserChoiceLatest keys exist but the HashVersion flag could not be read; UserChoiceLatest is treated as the current choice.'
} else {
    $formatText = 'This PC uses the classic default-app format (UserChoice).'
}

$policyNote = ''
foreach ($p in "$HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "$HKCU\Software\Policies\Microsoft\Windows\System") {
    $v = Get-RegValue $p 'DefaultAssociationsConfiguration'
    if ($v) { $policyNote = "A policy sets default app associations from: $v" }
}
$oem = Get-RegValue "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMDefaultAssociations" 'DefaultAssociationsConfiguration'
if (-not $oem) { $oem = Get-RegValue "$HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMDefaultAssociations" }
if ($oem) { if ($policyNote) { $policyNote += ' ' }; $policyNote += "The PC maker set default associations: $oem" }

Write-Host ''
Write-Host '=== Default apps report ===' -ForegroundColor White
if ($registryOk) { Write-Host $formatText -ForegroundColor Cyan }
else { Write-Host 'Could not read the Windows registry, so no default apps can be shown. Run this on Windows 11.' -ForegroundColor Yellow }
if ($policyNote) { Write-Host $policyNote -ForegroundColor Cyan }

function Format-Cell([string]$s, [int]$w) {
    if ($null -eq $s) { $s = '' }
    if ($s.Length -gt $w) { return $s.Substring(0, $w - 1) + [char]0x2026 }
    return $s
}

foreach ($g in $groupOrder) {
    if (-not $registryOk) { break }
    $list = @($rows | Where-Object Group -eq $g)
    if ($list.Count -eq 0) { continue }
    Write-Host ''
    Write-Host ("=== {0} ===" -f $g) -ForegroundColor White
    Write-Host ('  {0,-5} {1,-9} {2,-26} {3,-34} {4,-17} {5}' -f 'Rate', 'Type', 'Opens with', 'ProgID', 'Stored in', 'Program file') -ForegroundColor DarkGray
    foreach ($r in $list) {
        $app = if ($r.App) { $r.App } elseif ($r.ProgId) { $r.ProgId } else { '(none)' }
        $bin = if ($r.Binary) { $r.Binary } elseif ($r.Packaged) { '(Store app)' } else { '' }
        Write-Host ('  {0,-5} {1,-9} {2,-26} {3,-34} {4,-17} {5}' -f $r.Status, $r.Type, (Format-Cell $app 26), (Format-Cell $r.ProgId 34), $r.Source, $bin) -ForegroundColor $colors[$r.Status]
        $notes = @($r.Issues)
        if ($r.Alternatives -gt 0) { $notes += "$($r.Alternatives) other app(s) can open it" }
        if ($notes.Count) { Write-Host ('         <- ' + ($notes -join '; ')) -ForegroundColor DarkGray }
    }
}

# ---------------------------------------------------------------- findings
$settingsFix = 'Change it in Settings > Apps > Default apps (search for the file type or app).'
foreach ($r in $rows) {
    if ($r.Status -eq 'OK') { continue }
    $issues = @($r.Issues)
    $label = $r.Type
    if (@($issues | Where-Object { $_ -match '^handler is not registered' }).Count) {
        Add-Finding 'Warn' "$label is set to open with '$($r.ProgId)' ($($r.Source)), but that handler isn't registered any more." "The app was probably uninstalled. Pick a new default: $settingsFix"
    } elseif (@($issues | Where-Object { $_ -match '^program file is missing' }).Count) {
        Add-Finding 'Warn' "$label opens with $($r.App), but its program file $($r.Binary) no longer exists." "Reinstall the app or pick another default: $settingsFix"
    } else {
        $quals = New-Object System.Collections.Generic.List[string]; $fixes = New-Object System.Collections.Generic.List[string]
        if (@($issues | Where-Object { $_ -match '^signature problem' }).Count) {
            $quals.Add("the program file's digital signature is broken or untrusted ($($r.Signature))")
            $fixes.Add('The file may be damaged or tampered with. Scan it with Microsoft Defender and reinstall the app.')
        } elseif (@($issues | Where-Object { $_ -match '^not signed' }).Count) {
            $quals.Add('the program is not digitally signed')
            $fixes.Add("Normal for some small open-source apps; if you don't recognize it, check which app it is before keeping it as a default.")
        }
        $loc = @($issues | Where-Object { $_ -match '^(in a Temp folder|in a Downloads folder|in the Public folder|inside a user''s profile|runs from a network share)' })
        if ($loc.Count) {
            $quals.Add("the program is $($loc[0])")
            if ($loc[0] -match 'Temp|Downloads|network') { $fixes.Add('Default apps should not run from Temp, Downloads or a network share. If you do not recognize it, scan it with Defender.') }
        }
        if (@($issues | Where-Object { $_ -match '^old UserChoice still says' }).Count) {
            $quals.Add("the old UserChoice key still says $($r.OtherChoice), but this PC uses the new format, so Windows ignores it")
        } elseif (@($issues | Where-Object { $_ -match '^old and new choice differ' }).Count) {
            $quals.Add("the old UserChoice and new UserChoiceLatest keys disagree (other key: $($r.OtherChoice))")
            $fixes.Add('Windows uses the one listed under "Stored in". If the wrong app opens, set the default again in Settings.')
        }
        if ($quals.Count -eq 0) { continue }
        Add-Finding $r.Status ("$label opens with $($r.App): " + ($quals -join '; ') + '.') ($fixes -join ' ')
    }
}

$noDefault = @($rows | Where-Object { @($_.Issues) -contains 'no default app set' } | ForEach-Object { $_.Type })
if ($registryOk -and $noDefault.Count) {
    Add-Finding 'Info' "$($noDefault.Count) type(s) have no default app, so Windows asks which app to use each time: $($noDefault -join ', ')." 'If that bothers you, pick one in Settings > Apps > Default apps.'
}

# Browser: http and https should match
$http = $rows | Where-Object { $_.Kind -eq 'Protocol' -and $_.Type -eq 'http' } | Select-Object -First 1
$https = $rows | Where-Object { $_.Kind -eq 'Protocol' -and $_.Type -eq 'https' } | Select-Object -First 1
if ($http -and $https -and $http.ProgId -and $https.ProgId -and $http.ProgId -ne $https.ProgId) {
    Add-Finding 'Info' "http links open with $($http.App) but https links open with $($https.App)." 'Usually you want one browser for both. Set it in Settings > Apps > Default apps > your browser > "Set default".'
}
if ($policyNote) {
    Add-Finding 'Info' $policyNote 'Defaults set by policy or the PC maker can override or reset your own choices.'
}

Write-Host ''
Write-Host '=== Findings ===' -ForegroundColor White
$sorted = @($findings | Sort-Object @{ Expression = { $rank[$_.Status] }; Descending = $true })
if (-not $registryOk) {
    Write-Host 'Nothing checked: the registry is not readable here.' -ForegroundColor Yellow
} elseif (@($sorted | Where-Object { $_.Status -in 'Warn', 'Risk' }).Count -eq 0) {
    Write-Host 'No broken or suspicious default apps found.' -ForegroundColor Green
}
$n = 0
foreach ($f in $sorted) {
    $n++
    Write-Host ("{0,2}. [{1}] {2}" -f $n, $f.Status, $f.Text) -ForegroundColor $colors[$f.Status]
    if ($f.Fix) { Write-Host "    Fix: $($f.Fix)" -ForegroundColor DarkGray }
}
if (-not $All -and $registryOk) {
    Write-Host ''
    Write-Host 'Note: only common file and link types were checked. Use -All to include every type where you picked a default app.' -ForegroundColor DarkGray
}

if ($CsvPath -and -not $registryOk) {
    Write-Host ''
    Write-Host 'CSV not written: the registry is not readable here.' -ForegroundColor Yellow
} elseif ($CsvPath) {
    try {
        $rows | Select-Object Group, Kind, Type, Status, App, ProgId, Source, OtherChoice, Binary, Registered, Exists, Signature, Signer, Alternatives,
            @{ n = 'Issues'; e = { $_.Issues -join '; ' } } |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host "Saved CSV: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
