<#
.SYNOPSIS
    Get-PathReport.ps1 - Audits your PATH (the folder list Windows searches when
    you type a command) for broken, duplicate, shadowed and unsafe entries.
    Read-only.

.DESCRIPTION
    Every installer adds folders to PATH and few ever clean up. Over time you
    get folders that no longer exist, the same folder listed twice, entries in
    quotes that break some tools, and commands that run the wrong program
    because another folder comes first (Git's find.exe instead of Windows',
    or the Microsoft Store "python" stub instead of your real Python).
    Worse, a system PATH folder that ordinary users can write to lets any
    program drop a fake DLL or EXE that other accounts and services then run.

    For the system PATH (all users) and your user PATH, in the order Windows
    searches them, it checks each entry for:

      Missing      folder doesn't exist (or a %VARIABLE% that isn't set)
      Duplicate    same folder already listed earlier
      Format       empty entries, quotes, trailing spaces, relative paths
                   like "." or "bin", network (UNC) paths
      Writable     system PATH folders that Users, Authenticated Users,
                   Everyone or INTERACTIVE can write to (Risk if it comes
                   before System32)
      Profile      system PATH folders inside one person's user profile

    It also lists shadowed commands (the same command name in more than one
    PATH folder, so only the first one ever runs), flags non-Windows folders
    that override built-in Windows commands, checks the total length, and
    notes when this window's PATH is out of date with the saved one.

    Each row is rated OK, Info, Warn or Risk, and it ends with numbered
    findings, worst first. -ShowCleaned prints a suggested tidy PATH for you
    to paste in yourself.

    Sources (all local): HKLM\SYSTEM\CurrentControlSet\Control\Session
    Manager\Environment and HKCU\Environment (read raw, so %VARIABLES% are
    kept), folder ACLs via Get-Acl, and file names in each PATH folder.

    Safety level : READ-ONLY. Never edits PATH or any setting, makes no
                   network calls (it only tests UNC paths when -CheckUnc is
                   given) and writes nothing unless you pass -CsvPath.
    Admin        : Not required.

.PARAMETER ShowCommands
    Show every shadowed command, not just the first -MaxShadowed.

.PARAMETER MaxShadowed
    How many shadowed commands to list (default 25). Overrides of Windows
    commands are always listed.

.PARAMETER ShowCleaned
    Print a suggested system and user PATH with duplicates, empty entries,
    quotes and missing local folders removed. Prints only, never applies it.

.PARAMETER CheckUnc
    Also test whether network (\\server\share) PATH entries are reachable.
    Off by default because it contacts those servers.

.PARAMETER CsvPath
    Also save every PATH entry with its checks to a CSV file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-PathReport.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\03_Utilities\Get-PathReport.ps1 -ShowCleaned -CsvPath "$env:USERPROFILE\Desktop\path-report.csv"
#>
[CmdletBinding()]
param(
    [switch]$ShowCommands,
    [int]$MaxShadowed = 25,
    [switch]$ShowCleaned,
    [switch]$CheckUnc,
    [string]$CsvPath
)

$ErrorActionPreference = 'Continue'
$rank = @{ OK = 0; Info = 1; Warn = 2; Risk = 3 }
$colors = @{ OK = 'Green'; Info = 'Cyan'; Warn = 'Yellow'; Risk = 'Red' }
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding { param([string]$Status, [string]$Text, [string]$Fix)
    $findings.Add([pscustomobject]@{ Status = $Status; Text = $Text; Fix = $Fix }) }

function Get-RawPath {
    param([string]$Key)
    try {
        $item = Get-Item -LiteralPath $Key -ErrorAction Stop
        $v = $item.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
        if ($null -eq $v) { return '' } else { return [string]$v }
    } catch { return '' }
}

function Get-NormPath { param([string]$p)
    $n = $p.Trim().Trim('"').Trim()
    if ($n.Length -gt 3) { $n = $n.TrimEnd('\', '/') }
    return $n.ToLowerInvariant()
}

# Names of the broad groups, translated from SIDs so it works in any language
$broadSids = 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4'
$broadNames = New-Object System.Collections.Generic.List[string]
foreach ($s in $broadSids) {
    try { $broadNames.Add((New-Object System.Security.Principal.SecurityIdentifier($s)).Translate([System.Security.Principal.NTAccount]).Value.ToLowerInvariant()) } catch { }
}
foreach ($n in 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users', 'Everyone', 'NT AUTHORITY\INTERACTIVE') {
    if (-not $broadNames.Contains($n.ToLowerInvariant())) { $broadNames.Add($n.ToLowerInvariant()) } }

function Get-BroadWriters { param([string]$Dir)
    # Returns the broad groups that can create files in $Dir (folder itself, not inherit-only)
    $who = @()
    try { $acl = Get-Acl -LiteralPath $Dir -ErrorAction Stop } catch { return $who }
    foreach ($r in $acl.Access) {
        if ("$($r.AccessControlType)" -ne 'Allow') { continue }
        if ("$($r.PropagationFlags)" -match 'InheritOnly') { continue }
        $id = "$($r.IdentityReference)".ToLowerInvariant()
        if (-not $broadNames.Contains($id)) { continue }
        $bits = [int64]$r.FileSystemRights
        # 0x2 CreateFiles/WriteData, 0x10000000 GENERIC_ALL, 0x40000000 GENERIC_WRITE
        if (($bits -band 0x2) -or ($bits -band 0x10000000) -or ($bits -band 0x40000000)) { $who += "$($r.IdentityReference)" }
    }
    return ($who | Select-Object -Unique)
}

$machineRaw = Get-RawPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$userRaw = Get-RawPath 'HKCU:\Environment'
$sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
$sys32 = Get-NormPath ($sysRoot.TrimEnd('\') + '\System32')

function Set-Worse { param([string]$s) if ($rank[$s] -gt $rank[$script:status]) { $script:status = $s } }
$entries = New-Object System.Collections.Generic.List[object]
$seen = @{}
$order = 0
$sys32Order = $null
foreach ($scope in 'System', 'User') {
    $raw = if ($scope -eq 'System') { $machineRaw } else { $userRaw }
    if ([string]::IsNullOrEmpty($raw)) { continue }
    $parts = $raw -split ';'
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $p = $parts[$i]
        if ($i -eq $parts.Count - 1 -and $p -eq '') { continue }   # trailing ; is harmless
        $order++
        $exp = [Environment]::ExpandEnvironmentVariables($p)
        $clean = $exp.Trim().Trim('"').Trim()
        $norm = Get-NormPath $exp
        $issues = New-Object System.Collections.Generic.List[string]
        $script:status = 'OK'
        $exists = $null
        $isUnc = $clean -like '\\*'
        if ($p.Trim() -eq '') {
            $issues.Add('empty entry'); Set-Worse 'Info'
        } else {
            if ($p -match '"') { $issues.Add('has quotes (breaks some tools)'); Set-Worse 'Warn' }
            if ($p -ne $p.Trim()) { $issues.Add('leading/trailing spaces'); Set-Worse 'Info' }
            if ($exp -match '%[^%;]+%') { $issues.Add("variable not set: $($Matches[0])"); Set-Worse 'Warn' }
            elseif (-not $isUnc -and $clean -notmatch '^[A-Za-z]:[\\/]') {
                $issues.Add('relative path (searched from whatever folder you are in)'); Set-Worse 'Risk'
            }
            if ($isUnc) {
                $issues.Add('network path (slows every command when offline)'); Set-Worse 'Info'
                if ($CheckUnc) { $exists = Test-Path -LiteralPath $clean -PathType Container }
                else { $exists = $null }
            } elseif ($clean -match '^[A-Za-z]:[\\/]') {
                $exists = Test-Path -LiteralPath $clean -PathType Container
            }
            if ($exists -eq $false -and $exp -notmatch '%[^%;]+%') { $issues.Add('folder does not exist'); Set-Worse 'Warn' }
            if ($seen.ContainsKey($norm)) { $issues.Add("duplicate of #$($seen[$norm])"); Set-Worse 'Info' }
            else { $seen[$norm] = $order }
            if ($norm -eq $sys32 -and $null -eq $sys32Order) { $sys32Order = $order }
        }
        $entries.Add([pscustomobject]@{
            Order = $order; Scope = $scope; Raw = $p; Expanded = $clean; Norm = $norm
            Exists = $exists; Unc = $isUnc; Duplicate = ($issues -match '^duplicate').Count -gt 0
            Writers = ''; Status = $script:status; Issues = $issues
        })
    }
}

# System PATH folders that ordinary users can write to, or that sit in a user profile
foreach ($e in $entries) {
    if ($e.Scope -ne 'System' -or $e.Exists -ne $true -or $e.Duplicate) { continue }
    $w = @(Get-BroadWriters $e.Expanded)
    if ($w.Count -gt 0) {
        $e.Writers = ($w -join ', ')
        $before = ($null -eq $sys32Order) -or ($e.Order -lt $sys32Order)
        $s = if ($before) { 'Risk' } else { 'Warn' }
        $e.Issues.Add("writable by $($e.Writers)" + $(if ($before) { ' and searched before System32' } else { '' }))
        if ($rank[$s] -gt $rank[$e.Status]) { $e.Status = $s }
    }
    if ($e.Expanded -match '^[A-Za-z]:\\Users\\(?!Public\\|Public$)[^\\]+(\\|$)') {
        $e.Issues.Add("inside one user's profile")
        if ($rank['Warn'] -gt $rank[$e.Status]) { $e.Status = 'Warn' }
    }
}

# Shadowed commands: same name in more than one PATH folder, first one wins
$pathExt = if ($env:PATHEXT) { $env:PATHEXT } else { '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC' }
$exts = @($pathExt.ToLowerInvariant() -split ';' | Where-Object { $_ })
$cmdMap = [ordered]@{}
foreach ($e in $entries) {
    if ($e.Exists -ne $true -or $e.Duplicate) { continue }
    $files = @(Get-ChildItem -LiteralPath $e.Expanded -File -ErrorAction SilentlyContinue)
    $here = @{}
    foreach ($f in $files) {
        $ext = [IO.Path]::GetExtension($f.Name).ToLowerInvariant()
        if ($exts -notcontains $ext) { continue }
        $base = [IO.Path]::GetFileNameWithoutExtension($f.Name).ToLowerInvariant()
        if ($here.ContainsKey($base)) { continue }
        $here[$base] = $f.Name
        if (-not $cmdMap.Contains($base)) { $cmdMap[$base] = New-Object System.Collections.Generic.List[object] }
        $cmdMap[$base].Add([pscustomobject]@{ File = $f.Name; Dir = $e.Expanded; Norm = $e.Norm; Order = $e.Order })
    }
}
$aliasDir = Get-NormPath ([Environment]::ExpandEnvironmentVariables('%LOCALAPPDATA%\Microsoft\WindowsApps'))
$winDir = Get-NormPath $sysRoot
$shadowed = New-Object System.Collections.Generic.List[object]
foreach ($k in $cmdMap.Keys) {
    $list = $cmdMap[$k]
    if ($list.Count -lt 2) { continue }
    $win = $list[0]
    $losers = @($list | Select-Object -Skip 1)
    $overridesWindows = ($win.Norm -notlike "$winDir*") -and (@($losers | Where-Object { $_.Norm -like "$winDir*" }).Count -gt 0)
    $storeAlias = ($win.Norm -eq $aliasDir)
    $s = if ($overridesWindows) { 'Warn' } elseif ($storeAlias) { 'Info' } else { 'OK' }
    $note = if ($overridesWindows) { 'overrides a built-in Windows command' } elseif ($storeAlias) { 'Store app alias runs instead of the installed program' } else { '' }
    $shadowed.Add([pscustomobject]@{ Command = $k; Status = $s; Runs = ($win.Dir.TrimEnd('\') + '\' + $win.File)
        Hidden = (($losers | ForEach-Object { $_.Dir.TrimEnd('\') + '\' + $_.File }) -join '; '); Note = $note })
}

# ---- Output ----
Write-Host ''
Write-Host '=== PATH report ===' -ForegroundColor White
Write-Host ("Order Windows searches: system PATH ({0} entries), then user PATH ({1} entries)" -f @($entries | Where-Object Scope -eq 'System').Count, @($entries | Where-Object Scope -eq 'User').Count)
Write-Host ''
foreach ($e in $entries) {
    $shown = if ($e.Raw.Trim() -eq '') { '(empty)' } else { $e.Raw }
    $line = '{0,3}  {1,-6} {2,-4}  {3}' -f $e.Order, $e.Scope, $e.Status, $shown
    if ($e.Issues.Count) { $line += '   <- ' + ($e.Issues -join '; ') }
    Write-Host $line -ForegroundColor $colors[$e.Status]
}

# Length and staleness
$combined = (@($machineRaw, $userRaw) | Where-Object { $_ }) -join ';'
$combinedExp = [Environment]::ExpandEnvironmentVariables($combined)
Write-Host ''
Write-Host ("Length: system {0}, user {1}, combined after expanding {2} characters" -f $machineRaw.Length, $userRaw.Length, $combinedExp.Length)
if ($combinedExp.Length -gt 2047) {
    Add-Finding 'Warn' "PATH is $($combinedExp.Length) characters; some older installers and tools cut it off past 2047." 'Remove duplicates and missing folders (see -ShowCleaned). Never edit PATH with setx: it truncates to 1024 characters.'
}
$procNorm = @(($env:Path -split ';') | Where-Object { $_.Trim() } | ForEach-Object { Get-NormPath $_ })
$missingHere = @($entries | Where-Object { $_.Exists -eq $true -and $procNorm -notcontains $_.Norm } | ForEach-Object Norm | Select-Object -Unique)
if ($missingHere.Count -gt 0) {
    Write-Host ("This window's PATH is missing {0} saved entr{1} (it was opened before a change)." -f $missingHere.Count, $(if ($missingHere.Count -eq 1) { 'y' } else { 'ies' })) -ForegroundColor Cyan
    Add-Finding 'Info' "This window is using an older PATH ($($missingHere.Count) saved entries not loaded yet)." 'Close and reopen the terminal or app (or sign out) after installing tools.'
}

# Shadowed commands
$important = @($shadowed | Where-Object Status -ne 'OK')
$rest = @($shadowed | Where-Object Status -eq 'OK')
Write-Host ''
Write-Host ("Shadowed commands: {0} (same name in more than one PATH folder; only the first runs)" -f $shadowed.Count) -ForegroundColor White
$toShow = @($important) + @(if ($ShowCommands) { $rest } else { $rest | Select-Object -First ([Math]::Max(0, $MaxShadowed - $important.Count)) })
foreach ($s in $toShow) {
    $msg = "  {0,-4} {1,-18} runs {2}" -f $s.Status, $s.Command, $s.Runs
    if ($s.Note) { $msg += "  ($($s.Note))" }
    Write-Host $msg -ForegroundColor $colors[$s.Status]
    Write-Host "       hides $($s.Hidden)" -ForegroundColor DarkGray
}
if ($toShow.Count -lt $shadowed.Count) { Write-Host "  ... $($shadowed.Count - $toShow.Count) more (use -ShowCommands)" -ForegroundColor DarkGray }

# Findings from entries
foreach ($e in $entries) {
    if ($e.Status -eq 'OK') { continue }
    $label = "#$($e.Order) $($e.Scope) '$(if ($e.Raw.Trim()) { $e.Raw } else { '(empty)' })'"
    foreach ($iss in $e.Issues) {
        $st = 'Info'; $fix = ''
        switch -Regex ($iss) {
            '^writable.*before System32' { $st = 'Risk'; $fix = 'Remove write access for that group on the folder (Properties > Security), or move the entry after System32. Any program can drop files here that other accounts and services run.' }
            '^writable' { $st = 'Warn'; $fix = 'Remove write access for that group on the folder (Properties > Security) so only admins can add files.' }
            '^relative' { $st = 'Risk'; $fix = 'Replace it with a full path like C:\Tools\bin, or remove it.' }
            "user's profile" { $st = 'Warn'; $fix = 'Move the entry to that user''s own PATH, or move the tool to C:\Program Files.' }
            '^has quotes' { $st = 'Warn'; $fix = 'Remove the quotes; PATH entries with spaces work without them.' }
            '^variable not set' { $st = 'Warn'; $fix = 'Set that variable, or replace the entry with a full path, or remove it.' }
            '^folder does not exist' { $st = 'Warn'; $fix = 'Remove it if the app was uninstalled; reconnect the drive if it is removable.' }
            '^duplicate' { $st = 'Info'; $fix = 'Remove the later copy.' }
            '^network' { $st = 'Info'; $fix = 'Copy the tools locally if you work offline often.' }
            default { $st = 'Info'; $fix = 'Tidy it up when you next edit PATH.' }
        }
        Add-Finding $st "$label $iss" $fix
    }
}
foreach ($s in $important) {
    if ($s.Status -eq 'Warn') { Add-Finding 'Warn' "'$($s.Command)' runs $($s.Runs) instead of the Windows version ($($s.Hidden))." 'Fine if intended (for example Git or GNU tools). Otherwise move that folder after System32 or call the Windows one by full path.' }
    else { Add-Finding 'Info' "'$($s.Command)' runs the Microsoft Store alias instead of $($s.Hidden)." 'Turn it off in Settings > Apps > Advanced app settings > App execution aliases.' }
}

Write-Host ''
Write-Host '=== Findings ===' -ForegroundColor White
if ($findings.Count -eq 0) { Write-Host 'No problems found. Your PATH is tidy.' -ForegroundColor Green }
$n = 0
foreach ($f in ($findings | Sort-Object @{ Expression = { $rank[$_.Status] }; Descending = $true })) {
    $n++
    Write-Host ("{0,2}. [{1}] {2}" -f $n, $f.Status, $f.Text) -ForegroundColor $colors[$f.Status]
    if ($f.Fix) { Write-Host "    Fix: $($f.Fix)" -ForegroundColor DarkGray }
}

if ($ShowCleaned) {
    Write-Host ''
    Write-Host '=== Suggested cleaned PATH (not applied) ===' -ForegroundColor White
    foreach ($scope in 'System', 'User') {
        $keep = @($entries | Where-Object { $_.Scope -eq $scope -and $_.Raw.Trim() -ne '' -and -not $_.Duplicate -and $_.Exists -ne $false } |
            ForEach-Object { $_.Raw.Trim().Trim('"').Trim() })
        $removed = @($entries | Where-Object Scope -eq $scope).Count - $keep.Count
        Write-Host "$scope PATH ($removed removed):" -ForegroundColor Cyan
        Write-Host ($keep -join ';')
    }
    Write-Host 'Unset variables and relative entries are kept for you to decide. To apply, open Settings > System > About > Advanced system settings > Environment Variables, and edit Path there (system PATH needs admin).' -ForegroundColor DarkGray
}

if ($CsvPath) {
    try {
        $entries | Select-Object Order, Scope, Status, Raw, Expanded, Exists, Writers, @{ n = 'Issues'; e = { $_.Issues -join '; ' } } |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Host "Saved CSV: $CsvPath" -ForegroundColor Green
    } catch { Write-Host "Could not write CSV: $($_.Exception.Message)" -ForegroundColor Red }
}
