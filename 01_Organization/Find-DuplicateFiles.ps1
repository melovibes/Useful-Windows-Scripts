<#
.SYNOPSIS
    Find-DuplicateFiles.ps1 - Find files that are exact copies of each other
    (same content, any name) and show how much space the extra copies waste.
    Preview by default; move or recycle the extra copies only when you ask.

.DESCRIPTION
    Answers "how many copies of the same photos, videos and installers do I
    have?" It walks the folders you name (default: your Downloads, Desktop,
    Documents, Pictures, Videos and Music) and finds files with identical
    content, even when the names differ ("IMG_1234.jpg" and "IMG_1234 (1).jpg",
    "report - Copy.docx", the same ISO in two folders).

    How it matches, fastest first, so big folders stay quick:
      1. Same size in bytes (files with a unique size can't be duplicates)
      2. Same SHA-256 of the first 64 KB
      3. Same SHA-256 of the whole file (only this counts as a duplicate)

    Reports:
      Summary     Files scanned, duplicate groups, extra copies, space you'd
                  get back, cloud-only and unreadable files skipped
      By folder   Where the extra copies live and how much space they use
      By type     Which file types waste the most space
      Groups      The biggest duplicate groups: the copy that would be kept
                  (KEEP) and the extra copies (extra), with dates and paths
      Findings    Plain-English notes, worst first

    In every group one copy is kept; the rest are "extra". -Keep chooses which
    one: Oldest (earliest created, the default), Newest, or ShortestPath.
    -PreferPath always keeps a copy inside a folder you name (for example your
    main photo library) when the group has one there.

    With no switches it only prints the report. -MoveTo moves the extra copies
    into a holding folder (keeping their folder structure) after you type YES and
    writes a CSV move log, so -UndoLog can put them back. -Clean sends the extra
    copies to the Recycle Bin after YES. -Force skips the YES prompt. Before each
    file is moved or recycled the script checks that it still exists, still has
    the same size, and that the kept copy is still there.

    Safety level : SAFE by default (read-only preview). -MoveTo, -Clean and
                   -UndoLog change files only after confirmation (unless -Force).
                   The kept copy in each group is never touched. Junctions and
                   reparse points are skipped. OneDrive cloud-only files are
                   skipped (hashing them would download them). No network calls.
                   Extra files written: optional -CsvPath and the -MoveTo log.

    Admin        : Not required.

.PARAMETER Path
    One or more folders to scan. Default: Downloads, Desktop, Documents,
    Pictures, Videos and Music under your user profile. Missing folders are
    skipped quietly.

.PARAMETER MinSizeKB
    Ignore files smaller than this many KB. Default: 100. Set to 1 to include
    almost everything (slower, and lots of tiny config files match).

.PARAMETER Extensions
    Only these file types, for example '.jpg','.png','.mp4'.

.PARAMETER Exclude
    Folder names to skip anywhere under a path (case-insensitive). Default:
    node_modules, .git, AppData, '$Recycle.Bin', 'System Volume Information'.

.PARAMETER Keep
    Which copy in each group is kept: Oldest (default, earliest creation time),
    Newest, or ShortestPath. Ties go to the shorter path.

.PARAMETER PreferPath
    Folders whose copies should be kept first. If a group has a copy under one of
    these, that copy is kept regardless of -Keep.

.PARAMETER Top
    How many groups to list on screen, biggest waste first. Default: 25. The CSV
    still has every group.

.PARAMETER CsvPath
    Save one row per duplicate file (group, KEEP or extra, size, hash, dates,
    path) to this CSV.

.PARAMETER MoveTo
    After confirmation, move the extra copies into this folder. Each scanned
    folder gets a subfolder named after it, and the path under it is kept.
    Never overwrites; name clashes get ' (2)' added. Must not be inside a
    scanned folder. Writes a CSV log (see -LogPath).

.PARAMETER LogPath
    Where to write the -MoveTo log. Default:
    <MoveTo>\Find-DuplicateFiles-<yyyyMMdd-HHmmss>.csv

.PARAMETER UndoLog
    Put files from a previous -MoveTo run back where they came from, using its
    CSV log. Never overwrites a file that is already at the original path.

.PARAMETER Clean
    After confirmation, send the extra copies to the Recycle Bin (recoverable).

.PARAMETER Force
    With -MoveTo, -Clean or -UndoLog, skip the YES prompt.

.EXAMPLE
    .\Find-DuplicateFiles.ps1
    Preview duplicates in your usual folders.

.EXAMPLE
    .\Find-DuplicateFiles.ps1 -Path D:\Photos,"$env:USERPROFILE\Pictures" -Extensions '.jpg','.jpeg','.heic','.png','.mp4' -PreferPath D:\Photos -CsvPath "$env:USERPROFILE\Desktop\dupes.csv"
    Photos and videos across two libraries; keep the D:\Photos copy, save a CSV.

.EXAMPLE
    .\Find-DuplicateFiles.ps1 -MoveTo E:\DuplicateHolding
    Move the extra copies off to another drive, with a log for undo.

.EXAMPLE
    .\Find-DuplicateFiles.ps1 -UndoLog E:\DuplicateHolding\Find-DuplicateFiles-20261215-0900.csv
    Put them all back.

.NOTES
    Usage:
      powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1"
      powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -Path D:\ -MinSizeKB 1024
      powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -MoveTo E:\DuplicateHolding
      powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -Clean
    Tip: preview first, then -MoveTo another drive and live with it for a week
    before emptying that folder. Hashing reads every candidate file once, so a
    large photo or video library can take a few minutes.
    Works on Windows 10 and 11, Windows PowerShell 5.1 or PowerShell 7.
#>
[CmdletBinding(DefaultParameterSetName = 'Preview')]
param(
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [string[]]$Path,
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [ValidateRange(1, 104857600)][int]$MinSizeKB = 100,
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [string[]]$Extensions,
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [string[]]$Exclude = @('node_modules', '.git', 'AppData', '$Recycle.Bin', 'System Volume Information'),
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [ValidateSet('Oldest', 'Newest', 'ShortestPath')][string]$Keep = 'Oldest',
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [string[]]$PreferPath,
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [ValidateRange(1, 100000)][int]$Top = 25,
    [Parameter(ParameterSetName = 'Preview')][Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')]
    [string]$CsvPath,
    [Parameter(ParameterSetName = 'Move', Mandatory = $true)][string]$MoveTo,
    [Parameter(ParameterSetName = 'Move')][string]$LogPath,
    [Parameter(ParameterSetName = 'Undo', Mandatory = $true)][string]$UndoLog,
    [Parameter(ParameterSetName = 'Clean', Mandatory = $true)][switch]$Clean,
    [Parameter(ParameterSetName = 'Move')][Parameter(ParameterSetName = 'Clean')][Parameter(ParameterSetName = 'Undo')]
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Format-Size([double]$b) {
    if ($b -ge 1TB) { return '{0:N2} TB' -f ($b / 1TB) }
    if ($b -ge 1GB) { return '{0:N2} GB' -f ($b / 1GB) }
    if ($b -ge 1MB) { return '{0:N1} MB' -f ($b / 1MB) }
    return '{0:N0} KB' -f ($b / 1KB)
}
function Get-FullPath([string]$p) { [System.IO.Path]::GetFullPath($p).TrimEnd('\', '/') }
function Test-Under([string]$child, [string]$parent) {
    $c = (Get-FullPath $child) + [System.IO.Path]::DirectorySeparatorChar
    $p = (Get-FullPath $parent) + [System.IO.Path]::DirectorySeparatorChar
    return $c.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)
}
function Confirm-Yes([string]$msg) {
    if ($Force) { return $true }
    Write-Host ''
    Write-Host $msg -ForegroundColor Yellow
    return ((Read-Host 'Type YES to continue') -ceq 'YES')
}
function Get-UniquePath([string]$target) {
    if (-not (Test-Path -LiteralPath $target)) { return $target }
    $dir = [System.IO.Path]::GetDirectoryName($target)
    $base = [System.IO.Path]::GetFileNameWithoutExtension($target)
    $ext = [System.IO.Path]::GetExtension($target)
    for ($i = 2; ; $i++) {
        $t = Join-Path $dir ('{0} ({1}){2}' -f $base, $i, $ext)
        if (-not (Test-Path -LiteralPath $t)) { return $t }
    }
}
function Get-Sha256([string]$file, [long]$limit) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::Open($file, 'Open', 'Read', 'ReadWrite')
    try {
        if ($limit -gt 0) {
            $buf = New-Object byte[] $limit
            $n = $fs.Read($buf, 0, $buf.Length)
            $h = $sha.ComputeHash($buf, 0, $n)
        } else { $h = $sha.ComputeHash($fs) }
        return ([System.BitConverter]::ToString($h) -replace '-', '')
    } finally { $fs.Dispose(); $sha.Dispose() }
}

# ---------------- Undo ----------------
if ($PSCmdlet.ParameterSetName -eq 'Undo') {
    if (-not (Test-Path -LiteralPath $UndoLog)) { throw "Log not found: $UndoLog" }
    $rows = @(Import-Csv -LiteralPath $UndoLog | Where-Object { $_.Status -eq 'Moved' })
    if ($rows.Count -eq 0) { Write-Host 'Nothing to undo: the log has no Moved rows.'; return }
    if (-not (Confirm-Yes ("Move {0} file(s) back to where they came from?" -f $rows.Count))) { Write-Host 'Cancelled. Nothing changed.'; return }
    $ok = 0; $skip = 0
    foreach ($r in $rows) {
        if (-not (Test-Path -LiteralPath $r.MovedTo)) { Write-Warning "Missing, skipped: $($r.MovedTo)"; $skip++; continue }
        if (Test-Path -LiteralPath $r.Original) { Write-Warning "A file is already at the original path, skipped: $($r.Original)"; $skip++; continue }
        $d = [System.IO.Path]::GetDirectoryName($r.Original)
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        Move-Item -LiteralPath $r.MovedTo -Destination $r.Original
        $ok++
    }
    Write-Host ("Restored {0} file(s); skipped {1}." -f $ok, $skip) -ForegroundColor Green
    return
}

# ---------------- Scan ----------------
if (-not $Path) {
    $Path = @('Downloads', 'Desktop', 'Documents', 'Pictures', 'Videos', 'Music') | ForEach-Object { Join-Path $HOME $_ }
}
$roots = @($Path | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | ForEach-Object { Get-FullPath $_ } | Select-Object -Unique)
if ($roots.Count -eq 0) { throw 'None of the folders to scan exist.' }
if ($MoveTo) {
    foreach ($r in $roots) {
        if ((Test-Under $MoveTo $r) -or (Test-Under $r $MoveTo)) { throw "-MoveTo must not be inside (or contain) a scanned folder: $r" }
    }
}
$extSet = $null
if ($Extensions) { $extSet = @{}; foreach ($e in $Extensions) { $x = $e.Trim().ToLowerInvariant(); if (-not $x.StartsWith('.')) { $x = '.' + $x }; $extSet[$x] = $true } }
$exclSet = @{}; foreach ($e in $Exclude) { $exclSet[$e.ToLowerInvariant()] = $true }
$preferRoots = @(); if ($PreferPath) { $preferRoots = @($PreferPath | ForEach-Object { Get-FullPath $_ }) }
$minBytes = [long]$MinSizeKB * 1KB
$cloudMask = 0x400000 -bor 0x40000 -bor 0x1000   # RecallOnDataAccess, RecallOnOpen, Offline

$files = New-Object System.Collections.Generic.List[object]
$seen = @{}
$cloudSkipped = 0; $unreadable = 0
foreach ($root in $roots) {
    Write-Host "Scanning $root ..." -ForegroundColor DarkGray
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $di = New-Object System.IO.DirectoryInfo $dir; $entries = $di.GetFileSystemInfos() } catch { $unreadable++; continue }
        foreach ($en in $entries) {
            $attr = [int]$en.Attributes
            if ($attr -band [int][System.IO.FileAttributes]::ReparsePoint) { continue }
            if ($attr -band [int][System.IO.FileAttributes]::Directory) {
                if (-not $exclSet.ContainsKey($en.Name.ToLowerInvariant())) { $stack.Push($en.FullName) }
                continue
            }
            if ($attr -band $cloudMask) { $cloudSkipped++; continue }
            if ($en.Length -lt $minBytes) { continue }
            if ($extSet -and -not $extSet.ContainsKey($en.Extension.ToLowerInvariant())) { continue }
            $key = $en.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $files.Add([pscustomobject]@{ Path = $en.FullName; Name = $en.Name; Ext = $en.Extension.ToLowerInvariant(); Size = [long]$en.Length
                Created = $en.CreationTime; Modified = $en.LastWriteTime; Root = $root; Hash = $null })
        }
    }
}

# Stage 1-3: size, partial hash, full hash
$sizeGroups = @($files | Group-Object Size | Where-Object { $_.Count -gt 1 })
$groups = New-Object System.Collections.Generic.List[object]
$i = 0
foreach ($sg in $sizeGroups) {
    $i++
    Write-Progress -Activity 'Comparing files' -Status ("{0} of {1} size groups" -f $i, $sizeGroups.Count) -PercentComplete ([int](100 * $i / [Math]::Max(1, $sizeGroups.Count)))
    $size = [long]$sg.Name
    $part = @{}
    foreach ($f in $sg.Group) {
        try { $h = Get-Sha256 $f.Path 65536 } catch { $unreadable++; continue }
        if (-not $part.ContainsKey($h)) { $part[$h] = New-Object System.Collections.Generic.List[object] }
        $part[$h].Add($f)
    }
    foreach ($pl in $part.Values) {
        if ($pl.Count -lt 2) { continue }
        $full = @{}
        foreach ($f in $pl) {
            if ($size -le 65536) { $h = 'P' } else { try { $h = Get-Sha256 $f.Path 0 } catch { $unreadable++; continue } }
            if (-not $full.ContainsKey($h)) { $full[$h] = New-Object System.Collections.Generic.List[object] }
            $full[$h].Add($f)
        }
        foreach ($k in @($full.Keys)) {
            [object[]]$members = $full[$k].ToArray()
            if ($members.Count -lt 2) { continue }
            if ($k -eq 'P') { $hash = Get-Sha256 $members[0].Path 0 } else { $hash = $k }
            foreach ($m in $members) { $m.Hash = $hash }
            $groups.Add($members)
        }
    }
}
Write-Progress -Activity 'Comparing files' -Completed

# Choose the copy to keep
$rows = New-Object System.Collections.Generic.List[object]
$groupInfo = New-Object System.Collections.Generic.List[object]
$gid = 0
foreach ($g in $groups) {
    $gid++
    $cands = @($g)
    if ($preferRoots.Count -gt 0) {
        $pref = @($cands | Where-Object { $p = $_.Path; @($preferRoots | Where-Object { Test-Under $p $_ }).Count -gt 0 })
        if ($pref.Count -gt 0) { $cands = $pref }
    }
    switch ($Keep) {
        'Oldest' { $keeper = $cands | Sort-Object Created, @{ e = { $_.Path.Length } } | Select-Object -First 1 }
        'Newest' { $keeper = $cands | Sort-Object @{ e = { $_.Created }; Descending = $true }, @{ e = { $_.Path.Length } } | Select-Object -First 1 }
        default  { $keeper = $cands | Sort-Object @{ e = { $_.Path.Length } }, Path | Select-Object -First 1 }
    }
    $size = $g[0].Size
    $groupInfo.Add([pscustomobject]@{ Id = $gid; Size = $size; Count = $g.Count; Wasted = $size * ($g.Count - 1); Keeper = $keeper; Members = $g })
    foreach ($m in ($g | Sort-Object @{ e = { if ($_.Path -eq $keeper.Path) { 0 } else { 1 } } }, Path)) {
        $role = 'extra'; if ($m.Path -eq $keeper.Path) { $role = 'KEEP' }
        $rows.Add([pscustomobject]@{ Group = $gid; Role = $role; SizeBytes = $m.Size; Size = (Format-Size $m.Size); Created = $m.Created; Modified = $m.Modified
            Name = $m.Name; Path = $m.Path; Root = $m.Root; KeptCopy = $keeper.Path; SHA256 = $m.Hash })
    }
}
$extras = @($rows | Where-Object { $_.Role -eq 'extra' })
$wasted = [long](($extras | Measure-Object SizeBytes -Sum).Sum)

# ---------------- Report ----------------
$extNote = ''; if ($extSet) { $extNote = ', ' + (($extSet.Keys | Sort-Object) -join ' ') }
$preferNote = ''; if ($preferRoots.Count) { $preferNote = ' (preferring ' + ($preferRoots -join '; ') + ')' }
Write-Host ''
Write-Host '=== Duplicate files ===' -ForegroundColor Cyan
Write-Host ("Folders scanned      : {0}" -f ($roots -join '; '))
Write-Host ("Files compared       : {0} (at least {1} KB{2})" -f $files.Count, $MinSizeKB, $extNote)
Write-Host ("Duplicate groups     : {0}" -f $groupInfo.Count)
Write-Host ("Extra copies         : {0}" -f $extras.Count)
$wc = 'Gray'; if ($wasted -ge 1GB) { $wc = 'Yellow' }
Write-Host ("Space you'd get back : {0}" -f (Format-Size $wasted)) -ForegroundColor $wc
Write-Host ("Kept copy chosen by  : {0}{1}" -f $Keep, $preferNote)
if ($cloudSkipped) { Write-Host ("Cloud-only skipped   : {0}" -f $cloudSkipped) }
if ($unreadable) { Write-Host ("Unreadable / locked  : {0}" -f $unreadable) }

if ($groupInfo.Count -eq 0) { Write-Host ''; Write-Host 'No duplicates found. Nothing to do.' -ForegroundColor Green; return }

Write-Host ''
Write-Host '--- Extra copies by folder ---' -ForegroundColor Cyan
$extras | Group-Object { [System.IO.Path]::GetDirectoryName($_.Path) } | ForEach-Object {
    [pscustomobject]@{ Folder = $_.Name; Copies = $_.Count; Bytes = [long](($_.Group | Measure-Object SizeBytes -Sum).Sum) } } |
    Sort-Object Bytes -Descending | Select-Object -First 15 |
    Format-Table @{ n = 'Space'; e = { Format-Size $_.Bytes }; a = 'Right' }, Copies, Folder -AutoSize | Out-String -Width 220 | Write-Host

Write-Host '--- Extra copies by type ---' -ForegroundColor Cyan
$extras | Group-Object { $e = [System.IO.Path]::GetExtension($_.Name).ToLowerInvariant(); if ($e) { $e } else { '(none)' } } | ForEach-Object {
    [pscustomobject]@{ Type = $_.Name; Copies = $_.Count; Bytes = [long](($_.Group | Measure-Object SizeBytes -Sum).Sum) } } |
    Sort-Object Bytes -Descending | Select-Object -First 10 |
    Format-Table Type, Copies, @{ n = 'Space'; e = { Format-Size $_.Bytes }; a = 'Right' } -AutoSize | Out-String | Write-Host

Write-Host ("--- Biggest duplicate groups (top {0} of {1}) ---" -f [Math]::Min($Top, $groupInfo.Count), $groupInfo.Count) -ForegroundColor Cyan
foreach ($gi in ($groupInfo | Sort-Object Wasted -Descending | Select-Object -First $Top)) {
    Write-Host ("[{0}] {1} copies of {2}, {3} extra" -f $gi.Id, $gi.Count, (Format-Size $gi.Size), (Format-Size $gi.Wasted)) -ForegroundColor White
    foreach ($r in ($rows | Where-Object { $_.Group -eq $gi.Id })) {
        $c = 'DarkGray'; if ($r.Role -eq 'KEEP') { $c = 'Green' }
        Write-Host ("   {0,-5} {1:yyyy-MM-dd}  {2}" -f $r.Role, $r.Created, $r.Path) -ForegroundColor $c
    }
}

# Findings
function Sum-Size($items) { [long](($items | Measure-Object SizeBytes -Sum).Sum) }
$findings = New-Object System.Collections.Generic.List[object]
if ($wasted -ge 5GB) { $findings.Add(@('Risk', ("Extra copies use {0}. Move them to another drive with -MoveTo, check nothing is missing, then empty that folder." -f (Format-Size $wasted)))) }
elseif ($wasted -ge 500MB) { $findings.Add(@('Warn', ("Extra copies use {0}; worth a tidy." -f (Format-Size $wasted)))) }
$copyNamed = @($extras | Where-Object { $_.Name -match ' \(\d+\)\.[^.]+$|[ _-]+Copy( \(\d+\))?\.[^.]+$|^Copy of ' })
if ($copyNamed.Count) { $findings.Add(@('Info', ("{0} extra copies have '(1)' or '- Copy' style names, usually from downloading or pasting twice. These are the safest to clear." -f $copyNamed.Count))) }
$dl = @($extras | Where-Object { $_.Path -match '[\\/]Downloads[\\/]' })
if ($dl.Count) { $findings.Add(@('Info', ("{0} extra copies ({1}) sit in Downloads." -f $dl.Count, (Format-Size (Sum-Size $dl))))) }
$media = @($extras | Where-Object { $_.Name -match '\.(jpe?g|png|heic|gif|mp4|mov|avi|mkv|raw|cr2|nef|arw|dng)$' })
if ($media.Count) { $findings.Add(@('Info', ("{0} extra copies are photos or videos ({1}). If you imported the same card twice, -PreferPath <your photo library> keeps the library copy." -f $media.Count, (Format-Size (Sum-Size $media))))) }
$inst = @($extras | Where-Object { $_.Name -match '\.(iso|exe|msi|zip|7z|rar)$' })
if ($inst.Count) { $findings.Add(@('Info', ("{0} extra copies are installers or archives ({1})." -f $inst.Count, (Format-Size (Sum-Size $inst))))) }
$cross = @($groupInfo | Where-Object { @($_.Members | Select-Object -ExpandProperty Root -Unique).Count -gt 1 })
if ($cross.Count) { $findings.Add(@('Info', ("{0} groups span more than one scanned folder (for example the same file in Documents and Desktop)." -f $cross.Count))) }
if ($cloudSkipped) { $findings.Add(@('Info', ("{0} OneDrive cloud-only files were skipped, so duplicates among them are not counted." -f $cloudSkipped))) }
if ($findings.Count) {
    Write-Host ''
    Write-Host '--- Findings ---' -ForegroundColor Cyan
    $order = @{ Risk = 0; Warn = 1; Info = 2 }; $colors = @{ Risk = 'Red'; Warn = 'Yellow'; Info = 'Gray' }; $n = 0
    foreach ($f in ($findings | Sort-Object { $order[$_[0]] })) {
        $n++
        Write-Host ("{0}. [{1}] {2}" -f $n, $f[0], $f[1]) -ForegroundColor $colors[$f[0]]
    }
}

if ($CsvPath) {
    $rows | Select-Object Group, Role, SizeBytes, Size, Created, Modified, Name, Path, KeptCopy, SHA256 | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Green
}

# ---------------- Act ----------------
if ($PSCmdlet.ParameterSetName -eq 'Preview') {
    Write-Host ''
    Write-Host 'Preview only. Nothing was changed. Use -MoveTo <folder> or -Clean to act on the extra copies.' -ForegroundColor DarkGray
    return
}
function Test-StillSafe($r) {
    if (-not (Test-Path -LiteralPath $r.KeptCopy)) { return 'kept copy is gone' }
    if (-not (Test-Path -LiteralPath $r.Path)) { return 'file is gone' }
    if ((Get-Item -LiteralPath $r.Path).Length -ne $r.SizeBytes) { return 'file changed size' }
    return $null
}
if ($PSCmdlet.ParameterSetName -eq 'Move') {
    if (-not (Confirm-Yes ("Move {0} extra copies ({1}) into {2}? The kept copy in each group stays where it is." -f $extras.Count, (Format-Size $wasted), $MoveTo))) { Write-Host 'Cancelled. Nothing changed.'; return }
    if (-not (Test-Path -LiteralPath $MoveTo)) { New-Item -ItemType Directory -Path $MoveTo -Force | Out-Null }
    if (-not $LogPath) { $LogPath = Join-Path $MoveTo ('Find-DuplicateFiles-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date)) }
    $log = New-Object System.Collections.Generic.List[object]; $ok = 0
    foreach ($r in $extras) {
        $why = Test-StillSafe $r
        if ($why) { $log.Add([pscustomobject]@{ Original = $r.Path; MovedTo = ''; Status = "Skipped: $why"; SizeBytes = $r.SizeBytes; KeptCopy = $r.KeptCopy }); continue }
        $rel = $r.Path.Substring($r.Root.Length).TrimStart('\', '/')
        $leaf = Split-Path $r.Root -Leaf; if (-not $leaf) { $leaf = ($r.Root -replace '[:\\/]', '') }
        $dest = Get-UniquePath (Join-Path (Join-Path $MoveTo $leaf) $rel)
        $dd = [System.IO.Path]::GetDirectoryName($dest)
        if (-not (Test-Path -LiteralPath $dd)) { New-Item -ItemType Directory -Path $dd -Force | Out-Null }
        try {
            Move-Item -LiteralPath $r.Path -Destination $dest
            $log.Add([pscustomobject]@{ Original = $r.Path; MovedTo = $dest; Status = 'Moved'; SizeBytes = $r.SizeBytes; KeptCopy = $r.KeptCopy }); $ok++
        } catch { $log.Add([pscustomobject]@{ Original = $r.Path; MovedTo = ''; Status = "Failed: $($_.Exception.Message)"; SizeBytes = $r.SizeBytes; KeptCopy = $r.KeptCopy }) }
    }
    $log | Export-Csv -LiteralPath $LogPath -NoTypeInformation -Encoding UTF8
    Write-Host ("Moved {0} of {1} extra copies. Log: {2}" -f $ok, $extras.Count, $LogPath) -ForegroundColor Green
    Write-Host ("Undo with: -UndoLog ""{0}""" -f $LogPath) -ForegroundColor DarkGray
    return
}
if ($PSCmdlet.ParameterSetName -eq 'Clean') {
    if ($env:OS -ne 'Windows_NT') { throw '-Clean uses the Windows Recycle Bin and only runs on Windows. Use -MoveTo instead.' }
    if (-not (Confirm-Yes ("Send {0} extra copies ({1}) to the Recycle Bin? The kept copy in each group stays." -f $extras.Count, (Format-Size $wasted)))) { Write-Host 'Cancelled. Nothing changed.'; return }
    Add-Type -AssemblyName Microsoft.VisualBasic
    $ok = 0; $skip = 0
    foreach ($r in $extras) {
        $why = Test-StillSafe $r
        if ($why) { Write-Warning "Skipped ($why): $($r.Path)"; $skip++; continue }
        try { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($r.Path, 'OnlyErrorDialogs', 'SendToRecycleBin'); $ok++ }
        catch { Write-Warning "Failed: $($r.Path) - $($_.Exception.Message)"; $skip++ }
    }
    Write-Host ("Sent {0} file(s) to the Recycle Bin; skipped {1}. Restore them from the Recycle Bin if needed." -f $ok, $skip) -ForegroundColor Green
}
