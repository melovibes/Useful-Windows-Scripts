<#
.SYNOPSIS
    Compare-BackupCopy.ps1 - Checks that a backup copy really matches your
    files: what's missing, out of date, different or damaged in the backup.
    Read-only.

.DESCRIPTION
    A backup drive that "has stuff on it" isn't the same as a backup you can
    restore from. Copies stop halfway, a folder gets skipped, the drive fills
    up, or a file silently goes bad. This script walks your source folders
    and the backup side by side and reports, per folder:

      Missing      in the source but not in the backup (never backed up)
      Outdated     the source copy is newer than the backup copy
      Different    same name but a different size, backup not older
      Damaged      same size and date but the contents don't match
                   (only for files picked for the hash check)
      Unreadable   the backup copy couldn't be opened
      Extra        only in the backup (usually files you deleted or moved;
                   kept by Backup-Folders.ps1 unless you use -Mirror)

    Then it totals how much of your data is safely backed up, lists the
    worst files and ends with plain-English findings and fixes.

    It understands the layout from Backup-Folders.ps1
    (<Backup>\<PC name>\<folder name>). Otherwise it looks for
    <Backup>\<folder name>, and with a single -Source it compares straight
    against <Backup>.

    The hash check reads a random sample of matching files on both sides
    (SHA-256) to catch silent damage. -HashAll checks every matching file
    (slow on big folders or a NAS). OneDrive files that are only in the
    cloud are skipped and counted, so nothing gets downloaded.

    Safety level : READ-ONLY. Changes nothing on either side, copies and
                   deletes nothing, makes no network calls of its own (a
                   NAS path you name is read like any folder) and writes
                   nothing unless you pass -CsvPath.
    Admin        : Not required.

.PARAMETER Backup
    The backup folder or share (required), for example E:\Backups or
    \\nas\backup.

.PARAMETER Source
    Folders that should be in the backup. Default: Desktop, Documents,
    Pictures, Videos and Music.

.PARAMETER HashSample
    How many matching files per folder to verify by hash (default 25;
    0 = none).

.PARAMETER HashAll
    Verify every matching file by hash instead of a sample.

.PARAMETER ToleranceSeconds
    Ignore date differences up to this many seconds (default 2, because
    FAT32 and exFAT drives store times in 2-second steps).

.PARAMETER ExcludeDirs
    Folder names to skip (default matches Backup-Folders.ps1).

.PARAMETER ExcludeFiles
    File patterns to skip (default matches Backup-Folders.ps1).

.PARAMETER Top
    How many problem files to list on screen (default 20; the CSV has all).

.PARAMETER CsvPath
    Save every file that isn't OK (and every hash-checked file) to a CSV.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Compare-BackupCopy.ps1 -Backup E:\Backups

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Compare-BackupCopy.ps1 -Backup \\nas\backup -Source "$env:USERPROFILE\Documents" -HashAll -CsvPath "$env:USERPROFILE\Desktop\backup-compare.csv"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Backup,
    [string[]]$Source,
    [ValidateRange(0, 100000)][int]$HashSample = 25,
    [switch]$HashAll,
    [ValidateRange(0, 86400)][int]$ToleranceSeconds = 2,
    [string[]]$ExcludeDirs = @('node_modules', '.git', '$RECYCLE.BIN', 'System Volume Information'),
    [string[]]$ExcludeFiles = @('desktop.ini', 'Thumbs.db', '~$*', '*.tmp'),
    [ValidateRange(1, 100000)][int]$Top = 20,
    [string]$CsvPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Format-Size([double]$b) {
    if ($b -ge 1TB) { return '{0:N1} TB' -f ($b / 1TB) }
    if ($b -ge 1GB) { return '{0:N1} GB' -f ($b / 1GB) }
    if ($b -ge 1MB) { return '{0:N1} MB' -f ($b / 1MB) }
    if ($b -ge 1KB) { return '{0:N0} KB' -f ($b / 1KB) }
    return "$([int64]$b) B"
}

# Recursively list files under $root as relative path -> info, skipping
# excluded names, junctions/symlinks (e.g. "My Music" inside Documents) and
# folders we can't read.
function Get-FileMap([string]$root, [ref]$errors) {
    $map = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $stack = New-Object System.Collections.Generic.Stack[System.IO.DirectoryInfo]
    $stack.Push((New-Object System.IO.DirectoryInfo $root))
    $rootLen = (New-Object System.IO.DirectoryInfo $root).FullName.TrimEnd('\', '/').Length + 1
    $cloudMask = 0x1000 -bor 0x40000 -bor 0x400000   # Offline, RecallOnOpen, RecallOnDataAccess
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $items = $dir.GetFileSystemInfos() } catch { $errors.Value++; continue }
        foreach ($i in $items) {
            if ($i -is [System.IO.DirectoryInfo]) {
                if ($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                if ($ExcludeDirs -contains $i.Name) { continue }
                $stack.Push($i)
            } else {
                $skip = $false
                foreach ($p in $ExcludeFiles) { if ($i.Name -like $p) { $skip = $true; break } }
                if ($skip) { continue }
                $rel = $i.FullName.Substring($rootLen)
                $map[$rel] = [pscustomobject]@{
                    Path = $i.FullName; Length = $i.Length; Time = $i.LastWriteTimeUtc
                    Cloud = [bool]([int]$i.Attributes -band $cloudMask)
                }
            }
        }
    }
    return $map
}

function Get-Hash([string]$path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        try { return [BitConverter]::ToString($sha.ComputeHash($fs)) } finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

if (-not $Source) {
    $Source = @('Desktop', 'MyDocuments', 'MyPictures', 'MyVideos', 'MyMusic') |
        ForEach-Object { [Environment]::GetFolderPath($_) } | Where-Object { $_ }
}
$Source = @($Source | Where-Object { $_ } | Select-Object -Unique)

if (-not (Test-Path -LiteralPath $Backup -PathType Container)) {
    Write-Host "Backup location not found or not reachable: $Backup" -ForegroundColor Red
    Write-Host 'Plug in the drive or check the share, then run this again.'
    exit 1
}

# Work out where each source folder lives in the backup
$pcRoot = Join-Path $Backup $env:COMPUTERNAME
$layout = 'direct'
if ($env:COMPUTERNAME -and (Test-Path -LiteralPath $pcRoot -PathType Container)) { $layout = 'pc' }
$pairs = foreach ($s in $Source) {
    $leaf = Split-Path $s -Leaf
    $target = $null
    if ($layout -eq 'pc') { $target = Join-Path $pcRoot $leaf }
    elseif (Test-Path -LiteralPath (Join-Path $Backup $leaf) -PathType Container) { $target = Join-Path $Backup $leaf }
    elseif ($Source.Count -eq 1) { $target = $Backup }
    else { $target = Join-Path $Backup $leaf }
    [pscustomobject]@{ Source = $s; Target = $target; Name = $leaf }
}

Write-Host ''
Write-Host "Backup comparison for $env:COMPUTERNAME  ($((Get-Date).ToString('yyyy-MM-dd HH:mm')))" -ForegroundColor White
Write-Host "Backup: $Backup$(if ($layout -eq 'pc') { "  (Backup-Folders layout: $env:COMPUTERNAME\<folder>)" })" -ForegroundColor Gray
$hashMode = if ($HashAll) { 'every matching file' } elseif ($HashSample -gt 0) { "$HashSample random matching files per folder" } else { 'off' }
Write-Host "Hash check: $hashMode" -ForegroundColor Gray
Write-Host ''

$tol = [TimeSpan]::FromSeconds($ToleranceSeconds)
$rows = New-Object System.Collections.Generic.List[object]
$summaries = New-Object System.Collections.Generic.List[object]
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding($sev, $text, $fix) { $findings.Add([pscustomobject]@{ Severity = $sev; Text = $text; Fix = $fix }) }
$rank = @{ Damaged = 0; Unreadable = 1; Missing = 2; Outdated = 3; Different = 4; Extra = 5; Verified = 6 }

foreach ($p in $pairs) {
    if (-not (Test-Path -LiteralPath $p.Source -PathType Container)) {
        Write-Host ("  {0,-12} source folder not found, skipped: {1}" -f $p.Name, $p.Source) -ForegroundColor DarkGray
        continue
    }
    $srcErr = 0; $bakErr = 0
    $src = Get-FileMap $p.Source ([ref]$srcErr)
    $hasBackup = Test-Path -LiteralPath $p.Target -PathType Container
    $bak = if ($hasBackup) { Get-FileMap $p.Target ([ref]$bakErr) } else { New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase) }

    $s = [ordered]@{ Folder = $p.Name; Source = $p.Source; Target = $p.Target; HasBackup = $hasBackup
        SrcFiles = 0; SrcBytes = [int64]0; BakFiles = $bak.Count; BakBytes = [int64]0
        OkBytes = [int64]0; Missing = 0; MissingBytes = [int64]0; Outdated = 0; OutdatedBytes = [int64]0
        Different = 0; Extra = 0; ExtraBytes = [int64]0; Cloud = 0; Hashed = 0; Damaged = 0; Unreadable = 0
        NewestMissing = $null; SrcErr = $srcErr; BakErr = $bakErr }
    foreach ($b in $bak.Values) { $s.BakBytes += $b.Length }
    $matched = New-Object System.Collections.Generic.List[object]

    foreach ($kv in $src.GetEnumerator()) {
        $f = $kv.Value
        if ($f.Cloud) { $s.Cloud++; continue }
        $s.SrcFiles++; $s.SrcBytes += $f.Length
        $status = $null
        if (-not $bak.ContainsKey($kv.Key)) {
            $status = 'Missing'; $s.Missing++; $s.MissingBytes += $f.Length
            if (-not $s.NewestMissing -or $f.Time -gt $s.NewestMissing) { $s.NewestMissing = $f.Time }
        } else {
            $b = $bak[$kv.Key]
            if (($f.Time - $b.Time) -gt $tol) { $status = 'Outdated'; $s.Outdated++; $s.OutdatedBytes += $f.Length }
            elseif ($f.Length -ne $b.Length) { $status = 'Different'; $s.Different++ }
            else { $s.OkBytes += $f.Length; $matched.Add([pscustomobject]@{ Rel = $kv.Key; S = $f; B = $b }) }
        }
        if ($status) {
            $rows.Add([pscustomobject]@{ Folder = $p.Name; Status = $status; File = $kv.Key; Size = $f.Length
                SourceModified = $f.Time.ToLocalTime(); BackupModified = $(if ($bak.ContainsKey($kv.Key)) { $bak[$kv.Key].Time.ToLocalTime() } else { $null }) })
        }
    }
    foreach ($kv in $bak.GetEnumerator()) {
        if (-not $src.ContainsKey($kv.Key)) {
            $s.Extra++; $s.ExtraBytes += $kv.Value.Length
            $rows.Add([pscustomobject]@{ Folder = $p.Name; Status = 'Extra'; File = $kv.Key; Size = $kv.Value.Length
                SourceModified = $null; BackupModified = $kv.Value.Time.ToLocalTime() })
        }
    }

    # Hash check
    $toHash = if ($HashAll) { $matched } elseif ($HashSample -gt 0 -and $matched.Count -gt 0) { $matched | Get-Random -Count ([Math]::Min($HashSample, $matched.Count)) } else { @() }
    foreach ($m in @($toHash)) {
        $s.Hashed++
        $st = 'Verified'
        try { $hs = Get-Hash $m.S.Path } catch { $s.Hashed--; continue }   # source busy/locked: not the backup's fault
        try { $hb = Get-Hash $m.B.Path } catch { $hb = $null }
        if ($null -eq $hb) { $st = 'Unreadable'; $s.Unreadable++; $s.OkBytes -= $m.S.Length }
        elseif ($hs -ne $hb) { $st = 'Damaged'; $s.Damaged++; $s.OkBytes -= $m.S.Length }
        $rows.Add([pscustomobject]@{ Folder = $p.Name; Status = $st; File = $m.Rel; Size = $m.S.Length
            SourceModified = $m.S.Time.ToLocalTime(); BackupModified = $m.B.Time.ToLocalTime() })
    }
    $summaries.Add([pscustomobject]$s)
}

if ($summaries.Count -eq 0) {
    Write-Host 'None of the source folders exist on this PC. Use -Source to name the folders you back up.' -ForegroundColor Yellow
    exit 1
}

# Per-folder table
Write-Host 'Per folder' -ForegroundColor Cyan
$summaries | ForEach-Object {
    $pct = if ($_.SrcBytes -gt 0) { [Math]::Round(100 * $_.OkBytes / $_.SrcBytes, 1) } else { 100 }
    [pscustomobject]@{
        Folder = $_.Folder
        'In backup' = if ($_.HasBackup) { "$pct%" } else { 'NOT FOUND' }
        Source = "$($_.SrcFiles) / $(Format-Size $_.SrcBytes)"
        Missing = if ($_.Missing) { "$($_.Missing) / $(Format-Size $_.MissingBytes)" } else { '0' }
        Outdated = if ($_.Outdated) { "$($_.Outdated) / $(Format-Size $_.OutdatedBytes)" } else { '0' }
        Different = $_.Different
        Extra = $_.Extra
        Hashed = if ($_.Hashed) { "$($_.Hashed) ($($_.Damaged + $_.Unreadable) bad)" } else { '-' }
    }
} | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

$tot = [ordered]@{ Src = [int64]0; Ok = [int64]0; Missing = 0; MissingBytes = [int64]0; Outdated = 0; Different = 0; Extra = 0; ExtraBytes = [int64]0; Cloud = 0; Damaged = 0; Unreadable = 0; Hashed = 0; Err = 0 }
foreach ($s in $summaries) {
    $tot.Src += $s.SrcBytes; $tot.Ok += $s.OkBytes; $tot.Missing += $s.Missing; $tot.MissingBytes += $s.MissingBytes
    $tot.Outdated += $s.Outdated; $tot.Different += $s.Different; $tot.Extra += $s.Extra; $tot.ExtraBytes += $s.ExtraBytes
    $tot.Cloud += $s.Cloud; $tot.Damaged += $s.Damaged; $tot.Unreadable += $s.Unreadable; $tot.Hashed += $s.Hashed
    $tot.Err += $s.SrcErr + $s.BakErr
}
$pctAll = if ($tot.Src -gt 0) { [Math]::Round(100 * $tot.Ok / $tot.Src, 1) } else { 100 }
$col = if ($pctAll -ge 99) { 'Green' } elseif ($pctAll -ge 90) { 'Yellow' } else { 'Red' }
Write-Host ("Backed up and current: {0}% ({1} of {2})" -f $pctAll, (Format-Size $tot.Ok), (Format-Size $tot.Src)) -ForegroundColor $col
Write-Host ''

# Worst files
$problems = @($rows | Where-Object { $_.Status -ne 'Verified' -and $_.Status -ne 'Extra' } |
    Sort-Object @{ e = { $rank[$_.Status] } }, @{ e = { $_.Size }; Descending = $true })
if ($problems.Count) {
    Write-Host "Problem files (worst first, top $Top of $($problems.Count))" -ForegroundColor Cyan
    $problems | Select-Object -First $Top | ForEach-Object {
        [pscustomobject]@{ Status = $_.Status; Size = Format-Size $_.Size; Folder = $_.Folder; File = $_.File
            'Source date' = if ($_.SourceModified) { $_.SourceModified.ToString('yyyy-MM-dd') } else { '' }
            'Backup date' = if ($_.BackupModified) { $_.BackupModified.ToString('yyyy-MM-dd') } else { '' } }
    } | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
}

# Findings
foreach ($s in $summaries) {
    if (-not $s.HasBackup) {
        Add-Finding 'High' "$($s.Folder) isn't in the backup at all (looked for $($s.Target))." "Add it to your backup, for example Backup-Folders.ps1 -Destination $Backup -Run, or pass -Source if it's stored under another name."
    }
}
if ($tot.Damaged) { Add-Finding 'High' "$($tot.Damaged) backup file(s) have the same size and date as the original but different contents." 'The backup drive may be failing. Check it (05_Backup\Test-BackupHealth.ps1, 02_Performance\Get-DiskHealth.ps1 or chkdsk), then copy those files again or move the backup to a healthy drive.' }
if ($tot.Unreadable) { Add-Finding 'High' "$($tot.Unreadable) backup file(s) couldn't be read." 'Check the drive or share for errors and permissions, then copy those files again.' }
$withBackup = @($summaries | Where-Object { $_.HasBackup })
$missInBacked = ($withBackup | Measure-Object Missing -Sum).Sum
if ($missInBacked) {
    $newest = ($withBackup | Where-Object { $_.NewestMissing } | Sort-Object NewestMissing -Descending | Select-Object -First 1).NewestMissing
    $sev = if ($tot.Src -gt 0 -and ($tot.MissingBytes / $tot.Src) -gt 0.05) { 'High' } else { 'Medium' }
    $since = if ($newest) { " The newest one was changed $($newest.ToLocalTime().ToString('yyyy-MM-dd'))." } else { '' }
    Add-Finding $sev "$missInBacked file(s) ($(Format-Size $tot.MissingBytes)) have never been backed up.$since" 'Run your backup again. If the same files stay missing, check the backup log for files it skipped (in use, too long a path, or no permission).'
}
if ($tot.Outdated) { Add-Finding 'Medium' "$($tot.Outdated) file(s) changed since they were last backed up." 'Run your backup again, and schedule it (Task Scheduler) so it runs without you remembering.' }
if ($tot.Different) { Add-Finding 'Low' "$($tot.Different) file(s) differ in size but the backup copy isn't older." 'Usually a copy that was interrupted or a file edited on the backup side. Open one to check, then rerun the backup.' }
if ($tot.Extra) { Add-Finding 'Info' "$($tot.Extra) file(s) ($(Format-Size $tot.ExtraBytes)) are only in the backup." 'Normally files you deleted or moved. They are your only copy now; keep them unless you are sure you do not need them.' }
if ($tot.Cloud) { Add-Finding 'Info' "$($tot.Cloud) OneDrive file(s) are only in the cloud and were skipped." 'They are not on this PC, so a local backup cannot copy them. Choose "Always keep on this device" for folders you want in the backup.' }
if ($tot.Err) { Add-Finding 'Low' "$($tot.Err) folder(s) couldn't be opened and were skipped." 'Run from an account that can read them, or check the share permissions.' }
if (-not $HashAll -and $HashSample -gt 0 -and $tot.Hashed -gt 0 -and -not ($tot.Damaged + $tot.Unreadable)) {
    Add-Finding 'Info' "$($tot.Hashed) sampled file(s) matched byte for byte." 'Run with -HashAll now and then for a full check (slow on large folders).'
}

Write-Host 'Findings' -ForegroundColor Cyan
if ($findings.Count -eq 0) {
    Write-Host '  Backup matches your files. Nothing to fix.' -ForegroundColor Green
} else {
    $order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
    $n = 0
    foreach ($f in ($findings | Sort-Object @{ e = { $order[$_.Severity] } })) {
        $n++
        $c = switch ($f.Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'DarkYellow' } default { 'Gray' } }
        Write-Host ("  {0}. [{1}] {2}" -f $n, $f.Severity, $f.Text) -ForegroundColor $c
        Write-Host ("     Fix: {0}" -f $f.Fix)
    }
}

if ($CsvPath) {
    $rows | Sort-Object @{ e = { $rank[$_.Status] } }, Folder, File |
        Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host "Saved $($rows.Count) rows to $CsvPath" -ForegroundColor Gray
}
