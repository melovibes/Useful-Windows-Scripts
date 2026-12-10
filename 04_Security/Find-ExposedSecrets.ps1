<#
.SYNOPSIS
    Find-ExposedSecrets.ps1 - Finds passwords, API keys, private keys and
    other secrets left lying around in your own folders (Desktop, Documents,
    Downloads, Pictures, OneDrive and more) so you can move them into a
    password manager or delete them. Never prints the secrets. Read-only.

.DESCRIPTION
    Over the years most PCs collect a "passwords.txt" on the Desktop, a
    browser password export in Downloads, an old SSH key without a
    passphrase, a .env file with a live API key or a recovery-codes PDF
    synced to OneDrive. Anyone (or any malware) that gets at those files
    gets your accounts. This script looks through your own folders for them
    and says what to do with each one.

    Checks:
      File names       Files named like passwords, logins, credentials,
                       secrets, API keys or tokens; recovery codes, 2FA/MFA
                       backup codes and BitLocker recovery keys; seed
                       phrases and wallet backups; password manager
                       Emergency Kits and exports (.1pif, .1pux)
      Password exports Browser and password manager CSV exports (Chrome,
                       Edge, Firefox, Bitwarden, LastPass, 1Password,
                       KeePass and similar, found by their column headers),
                       unencrypted Bitwarden JSON exports and AWS access key
                       CSV downloads. Only the number of rows is shown.
      Config files     .env files, .npmrc, .pypirc, .git-credentials,
                       .netrc/_netrc, tokens inside .git\config remote URLs,
                       AWS credentials, Azure CLI token files and service
                       principal JSON, Google Cloud service-account and
                       application-default JSON, kube config, Docker
                       config.json, FileZilla saved passwords
      Private keys     SSH private keys (says whether they have a
                       passphrase: OpenSSH "none" cipher or PEM without
                       ENCRYPTED), PEM/.key files, PuTTY .ppk ("Encryption:
                       none"), PGP private key blocks, .pfx/.p12 files
      Other files      .rdp files with a saved password, KeePass .kdbx
                       databases in synced, shared or public places (just
                       for your information) and a KeePass key file kept
                       next to its database, unattend.xml / sysprep files
                       with passwords
      Shell history    PowerShell's ConsoleHost_history.txt (and other
                       PSReadLine history files) and bash history: commands
                       with -Password/-Token/-ApiKey values, ConvertTo-
                       SecureString -AsPlainText, cmdkey /pass, net user,
                       credentials in URLs and bearer tokens
      Token patterns   In small text files: AWS access keys (AKIA/ASIA) and
                       secret keys, GitHub (ghp_, gho_, github_pat_), Slack
                       (xox*, webhooks), Stripe live keys (sk_live_,
                       rk_live_), Google API keys (AIza), npm, OpenAI and
                       Anthropic keys, Azure storage account keys, private
                       key blocks and generic password= / api_key= lines
      Extra risk       Raised one level when the file is in a OneDrive,
                       Dropbox, Google Drive, iCloud or Nextcloud folder, a
                       shared (SMB) folder, the Public user folder, or can
                       be read by Everyone / Users / Authenticated Users

    Ends with Findings: what was found in plain English and what to do
    (move it into your password manager, rotate the key, then delete the
    file yourself with the Recycle Bin).

    It never prints or exports a secret: only the path, the kind of match,
    line numbers and a masked hint (the first 4 characters and ****, or
    just **** for short values). Cloud-only OneDrive/Dropbox files are
    checked by name only and never opened, so nothing is downloaded.
    Symbolic links and junctions, files over -MaxFileMB and binary files are
    not opened. Browser-saved passwords and the Windows Credential Manager
    are not covered (they are encrypted by Windows); certificate stores are
    left to Find-RiskyCertificates.ps1 and OpenSSH Server keys to
    Find-RemoteAccess.ps1.

    Safety level : READ-ONLY. Only lists folders and reads small files.
                   Moves, changes and deletes nothing, makes no network
                   calls and never prints or exports secret values. Writes
                   a file only if you pass -CsvPath (masked hints only).
    Admin        : Not needed. It only looks at your own folders (and
                   C:\Windows\Panther / Sysprep unattend files if readable).

.PARAMETER Path
    Extra folders to search (all subfolders), for example a USB drive, a
    project folder or a NAS share you have mapped.

.PARAMETER Deep
    Search every folder under your user profile, not just the usual ones.
    AppData\Local and AppData\LocalLow (browser and app caches) are still
    skipped; AppData\Roaming is included. Slower.

.PARAMETER MaxFileMB
    Largest file whose contents are read (default 2 MB, 1-100). Bigger
    files are still checked by name. Shell history files are always read
    up to 20 MB.

.PARAMETER All
    Also list the Info items (keys with a passphrase in .ssh, KeePass
    databases in normal places and similar), not just the ones worth a
    look.

.PARAMETER CsvPath
    Export everything found (level, kind, path, line numbers, masked hint,
    where it is and what to do) plus the findings to this CSV file. Secret
    values are never written.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-ExposedSecrets.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-ExposedSecrets.ps1 -Deep -All

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-ExposedSecrets.ps1 -Path 'D:\Projects','E:\' -MaxFileMB 5

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Find-ExposedSecrets.ps1 -CsvPath "$env:USERPROFILE\Desktop\secrets-report.csv"
#>
[CmdletBinding()]
param(
    [string[]]$Path,
    [switch]$Deep,
    [ValidateRange(1, 100)]
    [int]$MaxFileMB = 2,
    [switch]$All,
    [string]$CsvPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

function Write-Section { param([string]$Title) Write-Host ''; Write-Host "== $Title ==" -ForegroundColor Yellow }

function Join-Parts {
    param([string]$Base, [string[]]$Parts)
    $p = $Base
    foreach ($x in $Parts) { if ($p) { $p = Join-Path $p $x } }
    return $p
}

function Get-Mask {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $v = $Value.Trim()
    if ($v.Length -eq 0) { return '' }
    if ($v.Length -ge 12) { return ($v.Substring(0, 4) + '****') }
    return '****'
}

function Test-Under {
    param([string]$Child, [string]$Parent)
    if (-not $Child -or -not $Parent) { return $false }
    $c = $Child.TrimEnd('\', '/')
    $p = $Parent.TrimEnd('\', '/')
    if ($c.Equals($p, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return ($c.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase) -or $c.StartsWith($p + '/', [StringComparison]::OrdinalIgnoreCase))
}

# ---------- Where to look ----------
$userProfile = "$env:USERPROFILE"
if (-not $userProfile) { $userProfile = [Environment]::GetFolderPath('UserProfile') }
$appData = "$env:APPDATA"
if (-not $appData) { $appData = Join-Parts $userProfile @('AppData', 'Roaming') }
$localAppData = "$env:LOCALAPPDATA"
if (-not $localAppData) { $localAppData = Join-Parts $userProfile @('AppData', 'Local') }
$publicDir = "$env:PUBLIC"

function Get-ShellFolder {
    param([string]$ValueName, [string]$Fallback)
    try {
        $v = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name $ValueName -ErrorAction Stop).$ValueName
        if ($v) {
            $v = [Environment]::ExpandEnvironmentVariables([string]$v)
            if ($v -notmatch '%' -and (Test-Path -LiteralPath $v -PathType Container)) { return $v }
        }
    } catch { }
    return (Join-Path $userProfile $Fallback)
}

# Synced folders: OneDrive, Dropbox, Google Drive (mirror), iCloud, Nextcloud
$syncRoots = New-Object System.Collections.Generic.List[object]
function Add-SyncRoot {
    param([string]$Name, [string]$Dir)
    if (-not $Dir) { return }
    $Dir = $Dir.TrimEnd('\', '/')
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    foreach ($s in $syncRoots) { if ($s.Path.Equals($Dir, [StringComparison]::OrdinalIgnoreCase)) { return } }
    $syncRoots.Add([pscustomobject]@{ Name = $Name; Path = $Dir })
}
foreach ($v in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) { Add-SyncRoot 'OneDrive' $v }
try {
    foreach ($k in @(Get-ChildItem -Path 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction Stop)) {
        $uf = (Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue)
        if ($uf -and $uf.PSObject.Properties['UserFolder']) { Add-SyncRoot 'OneDrive' ([string]$uf.UserFolder) }
    }
} catch { }
foreach ($ij in @((Join-Parts $localAppData @('Dropbox', 'info.json')), (Join-Parts $appData @('Dropbox', 'info.json')))) {
    try {
        if (Test-Path -LiteralPath $ij -PathType Leaf) {
            $j = Get-Content -LiteralPath $ij -Raw -ErrorAction Stop | ConvertFrom-Json
            foreach ($acct in $j.PSObject.Properties) { if ($acct.Value -and $acct.Value.PSObject.Properties['path']) { Add-SyncRoot 'Dropbox' ([string]$acct.Value.path) } }
        }
    } catch { }
}
foreach ($pair in @(@('Dropbox', 'Dropbox'), @('Google Drive', 'My Drive'), @('Google Drive', 'Google Drive'), @('iCloud', 'iCloudDrive'), @('Nextcloud', 'Nextcloud'))) {
    Add-SyncRoot $pair[0] (Join-Path $userProfile $pair[1])
}
$syncNameRx = '(?i)[\\/](OneDrive( - [^\\/]+)?|Dropbox( \([^\\/]+\))?|Google Drive|My Drive|iCloudDrive|iCloud Drive|Nextcloud)([\\/]|$)'

function Get-SyncName {
    param([string]$File)
    foreach ($s in $syncRoots) { if (Test-Under $File $s.Path) { return $s.Name } }
    if ($File -match $syncNameRx) {
        $n = $Matches[1]
        if ($n -match '^OneDrive') { return 'OneDrive' }
        if ($n -match '^Dropbox') { return 'Dropbox' }
        if ($n -match 'Drive$' -and $n -notmatch 'iCloud') { return 'Google Drive' }
        return ($n -replace ' Drive$|Drive$', '')
    }
    return $null
}

# Shared (SMB) folders on this PC; hidden admin shares (ending in $) are skipped
$shares = @()
try {
    $shares = @(Get-CimInstance -ClassName Win32_Share -ErrorAction Stop | Where-Object { ([int64]$_.Type -eq 0) -and ($_.Name -notmatch '\$$') -and $_.Path } |
        ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Path = [string]$_.Path } })
} catch { $shares = @() }

# Roots to walk
$roots = New-Object System.Collections.Generic.List[object]
function Add-Root {
    param([string]$Label, [string]$Dir, [int]$Depth = 64)
    if (-not $Dir) { return }
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    $roots.Add([pscustomobject]@{ Label = $Label; Path = $Dir; Depth = $Depth })
}

$desktop = Get-ShellFolder 'Desktop' 'Desktop'
$documents = Get-ShellFolder 'Personal' 'Documents'
$downloads = Get-ShellFolder '{374DE290-123F-4565-9164-39C4925E467B}' 'Downloads'
$pictures = Get-ShellFolder 'My Pictures' 'Pictures'

if ($Deep) {
    Add-Root 'User profile (all folders)' $userProfile
} else {
    Add-Root 'Desktop' $desktop
    Add-Root 'Documents' $documents
    Add-Root 'Downloads' $downloads
    Add-Root 'Pictures' $pictures
    Add-Root 'User profile (top level)' $userProfile 0
    foreach ($d in @('.ssh', '.aws', '.azure', '.kube', '.docker', '.cargo', '.gnupg')) { Add-Root ('~\' + $d) (Join-Path $userProfile $d) 2 }
    Add-Root '~\.config\gcloud' (Join-Parts $userProfile @('.config', 'gcloud')) 2
}
foreach ($s in $syncRoots) { Add-Root ($s.Name + ' folder') $s.Path }
Add-Root 'gcloud settings' (Join-Path $appData 'gcloud') 2
Add-Root 'PowerShell history' (Join-Parts $appData @('Microsoft', 'Windows', 'PowerShell', 'PSReadLine')) 0
Add-Root 'FileZilla settings' (Join-Path $appData 'FileZilla') 0
if ($publicDir) { foreach ($d in @('Desktop', 'Documents', 'Downloads')) { Add-Root ('Public ' + $d) (Join-Path $publicDir $d) } }
if ($env:SystemRoot) {
    Add-Root 'Windows setup files' (Join-Path $env:SystemRoot 'Panther') 1
    Add-Root 'Windows setup files' (Join-Parts $env:SystemRoot @('System32', 'Sysprep')) 1
}
$badPaths = @()
foreach ($p in @($Path)) {
    if (-not $p) { continue }
    if (Test-Path -LiteralPath $p -PathType Container) { Add-Root '-Path folder' ((Resolve-Path -LiteralPath $p).ProviderPath) }
    else { $badPaths += $p }
}

# Folders never walked into (caches, packages, recycle bin)
$skipDirNames = @('node_modules', '__pycache__', 'site-packages', '.venv', 'venv', '.tox', 'bower_components', '.terraform', '.gradle', '.m2', '.nuget',
    '$RECYCLE.BIN', 'System Volume Information', 'registry', '.vs', '.idea')
$skipUnderProfile = @((Join-Parts $userProfile @('AppData', 'Local')), (Join-Parts $userProfile @('AppData', 'LocalLow')), $localAppData)

# File types
$docExt = @('.txt', '.md', '.rtf', '.doc', '.docx', '.odt', '.xls', '.xlsx', '.ods', '.csv', '.pdf', '.one', '.pages', '.numbers', '.json', '.xml', '.kdbx', '')
$imageExt = @('.png', '.jpg', '.jpeg', '.heic', '.gif', '.bmp', '.webp', '.tif', '.tiff')
$textExt = @('.txt', '.md', '.csv', '.tsv', '.env', '.json', '.xml', '.yml', '.yaml', '.ini', '.cfg', '.conf', '.config', '.properties', '.toml', '.ps1', '.psm1', '.psd1',
    '.bat', '.cmd', '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.rb', '.php', '.go', '.java', '.cs', '.tf', '.tfvars', '.sql', '.reg', '.rdp',
    '.pem', '.key', '.ppk', '.asc', '.npmrc', '.pypirc', '.netrc', '.log', '.inf', '.ovpn', '.htpasswd', '.1pif', '.kubeconfig', '')
$configExt = @('.txt', '.env', '.ini', '.cfg', '.conf', '.config', '.properties', '.json', '.yml', '.yaml', '.xml', '.toml', '.tfvars', '.npmrc', '.pypirc', '')

# ---------- Patterns ----------
$tokenPatterns = @(
    @{ Kind = 'AWS access key ID'; Rx = '(?<![A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])'; Level = 'Medium'; Cat = 'Token' }
    @{ Kind = 'AWS secret access key'; Rx = '(?i)aws_?secret_?(?:access_?)?key["'']?\s*[:=]\s*["'']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'GitHub token'; Rx = '(?<![A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'Slack token'; Rx = '(?<![A-Za-z0-9])(xox[abposre]-[A-Za-z0-9-]{10,})'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'Slack webhook URL'; Rx = '(https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})'; Level = 'Medium'; Cat = 'Token' }
    @{ Kind = 'Stripe live key'; Rx = '(?<![A-Za-z0-9])((?:sk|rk)_live_[0-9A-Za-z]{16,})'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'Google API key'; Rx = '(?<![A-Za-z0-9])(AIza[0-9A-Za-z_\-]{35})'; Level = 'Medium'; Cat = 'Token' }
    @{ Kind = 'npm token'; Rx = '(?<![A-Za-z0-9])(npm_[A-Za-z0-9]{36})'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'OpenAI / Anthropic API key'; Rx = '(?<![A-Za-z0-9])(sk-(?:proj-|ant-|svcacct-)[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{48})'; Level = 'High'; Cat = 'Token' }
    @{ Kind = 'Azure storage account key'; Rx = '(?i)AccountKey=([A-Za-z0-9+/]{60,}={0,2})'; Level = 'High'; Cat = 'Token' }
)
$genericRx = '(?i)(\$?)(?<![A-Za-z0-9])((?:[A-Za-z0-9]+[_.-])*(?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token))["'']?\s*[:=]\s*(["'']?)([^\s"''<>;,#&]{4,})'
$xmlGenericRx = '(?i)<(password|pass|pwd|secret|apikey|api_key|token)>([^<\s][^<]{3,})</'
$placeholderRx = '(?i)^(null|none|nil|true|false|undefined|string|str|password|passwd|secret|token|changeme|change_me|xxx+|\*+|\.+|example|sample|test|dummy|placeholder|redacted|hidden|todo|tbd|required|optional|your[_-].*|my[_-]?password|\?+|0+|1234)$'
$historyPatterns = @(
    @{ What = 'ConvertTo-SecureString -AsPlainText'; Rx = '(?i)ConvertTo-SecureString\s+(?:-String\s+)?["'']([^"'']{1,})["''][^\r\n]*-AsPlainText' }
    @{ What = 'ConvertTo-SecureString -AsPlainText'; Rx = '(?i)["'']([^"'']{1,})["'']\s*\|\s*ConvertTo-SecureString[^\r\n]*-AsPlainText' }
    @{ What = 'password / token parameter'; Rx = '(?i)\s-(?:Password|Passwd|Pwd|Pass|Secret|ClientSecret|Token|AccessToken|ApiKey|PAT|PersonalAccessToken|NuGetApiKey|Key)\s+["'']?([^\s"''$(][^\s"'']{3,})' }
    @{ What = 'cmdkey /pass'; Rx = '(?i)cmdkey[^\r\n]*/pass:("[^"]+"|\S+)' }
    @{ What = 'net user with a password'; Rx = '(?i)\bnet\s+user\s+\S+\s+(?!/)([^\s*/][^\s]*)' }
    @{ What = 'credentials in a URL'; Rx = '(?i)[a-z][a-z0-9+.-]*://[^:/@\s"'']+:([^@\s"''/]{3,})@' }
    @{ What = 'bearer token'; Rx = '(?i)\b(?:Authorization|Bearer)\b["'']?\s*[:=]?\s*["'']?(?:Bearer\s+)?([A-Za-z0-9._\-]{20,})' }
    @{ What = 'curl -u user:password'; Rx = '(?i)\bcurl\b[^\r\n]*\s-u\s+["'']?[^:\s"'']+:([^\s"'']{3,})' }
)

# ---------- Results ----------
$items = New-Object System.Collections.Generic.List[object]
$itemIndex = @{}
$levelRank = @{ 'Info' = 0; 'Low' = 1; 'Medium' = 2; 'High' = 3 }
$rankLevel = @('Info', 'Low', 'Medium', 'High')
$stats = @{ Dirs = 0; Files = 0; Read = 0; CloudOnly = 0; TooBig = 0; Binary = 0; Links = 0; Denied = 0 }

function Add-Item {
    param([string]$Level, [string]$Kind, [string]$Category, [string]$File, [int]$Line = 0, [string]$Hint = '', [string]$Detail = '', [switch]$NoBump)
    $key = $File + '|' + $Kind
    if ($itemIndex.ContainsKey($key)) {
        $it = $itemIndex[$key]
        $it.Count++
        if ($Line -gt 0 -and $it.Lines.Count -lt 10 -and -not $it.Lines.Contains($Line)) { $it.Lines.Add($Line) }
        if (-not $it.Hint -and $Hint) { $it.Hint = $Hint }
        if ($Detail -and $it.Detail -notmatch [regex]::Escape($Detail)) { $it.Detail = ($it.Detail + '; ' + $Detail).TrimStart('; ') }
        if ($levelRank[$Level] -gt $levelRank[$it.Level]) { $it.Level = $Level }
        return
    }
    $lines = New-Object System.Collections.Generic.List[int]
    if ($Line -gt 0) { $lines.Add($Line) }
    $it = [pscustomobject]@{ Level = $Level; Kind = $Kind; Category = $Category; Path = $File; Lines = $lines; Count = 1; Hint = $Hint; Detail = $Detail
        Where = ''; NoBump = [bool]$NoBump; Synced = $null; Shared = $null; Public = $false; BroadAccess = $false }
    $items.Add($it)
    $itemIndex[$key] = $it
}

# ---------- Helpers for content ----------
function Read-TextFile {
    param([string]$File)
    try { $bytes = [System.IO.File]::ReadAllBytes($File) } catch { $script:stats.Denied++; return $null }
    $n = $bytes.Length
    if ($n -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { return [System.Text.Encoding]::Unicode.GetString($bytes, 2, $n - 2) }
    if ($n -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { return [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $n - 2) }
    $start = 0
    if ($n -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
    $probe = [Math]::Min($n, 8192)
    for ($i = $start; $i -lt $probe; $i++) { if ($bytes[$i] -eq 0) { $script:stats.Binary++; return $null } }
    return [System.Text.Encoding]::UTF8.GetString($bytes, $start, $n - $start)
}

function Get-LineNumber {
    param([string]$Text, [int]$Index)
    if ($Index -le 0) { return 1 }
    $count = 1
    $pos = $Text.IndexOf("`n")
    while ($pos -ge 0 -and $pos -lt $Index) { $count++; $pos = $Text.IndexOf("`n", $pos + 1) }
    return $count
}

function Test-OpenSshEncrypted {
    param([string]$Body)
    # Returns $true (has passphrase), $false (cipher "none") or $null (could not tell)
    try {
        $b64 = ($Body -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^-----' -and $_ -notmatch ':' }) -join ''
        $bytes = [Convert]::FromBase64String($b64)
        $magic = [System.Text.Encoding]::ASCII.GetString($bytes, 0, 15)
        if ($magic -ne "openssh-key-v1`0") { return $null }
        $len = ([int]$bytes[15] -shl 24) + ([int]$bytes[16] -shl 16) + ([int]$bytes[17] -shl 8) + [int]$bytes[18]
        if ($len -le 0 -or $len -gt 64) { return $null }
        $cipher = [System.Text.Encoding]::ASCII.GetString($bytes, 19, $len)
        return ($cipher -ne 'none')
    } catch { return $null }
}

$expectedDirs = @(@('.ssh', '.aws', '.azure', '.kube', '.docker', '.cargo', '.gnupg') | ForEach-Object { Join-Path $userProfile $_ })
$expectedDirs += (Join-Path $appData 'gcloud')
$expectedDirs += (Join-Parts $userProfile @('.config', 'gcloud'))
function Test-ExpectedPlace {
    param([string]$File)
    foreach ($d in $expectedDirs) { if (Test-Under $File $d) { return $true } }
    return $false
}

function Find-PrivateKeys {
    param([string]$File, [string]$Text, [bool]$Expected)
    $found = $false
    foreach ($m in [regex]::Matches($Text, '(?s)-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----(.*?)(?:-----END [^-]+-----|$)')) {
        $found = $true
        $type = $m.Groups[1].Value
        $body = $m.Groups[2].Value
        $line = Get-LineNumber $Text $m.Index
        $enc = $null
        if ($type -eq 'OPENSSH PRIVATE KEY') { $enc = Test-OpenSshEncrypted $body }
        elseif ($type -eq 'ENCRYPTED PRIVATE KEY' -or $body -match 'Proc-Type:\s*4,ENCRYPTED') { $enc = $true }
        elseif ($type -match 'PGP') { $enc = $null }
        else { $enc = $false }
        $label = 'Private key'
        if ($type -match 'OPENSSH') { $label = 'SSH private key' } elseif ($type -match 'PGP') { $label = 'PGP private key' }
        if ($enc -eq $false) {
            $lvl = 'High'; if ($Expected) { $lvl = 'Low' }
            Add-Item $lvl ($label + ' without a passphrase') 'PrivateKey' $File $line '' 'not encrypted (no passphrase)'
        } elseif ($enc -eq $true) {
            $lvl = 'Low'; if ($Expected) { $lvl = 'Info' }
            Add-Item $lvl ($label + ' (passphrase protected)') 'PrivateKeyProtected' $File $line '' 'encrypted with a passphrase'
        } else {
            $lvl = 'Medium'; if ($Expected) { $lvl = 'Low' }
            Add-Item $lvl $label 'PrivateKey' $File $line '' 'could not tell whether it has a passphrase'
        }
    }
    return $found
}

function Find-Tokens {
    param([string]$File, [string]$Text, [bool]$Expected)
    $hit = $false
    foreach ($tp in $tokenPatterns) {
        foreach ($m in [regex]::Matches($Text, $tp.Rx)) {
            $hit = $true
            $lvl = $tp.Level
            if ($Expected -and $lvl -eq 'High') { $lvl = 'Medium' }
            Add-Item $lvl $tp.Kind $tp.Cat $File (Get-LineNumber $Text $m.Index) (Get-Mask $m.Groups[1].Value)
        }
    }
    return $hit
}

function Find-Generic {
    param([string]$File, [string]$Text, [string]$Ext, [string]$KindName = 'Password or key in plain text', [string]$Level = '')
    if (-not $Level) { $Level = 'Low'; if ($configExt -contains $Ext) { $Level = 'Medium' } }
    $n = 0
    foreach ($m in [regex]::Matches($Text, $genericRx)) {
        $dollar = $m.Groups[1].Value
        $quote = $m.Groups[3].Value
        $val = $m.Groups[4].Value
        if ($dollar -eq '$' -and -not $quote) { continue }
        if ($val -match '^[\$%{\[(<`@]' -or $val -match '\(|\$\{|\{\{' -or $val -match $placeholderRx) { continue }
        $isToken = $false
        foreach ($tp in $tokenPatterns) { if ($val -match $tp.Rx -or $m.Value -match $tp.Rx) { $isToken = $true; break } }
        if ($isToken) { continue }
        Add-Item $Level $KindName 'Generic' $File (Get-LineNumber $Text $m.Index) (Get-Mask $val) ("'" + $m.Groups[2].Value.ToLower() + "=' value")
        $n++
    }
    foreach ($m in [regex]::Matches($Text, $xmlGenericRx)) {
        $val = $m.Groups[2].Value
        if ($val -match '^[\$%{\[(]' -or $val -match $placeholderRx) { continue }
        Add-Item $Level $KindName 'Generic' $File (Get-LineNumber $Text $m.Index) (Get-Mask $val) ('<' + $m.Groups[1].Value.ToLower() + '> value')
        $n++
    }
    return $n
}

function Find-History {
    param([string]$File, [string]$Text, [string]$Label)
    foreach ($hp in $historyPatterns) {
        foreach ($m in [regex]::Matches($Text, $hp.Rx)) {
            $val = ''
            if ($m.Groups.Count -gt 1) { $val = $m.Groups[1].Value.Trim('"') }
            if ($val -and $val -match $placeholderRx) { continue }
            Add-Item 'Medium' ($Label + ' with secrets') 'History' $File (Get-LineNumber $Text $m.Index) (Get-Mask $val) $hp.What
        }
    }
    foreach ($tp in $tokenPatterns) {
        foreach ($m in [regex]::Matches($Text, $tp.Rx)) {
            Add-Item 'High' ($Label + ' with secrets') 'History' $File (Get-LineNumber $Text $m.Index) (Get-Mask $m.Groups[1].Value) $tp.Kind
        }
    }
}

# ---------- Name rules ----------
$seedRx = '(?i)(seed[ _.-]?(phrase|words?)|mnemonic|recovery[ _.-]?phrase|secret[ _.-]?recovery[ _.-]?phrase|wallet[ _.-]?(backup|seed|words|recovery))'
$recoveryRx = '(?i)(recovery[ _.-]?(codes?|keys?)|backup[ _.-]?codes?|(^|[^a-z0-9])(2fa|mfa|otp|totp)([^a-z0-9]|$)|authenticator[ _.-]?(backup|export)|bitlocker)'
$passwordNameRx = '(?i)(^|[^a-z])(passwords?|passwd|pwds?|passcodes?|logins?|credentials?|creds|secrets?|api[ _.-]?keys?|apikeys?|access[ _.-]?keys?|tokens?|private[ _.-]?keys?)([^a-z]|$)'
$exportNameRx = '(?i)((bitwarden|lastpass|1password|keeper|dashlane|nordpass|roboform|enpass|keepass|proton[ _-]?pass)[ _.-]?(export|passwords|vault|backup)|(chrome|edge|firefox|brave|opera|vivaldi)[ _.-]?passwords)'

$exportHeaders = @(
    @('name', 'url', 'username', 'password'),
    @('url', 'username', 'password', 'httprealm'),
    @('login_uri', 'login_username', 'login_password'),
    @('url', 'username', 'password', 'extra', 'grouping'),
    @('title', 'url', 'username', 'password'),
    @('account', 'login name', 'password'),
    @('group', 'title', 'username', 'password'),
    @('website', 'username', 'password')
)

function Test-PasswordExportCsv {
    param([string]$Text)
    $first = ($Text -split "`r?`n", 2)[0]
    $cols = @($first.ToLower() -split '[,;\t]' | ForEach-Object { $_.Trim().Trim('"').Trim() })
    if ($cols -contains 'secret access key' -or $cols -contains 'secret_access_key') { return 'AWS' }
    foreach ($h in $exportHeaders) {
        $ok = $true
        foreach ($c in $h) { if ($cols -notcontains $c) { $ok = $false; break } }
        if ($ok) { return 'Export' }
    }
    if (($cols -contains 'password' -or $cols -contains 'login_password' -or $cols -contains 'pass') -and
        ($cols -contains 'url' -or $cols -contains 'username' -or $cols -contains 'login' -or $cols -contains 'email' -or $cols -contains 'user')) { return 'Export' }
    return $null
}

# ---------- Check one file ----------
function Test-OneFile {
    param([System.IO.FileInfo]$Fi)
    $file = $Fi.FullName
    $name = $Fi.Name
    $lname = $name.ToLower()
    $ext = $Fi.Extension.ToLower()
    if ($lname.StartsWith('.') -and $ext -eq $lname) { $ext = '' }
    if ($lname -match '^\.env(\..+)?$' -or $ext -eq '.env') { $ext = '.env' }
    $base = [System.IO.Path]::GetFileNameWithoutExtension($name)
    $attr = [int]$Fi.Attributes
    $cloudOnly = (($attr -band 0x1000) -ne 0) -or (($attr -band 0x40000) -ne 0) -or (($attr -band 0x400000) -ne 0)
    $expected = Test-ExpectedPlace $file
    $parentName = ''
    if ($Fi.Directory) { $parentName = $Fi.Directory.Name.ToLower() }
    $inHistoryDir = ($parentName -eq 'psreadline')
    $isHistory = ($inHistoryDir -and $lname -match '_history\.txt$') -or ($lname -in @('.bash_history', '.zsh_history', '.sh_history'))
    $isGitConfig = ($parentName -eq '.git' -and $lname -eq 'config')
    $nameHit = $false
    $needContent = $false

    # Name-only kinds
    if ($ext -eq '.kdbx' -or $ext -eq '.kdb') {
        $nameHit = $true
        Add-Item 'Info' 'KeePass database' 'KeePass' $file 0 '' 'fine if the master password is strong' -NoBump
        $dir = $Fi.DirectoryName
        try {
            $kf = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object { $_.Extension -in '.keyx', '.key' })
            foreach ($k in $kf) {
                $isPem = $false
                if ($k.Length -lt 65536 -and -not ((([int]$k.Attributes) -band 0x441000) -ne 0)) {
                    try { $isPem = ([System.IO.File]::ReadAllText($k.FullName) -match '-----BEGIN') } catch { }
                }
                if (-not $isPem) { Add-Item 'Medium' 'KeePass key file next to its database' 'KeePassKey' $k.FullName 0 '' ('stored in the same folder as ' + $name) }
            }
        } catch { }
    }
    if ($ext -eq '.pfx' -or $ext -eq '.p12') {
        $nameHit = $true
        Add-Item 'Medium' 'Certificate with private key (.pfx/.p12)' 'Pfx' $file 0 '' 'password protection not checked'
    }
    if ($ext -eq '.1pif' -or $ext -eq '.1pux') {
        $nameHit = $true
        Add-Item 'High' 'Password manager export' 'Export' $file 0 '' '1Password export file (not encrypted)'
    }
    if ($lname -eq 'wallet.dat') { $nameHit = $true; Add-Item 'High' 'Crypto wallet file' 'Seed' $file 0 '' 'wallet.dat' }

    $docLike = ($docExt -contains $ext)
    $imgLike = ($imageExt -contains $ext)
    if ($docLike -or $imgLike) {
        $lvlDoc = 'Medium'; if ($imgLike) { $lvlDoc = 'Low' }
        if ($base -match $seedRx) { $nameHit = $true; $l = 'High'; if ($imgLike) { $l = 'Medium' }; Add-Item $l 'Seed phrase or wallet backup (by name)' 'Seed' $file 0 '' 'file name' }
        elseif ($base -match '(?i)emergency[ _.-]?kit') { $nameHit = $true; Add-Item 'Medium' 'Password manager Emergency Kit (by name)' 'Recovery' $file 0 '' 'contains your account secret key' }
        elseif ($base -match $recoveryRx -and $ext -ne '.json' -and $ext -ne '.xml') { $nameHit = $true; Add-Item $lvlDoc 'Recovery or 2FA backup codes (by name)' 'Recovery' $file 0 '' 'file name' }
        elseif ($base -match $exportNameRx) { $nameHit = $true; Add-Item 'High' 'Password manager export (by name)' 'Export' $file 0 '' 'file name' }
        elseif ($base -match $passwordNameRx -and $ext -ne '.json' -and $ext -ne '.xml' -and $ext -ne '.kdbx' -and -not ($expected -and $ext -eq '')) {
            $nameHit = $true; Add-Item $lvlDoc 'Password or credentials file (by name)' 'NamedFile' $file 0 '' 'file name'
        }
    }

    # Which files are worth opening
    if ($textExt -contains $ext -or $isHistory -or $isGitConfig -or $lname -in @('.npmrc', '.pypirc', '.git-credentials', '.netrc', '_netrc', 'credentials', 'config', '.env')) { $needContent = $true }
    if ($ext -in @('.docx', '.xlsx', '.pdf', '.doc', '.xls', '.kdbx', '.pfx', '.p12') -or $imgLike) { $needContent = $false }
    if (-not $needContent) { return }

    if ($cloudOnly) {
        $script:stats.CloudOnly++
        if (-not $nameHit -and ($lname -match '^(id_(rsa|dsa|ecdsa|ed25519)|.*\.(pem|key|ppk)|\.env.*|\.git-credentials|\.npmrc|\.pypirc|_?\.?netrc|.*\.rdp)$' -and $lname -notmatch '\.pub$')) {
            Add-Item 'Low' 'Possible secret file (cloud-only, not opened)' 'CloudOnly' $file 0 '' 'cloud-only file, contents not checked so nothing is downloaded'
        }
        return
    }
    $cap = [int64]$MaxFileMB * 1MB
    if ($isHistory) { $cap = [Math]::Max($cap, 20MB) }
    if ($Fi.Length -gt $cap) { $script:stats.TooBig++; return }
    if ($Fi.Length -eq 0) { return }
    $text = Read-TextFile $file
    if ($null -eq $text) { return }
    $script:stats.Read++

    if ($isHistory) {
        $label = 'PowerShell history'
        if ($lname -match 'bash|zsh|^\.sh_') { $label = 'Shell history' }
        Find-History $file $text $label
        return
    }

    # Private keys anywhere
    if (-not ($ext -eq '.json' -and $text -match '"type"\s*:\s*"service_account"')) { [void](Find-PrivateKeys $file $text $expected) }

    switch -Regex ($lname) {
        '\.ppk$' {
            if ($text -match '(?m)^Encryption:\s*none') { $l = 'High'; if ($expected) { $l = 'Low' }; Add-Item $l 'PuTTY private key without a passphrase' 'PrivateKey' $file 1 '' 'Encryption: none' }
            elseif ($text -match '(?m)^Encryption:') { $l = 'Low'; if ($expected) { $l = 'Info' }; Add-Item $l 'PuTTY private key (passphrase protected)' 'PrivateKeyProtected' $file 1 '' 'encrypted with a passphrase' }
        }
        '\.rdp$' {
            $m = [regex]::Match($text, '(?im)^password 51:b:(\S+)')
            if ($m.Success) { Add-Item 'Medium' 'Remote Desktop file with a saved password' 'Rdp' $file (Get-LineNumber $text $m.Index) '' 'password 51:b: (encrypted for your Windows account)' }
        }
        '^(auto)?unattend(ed)?\.xml$|^sysprep\.(xml|inf)$' {
            $inPw = $false; $ln = 0
            foreach ($line in ($text -split "`n")) {
                $ln++
                if ($line -match '(?i)<(AdministratorPassword|Password)>') { $inPw = $true }
                $vm = [regex]::Match($line, '(?i)<Value>([^<]*)</Value>')
                if ($inPw -and $vm.Success -and $vm.Groups[1].Value.Trim()) { Add-Item 'High' 'Windows setup file with a password' 'Unattend' $file $ln (Get-Mask $vm.Groups[1].Value) 'unattend/sysprep password' }
                if ($line -match '(?i)</(AdministratorPassword|Password)>') { $inPw = $false }
                $im = [regex]::Match($line, '(?i)^\s*(AdminPassword|DomainAdminPassword)\s*=\s*"?([^"\r\n]+)')
                if ($im.Success -and $im.Groups[2].Value.Trim() -and $im.Groups[2].Value.Trim() -ne '*') { Add-Item 'High' 'Windows setup file with a password' 'Unattend' $file $ln (Get-Mask $im.Groups[2].Value) 'sysprep password' }
            }
            return
        }
        '^\.npmrc$' {
            foreach ($m in [regex]::Matches($text, '(?im)(_authToken|_auth|_password)\s*=\s*(\S+)')) {
                if ($m.Groups[2].Value -match '^\$\{') { continue }
                Add-Item 'High' 'npm config with a token (.npmrc)' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[2].Value) $m.Groups[1].Value
            }
        }
        '^\.pypirc$' {
            foreach ($m in [regex]::Matches($text, '(?im)^\s*password\s*[:=]\s*(\S+)')) { Add-Item 'High' 'PyPI config with a password (.pypirc)' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[1].Value) 'password' }
            return
        }
        '^\.git-credentials$' {
            foreach ($m in [regex]::Matches($text, '(?im)^\s*[a-z]+://[^:/@\s]+:([^@\s]+)@')) { Add-Item 'High' 'Git credentials in plain text (.git-credentials)' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[1].Value) 'saved by the "store" credential helper' }
            return
        }
        '^_?\.?netrc$' {
            foreach ($m in [regex]::Matches($text, '(?i)\bpassword\s+(\S+)')) { Add-Item 'High' 'netrc file with passwords' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[1].Value) 'password' }
            return
        }
        '^(sitemanager|recentservers|filezilla)\.xml$' {
            foreach ($m in [regex]::Matches($text, '(?i)<Pass(?: encoding="base64")?>([^<]+)</Pass>')) { Add-Item 'Medium' 'FileZilla saved password' 'Config' $file (Get-LineNumber $text $m.Index) '' 'stored base64-encoded, not encrypted' }
        }
    }

    if ($isGitConfig) {
        foreach ($m in [regex]::Matches($text, '(?im)^\s*url\s*=\s*[a-z]+://[^:/@\s]+:([^@\s]+)@')) { Add-Item 'High' 'Token inside a Git remote URL (.git\config)' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[1].Value) 'remote URL contains a password or token' }
        [void](Find-Tokens $file $text $false)
        return
    }

    # Kube config
    if (($parentName -eq '.kube' -and $lname -eq 'config') -or $lname -match 'kubeconfig') {
        foreach ($m in [regex]::Matches($text, '(?im)^\s*(client-key-data|token|password)\s*:\s*(\S+)')) {
            $l = 'Medium'; if ($expected) { $l = 'Low' }
            Add-Item $l 'Kubernetes config with credentials' 'Config' $file (Get-LineNumber $text $m.Index) (Get-Mask $m.Groups[2].Value) $m.Groups[1].Value
        }
        return
    }

    # CSV exports
    if ($ext -eq '.csv' -or $ext -eq '.tsv') {
        $t = Test-PasswordExportCsv $text
        if ($t -eq 'AWS') { Add-Item 'High' 'AWS access key CSV download' 'Token' $file 1 '' 'contains an access key ID and secret access key'; [void](Find-Tokens $file $text $false); return }
        if ($t -eq 'Export') {
            $rowsN = @($text -split "`r?`n" | Where-Object { $_.Trim() }).Count - 1
            Add-Item 'High' 'Password export (CSV)' 'Export' $file 1 '' ("{0} saved login(s) in plain text" -f [Math]::Max($rowsN, 0))
            [void](Find-Tokens $file $text $false)
            return
        }
    }

    # JSON shapes
    if ($ext -eq '.json') {
        if ($text -match '"encrypted"\s*:\s*false' -and $text -match '"items"\s*:') { Add-Item 'High' 'Password export (Bitwarden JSON, not encrypted)' 'Export' $file 1 '' 'unencrypted vault export'; [void](Find-Tokens $file $text $false); return }
        if ($text -match '"type"\s*:\s*"service_account"' -and $text -match '"private_key"\s*:') { Add-Item 'High' 'Google Cloud service-account key' 'Cloud' $file (Get-LineNumber $text $text.IndexOf('"private_key"')) '' 'JSON key with a private key' }
        if ($text -match '"type"\s*:\s*"authorized_user"' -and $text -match '"refresh_token"') { $l = 'Medium'; if ($expected) { $l = 'Low' }; Add-Item $l 'Google Cloud login (refresh token)' 'Cloud' $file 1 '' 'application default credentials' }
        $sp = [regex]::Match($text, '(?i)"(clientSecret|password)"\s*:\s*"([^"]{8,})"')
        if ($sp.Success -and $text -match '(?i)"(tenant|tenantId)"\s*:' -and $text -match '(?i)"(appId|clientId)"\s*:') { Add-Item 'High' 'Azure service principal secret' 'Cloud' $file (Get-LineNumber $text $sp.Index) (Get-Mask $sp.Groups[2].Value) 'appId + tenant + secret' }
        if ($parentName -eq '.azure' -and $lname -in @('accesstokens.json', 'msal_token_cache.json')) { Add-Item 'Low' 'Azure CLI tokens in plain text' 'Cloud' $file 1 '' 'cached sign-in tokens (az logout clears them)' }
        if ($text -match '"auths"\s*:' -and $text -match '"auth"\s*:\s*"[A-Za-z0-9+/=]{8,}"') { $l = 'Medium'; if ($expected) { $l = 'Low' }; Add-Item $l 'Docker registry password (config.json)' 'Config' $file (Get-LineNumber $text $text.IndexOf('"auth"')) '' 'base64-encoded, not encrypted' }
    }

    [void](Find-Tokens $file $text $expected)
    $kind = 'Password or key in plain text'
    $lvl = ''
    if ($ext -eq '.env') { $kind = '.env file with secrets'; $lvl = 'Medium' }
    if ($expected -and $parentName -eq '.aws') { $kind = 'AWS credentials file'; $lvl = 'Low' }
    [void](Find-Generic $file $text $ext $kind $lvl)
}

# ---------- Walk ----------
$seenDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$seenFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$deniedDirs = New-Object System.Collections.Generic.List[string]

function Invoke-Walk {
    param([string]$Root, [int]$MaxDepth)
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push(@($Root, 0))
    while ($stack.Count -gt 0) {
        $top = $stack.Pop()
        $dir = [string]$top[0]; $depth = [int]$top[1]
        if (-not $seenDirs.Add($dir.TrimEnd('\', '/'))) { continue }
        $script:stats.Dirs++
        try { $entries = @(([System.IO.DirectoryInfo]::new($dir)).GetFileSystemInfos()) }
        catch { $script:stats.Denied++; if ($deniedDirs.Count -lt 20) { $deniedDirs.Add($dir) }; continue }
        $isGitDir = ((Split-Path -Leaf $dir) -eq '.git')
        foreach ($e in $entries) {
            $a = [int]$e.Attributes
            $lt = $null
            try { $lt = $e.LinkType } catch { }
            if ($e -is [System.IO.DirectoryInfo]) {
                if ($isGitDir) { continue }
                if ($lt -eq 'Junction' -or $lt -eq 'SymbolicLink') { $script:stats.Links++; continue }
                if ($depth -ge $MaxDepth) { continue }
                if ($skipDirNames -contains $e.Name) { continue }
                $skip = $false
                foreach ($s in $skipUnderProfile) { if ($s -and $e.FullName.TrimEnd('\', '/').Equals($s.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase)) { $skip = $true } }
                if ($skip) { continue }
                $stack.Push(@($e.FullName, ($depth + 1)))
            } else {
                if ($isGitDir -and $e.Name -ne 'config') { continue }
                if ($lt -eq 'SymbolicLink') { $script:stats.Links++; continue }
                if (-not $seenFiles.Add($e.FullName)) { continue }
                $script:stats.Files++
                if (($script:stats.Files % 500) -eq 0) { Write-Progress -Activity 'Looking for exposed secrets' -Status ("{0} files checked" -f $script:stats.Files) }
                try { Test-OneFile $e } catch { Write-Verbose ("Could not check {0}: {1}" -f $e.FullName, $_.Exception.Message) }
            }
        }
    }
}

# PSReadLine may keep its history somewhere else; only add it if it is inside your profile
$extraHistory = $null
try {
    $hp = (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath
    if ($hp -and (Test-Under $hp $userProfile) -and (Test-Path -LiteralPath $hp -PathType Leaf)) { $extraHistory = $hp }
} catch { }

Write-Host ''
Write-Host 'Exposed secrets check (read-only, nothing is changed; secret values are never shown)' -ForegroundColor Cyan

Write-Section 'Where it looked'
foreach ($r in $roots) {
    $depthText = ''
    if ($r.Depth -eq 0) { $depthText = ' (this folder only)' } elseif ($r.Depth -lt 64) { $depthText = ' (shallow)' }
    Write-Host ('  {0,-26} {1}{2}' -f $r.Label, $r.Path, $depthText)
}
if ($roots.Count -eq 0) { Write-Host '  No folders found to search.' -ForegroundColor Red }
foreach ($b in $badPaths) { Write-Host ('  -Path not found or not a folder: {0}' -f $b) -ForegroundColor Yellow }
if ($syncRoots.Count) { Write-Host ('  Synced folders: {0}' -f (@($syncRoots | ForEach-Object { $_.Name + ' (' + $_.Path + ')' }) -join ', ')) -ForegroundColor DarkGray }
if ($shares.Count) { Write-Host ('  Shared folders on this PC: {0}' -f (@($shares | ForEach-Object { $_.Name + ' (' + $_.Path + ')' }) -join ', ')) -ForegroundColor DarkGray }

foreach ($r in $roots) { Invoke-Walk $r.Path $r.Depth }
if ($extraHistory -and -not $seenFiles.Contains($extraHistory)) {
    [void]$seenFiles.Add($extraHistory); $script:stats.Files++
    try { Test-OneFile ([System.IO.FileInfo]::new($extraHistory)) } catch { }
}
Write-Progress -Activity 'Looking for exposed secrets' -Completed

Write-Host ('  Checked {0} files in {1} folders; opened {2} small text files.' -f $stats.Files, $stats.Dirs, $stats.Read)
$skipBits = @()
if ($stats.CloudOnly) { $skipBits += ('{0} cloud-only (not downloaded)' -f $stats.CloudOnly) }
if ($stats.TooBig) { $skipBits += ('{0} over {1} MB' -f $stats.TooBig, $MaxFileMB) }
if ($stats.Binary) { $skipBits += ('{0} binary' -f $stats.Binary) }
if ($stats.Links) { $skipBits += ('{0} links/junctions' -f $stats.Links) }
if ($stats.Denied) { $skipBits += ('{0} not readable' -f $stats.Denied) }
if ($skipBits.Count) { Write-Host ('  Not opened: {0}. Their names were still checked.' -f ($skipBits -join ', ')) -ForegroundColor DarkGray }

# ---------- Extra risk: synced, shared, public, broad access ----------
$broadSids = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-32-545' = 'Users'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-7' = 'Anonymous' }
$whereCache = @{}
foreach ($it in $items) {
    if (-not $whereCache.ContainsKey($it.Path)) {
        $w = [pscustomobject]@{ Synced = (Get-SyncName $it.Path); Shared = $null; Public = $false; Broad = $null }
        foreach ($s in $shares) { if (Test-Under $it.Path $s.Path) { $w.Shared = $s.Name; break } }
        if (($publicDir -and (Test-Under $it.Path $publicDir)) -or $it.Path -match '(?i)^[a-z]:[\\/]Users[\\/]Public([\\/]|$)') { $w.Public = $true }
        try {
            $acl = Get-Acl -LiteralPath $it.Path -ErrorAction Stop
            $names = @()
            foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
                $sid = "$($rule.IdentityReference)"
                if ($broadSids.ContainsKey($sid) -and "$($rule.AccessControlType)" -eq 'Allow' -and (([int64]$rule.FileSystemRights -band 1) -ne 0)) {
                    if ($names -notcontains $broadSids[$sid]) { $names += $broadSids[$sid] }
                }
            }
            if ($names.Count) { $w.Broad = ($names -join ', ') }
        } catch { }
        $whereCache[$it.Path] = $w
    }
    $w = $whereCache[$it.Path]
    $bits = @()
    if ($w.Synced) { $bits += ('synced to ' + $w.Synced) }
    if ($w.Shared) { $bits += ('in shared folder "' + $w.Shared + '"') }
    if ($w.Public) { $bits += 'in the Public folder' }
    if ($w.Broad) { $bits += ('readable by ' + $w.Broad) }
    $it.Where = ($bits -join '; ')
    $it.Synced = $w.Synced; $it.Shared = $w.Shared; $it.Public = $w.Public; $it.BroadAccess = [bool]$w.Broad
    if (-not $it.NoBump -and $bits.Count) {
        $r = [Math]::Min(3, $levelRank[$it.Level] + 1)
        if ($w.Public -or ($w.Shared -and $w.Broad)) { $r = 3 }
        $it.Level = $rankLevel[$r]
    }
}

# ---------- Report ----------
$sorted = @($items | Sort-Object @{ Expression = { $levelRank[$_.Level] }; Descending = $true }, Path, Kind)
$shown = @($sorted | Where-Object { $All -or $_.Level -ne 'Info' -or ($_.Category -eq 'KeePass' -and $_.Where) })
$hidden = $sorted.Count - $shown.Count
$colors = @{ 'High' = 'Red'; 'Medium' = 'Yellow'; 'Low' = 'Gray'; 'Info' = 'DarkGray' }

Write-Section ("What was found ({0})" -f $shown.Count)
if ($shown.Count -eq 0) { Write-Host '  Nothing found.' -ForegroundColor Green }
foreach ($it in $shown) {
    Write-Host ('  [{0}] {1}' -f $it.Level, $it.Kind) -ForegroundColor $colors[$it.Level]
    Write-Host ('         {0}' -f $it.Path)
    $d = @()
    if ($it.Detail) { $d += $it.Detail }
    if ($it.Lines.Count) {
        $sl = @($it.Lines | Sort-Object)
        $lt = 'line ' + ($sl -join ', ')
        if ($it.Lines.Count -gt 1) { $lt = 'lines ' + ($sl -join ', ') }
        if ($it.Count -gt $it.Lines.Count) { $lt += (' ({0} matches)' -f $it.Count) }
        $d += $lt
    }
    if ($it.Hint) { $d += ('hint ' + $it.Hint) }
    if ($d.Count) { Write-Host ('         {0}' -f ($d -join '; ')) -ForegroundColor DarkGray }
    if ($it.Where) { Write-Host ('         Extra risk: {0}' -f $it.Where) -ForegroundColor Magenta }
}
if ($hidden -gt 0) { Write-Host ('  (+{0} Info item(s) such as passphrase-protected keys in .ssh; -All lists them)' -f $hidden) -ForegroundColor DarkGray }

# ---------- Findings ----------
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding { param([string]$Level, [string]$Text, [string]$Fix) $findings.Add([pscustomobject]@{ Level = $Level; Text = $Text; Fix = $Fix }) }
function Get-Top { param($List) $o = @($List | Sort-Object @{ Expression = { $levelRank[$_.Level] }; Descending = $true }); if ($o.Count) { return $o[0].Level } return 'Low' }
function Get-Cat { param([string[]]$Cats) return @($items | Where-Object { $Cats -contains $_.Category -and ($All -or $_.Level -ne 'Info') }) }
function Get-Files { param($List) return @($List | ForEach-Object { $_.Path } | Select-Object -Unique) }

$c = @(Get-Cat 'Export')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} password export file(s): anyone who opens one sees every saved login in plain text.' -f @(Get-Files $c).Count) 'If you still need it, import it into your password manager, then delete the file (right-click > Delete) and empty the Recycle Bin. If it was in OneDrive or Dropbox, also empty the online recycle bin there, and change the most important passwords.' }
$c = @(Get-Cat 'Token', 'Cloud')
if ($c.Count) {
    $kinds = @($c | ForEach-Object { $_.Kind } | Select-Object -Unique) -join ', '
    Add-Finding (Get-Top $c) ('{0} file(s) contain API keys or cloud credentials ({1}).' -f @(Get-Files $c).Count, $kinds) 'Rotate first: create a new key and revoke the old one in the service''s console (AWS IAM, GitHub Settings > Developer settings, Slack app settings, Stripe Dashboard > Developers, Google Cloud > Credentials, Azure portal). Deleting the file alone does not help if it was ever synced, shared or committed. Keep the new key in your password manager or a secret store, not in a file.'
}
$c = @(Get-Cat 'PrivateKey')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} private key(s) have no passphrase, so anyone who copies the file can use them.' -f $c.Count) 'For SSH keys, add a passphrase yourself with: ssh-keygen -p -f "<path>" (or move the key into a password manager that can act as an SSH agent). Keep keys only in your .ssh folder, not on the Desktop, in Downloads or in a synced folder. If a key was ever shared, replace it and remove the old public key from the servers that trust it.' }
$c = @(Get-Cat 'Pfx')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} .pfx/.p12 certificate file(s) with private keys are lying around.' -f $c.Count) 'If the certificate is already installed or no longer needed, delete the file (Recycle Bin). If you need to keep it, store it in your password manager as an attachment, protected by a strong password.' }
$c = @(Get-Cat 'NamedFile', 'Generic')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} file(s) look like they hold passwords: by name, or with password= / api_key= lines.' -f @(Get-Files $c).Count) 'Open each one, move anything real into your password manager, change any password that was in a synced or shared file, then delete the file with the Recycle Bin. Hardcoded passwords in scripts are better read from a secret store at run time (for example Microsoft.PowerShell.SecretManagement).' }
$c = @(Get-Cat 'Recovery')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} recovery code, 2FA backup or Emergency Kit file(s).' -f $c.Count) 'These let someone get past your 2FA or into your password manager. Store them in your password manager or print them and keep them somewhere safe offline, then delete the file. A BitLocker recovery key is also saved in your Microsoft account (aka.ms/myrecoverykey).' }
$c = @(Get-Cat 'Seed')
if ($c.Count) { Add-Finding 'High' ('{0} seed phrase or crypto wallet file(s).' -f $c.Count) 'Anyone with a seed phrase owns the wallet. Write it on paper or a metal backup kept offline, delete the file and empty the Recycle Bin. If it was ever synced or shared, move the funds to a new wallet.' }
$c = @(Get-Cat 'Config')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} config file(s) hold passwords or tokens in plain text (.npmrc, .pypirc, .git-credentials, .netrc, Git remote URLs, Docker, kube, FileZilla).' -f @(Get-Files $c).Count) 'Use a credential helper instead: Git Credential Manager for Git (git config --global credential.helper manager), environment variables filled from your password manager for npm/PyPI tokens, and docker login with a credential store. Then rotate the token and remove it from the file.' }
$c = @(Get-Cat 'History')
if ($c.Count) { Add-Finding (Get-Top $c) 'Your PowerShell or shell history has commands with passwords or tokens typed into them. PowerShell keeps up to 4096 past commands in a plain text file.' 'Change those passwords or rotate those tokens, then open the file in Notepad and delete those lines (in PowerShell: notepad (Get-PSReadLineOption).HistorySavePath). Clear-History does not clear this file. Next time use Get-Credential or Read-Host -AsSecureString instead of typing secrets on the command line.' }
$c = @(Get-Cat 'Rdp')
if ($c.Count) { Add-Finding (Get-Top $c) ('{0} Remote Desktop file(s) have a saved password.' -f $c.Count) 'Only your Windows account on this PC can decrypt it, but the file signs in for anyone using your account. Open the .rdp file in Notepad and delete the "password 51:b:" line, or let Windows remember the login in Credential Manager instead.' }
$c = @(Get-Cat 'Unattend')
if ($c.Count) { Add-Finding 'High' ('{0} Windows setup (unattend / sysprep) file(s) contain a password.' -f @(Get-Files $c).Count) 'Passwords in these files are plain text or only base64-encoded. Change that account''s password and delete the file once setup is done.' }
$c = @(Get-Cat 'KeePassKey')
if ($c.Count) { Add-Finding 'Medium' 'A KeePass key file sits in the same folder as its database, so anyone who copies the folder gets both.' 'Keep the key file somewhere else (for example a USB stick or a different, unsynced folder).' }
$kp = @($items | Where-Object { $_.Category -eq 'KeePass' -and $_.Where })
if ($kp.Count) { Add-Finding 'Info' ('{0} KeePass database(s) are in a synced, shared or public place.' -f $kp.Count) 'That is normal for syncing between devices and safe as long as the master password is long and unique. Just make sure the file is not readable by other people on a shared folder.' }
$c = @(Get-Cat 'CloudOnly')
if ($c.Count) { Add-Finding 'Low' ('{0} cloud-only file(s) look like secret files by name but were not opened, so nothing was downloaded.' -f $c.Count) 'Check them in OneDrive/Dropbox online, or make them available offline and run this script again.' }
$risky = @($items | Where-Object { $_.Where -and $_.Category -ne 'KeePass' -and ($All -or $_.Level -ne 'Info') })
if ($risky.Count) {
    $syn = @($risky | Where-Object { $_.Synced }).Count
    $shr = @($risky | Where-Object { $_.Shared -or $_.Public -or $_.BroadAccess }).Count
    Add-Finding 'High' ('{0} of these files are in a synced folder and {1} are shared, in the Public folder or readable by other users.' -f $syn, $shr) 'Synced files are copied to the cloud and kept in version history and the online recycle bin, and shared files may already have been copied. Rotate those secrets rather than only deleting the files.'
}

$order = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
$fsorted = @($findings | Sort-Object { $order[$_.Level] })
Write-Section 'Findings'
if ($fsorted.Count -eq 0) {
    if ($stats.Files -eq 0) { Write-Host '  No files could be checked, so there is nothing to judge.' -ForegroundColor Yellow }
    else { Write-Host '  Nothing found. No password files, exports, keys or tokens were spotted in the folders checked.' -ForegroundColor Green }
} else {
    $n = 0
    foreach ($f in $fsorted) {
        $n++
        $color = switch ($f.Level) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Info' { 'DarkGray' } default { 'Gray' } }
        Write-Host ('  {0}. [{1}] {2}' -f $n, $f.Level, $f.Text) -ForegroundColor $color
        Write-Host ('     Next step: {0}' -f $f.Fix) -ForegroundColor DarkCyan
    }
    Write-Host ''
    Write-Host '  Order that works: 1) save the secret in your password manager, 2) rotate it if it was ever synced, shared or pasted somewhere, 3) delete the file yourself (Recycle Bin), 4) empty the Recycle Bin once you are sure.' -ForegroundColor DarkGray
}
Write-Host ''
Write-Host 'Nothing was changed, moved or deleted, and no secret values were printed. Matches are pattern-based: a hit means "look at this", and a clean result does not prove there are no secrets (scanned PDFs, Word files and photos are checked by name only).' -ForegroundColor DarkGray

if ($CsvPath) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($it in $sorted) {
        $out.Add([pscustomobject]@{ Section = 'Item'; Level = $it.Level; Kind = $it.Kind; Path = $it.Path; Lines = (@($it.Lines | Sort-Object) -join ' '); Matches = $it.Count; Hint = $it.Hint; Detail = $it.Detail; Where = $it.Where; Text = ''; Fix = '' })
    }
    foreach ($f in $fsorted) { $out.Add([pscustomobject]@{ Section = 'Finding'; Level = $f.Level; Kind = ''; Path = ''; Lines = ''; Matches = ''; Hint = ''; Detail = ''; Where = ''; Text = $f.Text; Fix = $f.Fix }) }
    try {
        $out | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "Saved $($out.Count) rows to $CsvPath (masked hints only)" -ForegroundColor Green
    } catch { Write-Host ('Could not write ' + $CsvPath + ': ' + $_.Exception.Message) -ForegroundColor Red }
}
