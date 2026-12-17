# Useful Windows 11 Scripts 🛠️💻

A growing collection of practical, well-commented PowerShell and Python scripts that make life on Windows 11 easier, faster, safer or less annoying.

Made for power users, IT folks, small-business PCs and anyone who hates doing the same thing 50 times by hand.

## 📋 Script index

| Script | Category | What it does | Safety | Admin? |
|---|---|---|---|---|
| [Organize_Downloads.py](01_Organization/Organize_Downloads.py) | 01 Organization | Sorts your Downloads folder into subfolders by file type | Moves files | No |
| [Survey-Drive.ps1](01_Organization/Survey-Drive.ps1) | 01 Organization | Reports what's taking space on a messy drive: biggest folders and files, file types, age, old Windows installs and duplicates | Read-only | No |
| [Sort-PhotosByDate.ps1](01_Organization/Sort-PhotosByDate.ps1) | 01 Organization | Sorts photos and videos into Year\Month folders by the date they were taken (EXIF, then file name, then file date) | Preview by default; moves or copies with -Run after typing YES, never deletes, undo log | No |
| [Find-OldLargeFiles.ps1](01_Organization/Find-OldLargeFiles.ps1) | 01 Organization | Finds files that are both old and large in Downloads, Desktop, Documents and other folders you name; skips OneDrive cloud-only placeholders by default; preview by default, optional move (with undo log), Recycle Bin, or permanent delete after typing YES | Preview by default; -MoveTo / -Clean / -UndoLog change files after YES | No |
| [Find-AppLeftovers.ps1](01_Organization/Find-AppLeftovers.ps1) | 01 Organization | Finds folders left behind by apps you already uninstalled in AppData, ProgramData and Program Files by checking each one against installed programs, Store apps, services, startup entries and scheduled tasks, then shows how much space they use and how long since anything inside changed; also lists Start Menu and Desktop shortcuts whose target no longer exists | Read-only; `-Recycle` asks about each leftover folder or broken shortcut and only sends it to the Recycle Bin | No |
| [Find-DuplicateFiles.ps1](01_Organization/Find-DuplicateFiles.ps1) | 01 Organization | Finds files with identical content, whatever their names ("IMG_1234 (1).jpg", "report - Copy.docx", the same ISO in two folders), by size, then a quick hash of the first 64 KB, then a full SHA-256; shows where the extra copies live, which file types waste the most space and the biggest groups with the copy it would keep, ends with plain-English findings, and can move the extras to a holding folder (with undo) or the Recycle Bin after you type YES | Preview by default; -MoveTo / -Clean / -UndoLog change files after YES | No |
| [Get-StartupImpact.ps1](02_Performance/Get-StartupImpact.ps1) | 02 Performance | Lists startup apps, logon tasks and auto-start services with their CPU and disk impact, plus boot times and what Windows says slowed boot | Read-only | Optional |
| [Clear-TempAndCache.ps1](02_Performance/Clear-TempAndCache.ps1) | 02 Performance | Measures temp folders, browser caches, crash dumps and the Windows Update cache, and clears them only with `-Clean` | Preview by default; deletes with -Clean after typing YES | Optional (needed for system caches) |
| [Get-PowerReport.ps1](02_Performance/Get-PowerReport.ps1) | 02 Performance | Shows your power plan and mode, screen and sleep timeouts, wake settings, CPU limits and battery health, then lists anything wasting power or slowing the PC | Read-only | Optional |
| [Get-ResourceHogs.ps1](02_Performance/Get-ResourceHogs.ps1) | 02 Performance | Watches the PC for about 30 seconds and lists the apps using the most CPU, memory and disk, with system totals and plain-English findings | Read-only | Optional |
| [Get-DiskHealth.ps1](02_Performance/Get-DiskHealth.ps1) | 02 Performance | Reports physical disk model, media, health/operational status (incl. predictive failure), volume free space, drive age (power-on hours or PnP first-seen), firmware + storage driver date/version, and SMART-style reliability counters (temp, wear, read/write and uncorrected errors) when available, plus plain-English findings | Read-only | Optional |
| [Get-CrashHistory.ps1](02_Performance/Get-CrashHistory.ps1) | 02 Performance | Shows what's been crashing over the last 30 days: blue screens with their stop codes, unexpected shutdowns (crash vs. power loss), app crashes and hangs grouped by app and crashing module, WHEA hardware errors and disk errors, plus the Reliability Monitor score and plain-English findings | Read-only | Optional |
| [Get-DriverReport.ps1](02_Performance/Get-DriverReport.ps1) | 02 Performance | Lists devices with Device Manager errors and what each code means, the version and date of your key drivers (graphics, network, audio, storage, Bluetooth, chipset), third-party drivers that are years old or unsigned, leftover driver packages a newer one has replaced, and whether Windows Update may deliver drivers, plus plain-English findings | Read-only | No |
| [Find-Bloatware.ps1](02_Performance/Find-Bloatware.ps1) | 02 Performance | Finds preinstalled, promoted and trial apps (Store games and promos, Microsoft extras, Xbox apps, OEM utilities, trial antivirus and OEM desktop bundles) and sorts each into Safe to remove, Optional or Check first, with size and whether it's running right now; also lists apps provisioned for every new account and the Windows settings that silently install suggested apps or show ads in Start, the lock screen and Widgets | Read-only; `-Remove` asks you to type YES, then asks about each Store app and removes only the ones you pick, for your account only | No (Optional to see apps provisioned for new accounts) |
| [Get-HiddenSpaceReport.ps1](02_Performance/Get-HiddenSpaceReport.ps1) | 02 Performance | Finds the drive space File Explorer doesn't show: the hibernation, page and swap files, System Restore, Windows.old and upgrade leftovers, the component store (WinSxS), Installer cache, driver store, search index, hang dumps and Windows logs, your Recycle Bins, WSL, Docker, Hyper-V, VirtualBox, VMware and Android emulator disks, iPhone backups, Outlook and Teams caches, and developer and AI model caches (npm, pip, NuGet, Gradle, conda, Hugging Face, Ollama and more), then says how to shrink each one | Read-only | Optional |
| [Get-MemoryReport.ps1](02_Performance/Get-MemoryReport.ps1) | 02 Performance | Answers "is my RAM enough, set up right and healthy?": each memory stick with its slot, size, maker, part number, DDR type and rated vs running speed, slots free and the most the board supports, a single- or dual-channel hint, installed vs usable memory, commit charge, cache and compression, the page file, the apps holding the most memory, and Windows Memory Diagnostic results, low memory warnings, WHEA memory errors and out-of-memory crashes, plus plain-English findings | Read-only | Optional |
| [Get-ThermalReport.ps1](02_Performance/Get-ThermalReport.ps1) | 02 Performance | Shows whether the PC is running hot or slowing its CPU to cool off: live CPU speed versus rated speed (average, lowest, highest, and whether it drops under load), thermal zone temperatures and passive limits, firmware throttling and thermal warnings from the last week, power plan and power mode settings that cap CPU speed, battery vs. plugged in, and NVIDIA GPU temperature when available, plus plain-English findings; optional `-Stress` loads every core during the sample | Read-only; `-Stress` only runs busy loops for the sample time | Optional |
| [Get-ContextMenuReport.ps1](02_Performance/Get-ContextMenuReport.ps1) | 02 Performance | Lists every program that adds entries to the File Explorer right-click menu (shell extension handlers, registry menu commands and icon overlay handlers) and finds the ones that are broken, left over from uninstalled apps, unsigned or blocked by Windows, or that load a DLL from Temp, Downloads or a user profile; shows whether you get the Windows 11 menu or the classic full menu, warns when more than 15 icon overlay handlers are registered (Windows loads only 15), and ends with plain-English findings | Read-only | No |
| [Get-SleepWakeHistory.ps1](02_Performance/Get-SleepWakeHistory.ps1) | 02 Performance | Shows when the PC went to sleep and woke up over the last week: what put it to sleep (idle, lid or power button, an app), how long it slept and what woke it each time, sorted into you, a scheduled task, the network adapter, a USB device or unknown, with Modern Standby sessions included; counts wakes at night (11 PM - 6 AM) and wakes within 2 minutes of sleeping; lists everything that can wake the PC now (active wake timers, tasks set to wake the computer, Automatic Maintenance wake, devices armed to wake, Wake on Magic Packet or Pattern), plus plain-English findings | Read-only | No (Optional to list active wake timers) |
| [Get-ScheduledTaskHealth.ps1](02_Performance/Get-ScheduledTaskHealth.ps1) | 02 Performance | Checks the scheduled tasks apps have added: which keep failing and what their result codes mean (file not found, access denied, wrong saved password, the program's own exit code), which point to a program or script that no longer exists, which run every few minutes or at every logon, boot or idle, which hit their time limit, miss runs or look stuck, and how long each takes when task history is on; flags app tasks that run a program from a user or Temp folder with full rights, and ends with plain-English findings | Read-only | Optional |
| [Get-SearchIndexReport.ps1](02_Performance/Get-SearchIndexReport.ps1) | 02 Performance | Finds out why Windows search is slow, broken or eating CPU: checks the Windows Search service and start type, samples SearchIndexer CPU and memory, measures the index and the free space on its drive, shows Classic vs Enhanced mode, lists indexed locations (flagging missing folders, removable drives, network shares and Outlook mail), shows search policies and recent indexer errors with corruption flagged, and ends with plain-English findings; can restart the service or rebuild the index after you type YES | Read-only by default; -Restart / -Rebuild change things after YES | Optional (required for -Restart / -Rebuild) |
| [Get-DisplayReport.ps1](02_Performance/Get-DisplayReport.ps1) | 02 Performance | Checks whether your screens and graphics card are set up right: each monitor's resolution, refresh rate, colour depth and scaling next to the best it supports, the cable (HDMI, DisplayPort, built-in), graphics cards with memory and driver age, GPU scheduling, Game Mode, background recording, variable refresh and per-app GPU choices, then plain-English findings such as "runs at 60 Hz but supports 144 Hz" or "no real graphics driver" | Read-only | No |
| [Block-Distractions.ps1](03_Utilities/Block-Distractions.ps1) | 03 Utilities | Blocks distracting and risky sites via the hosts file | Dry run by default, with backup and undo | To apply |
| [Set-FocusMode.ps1](03_Utilities/Set-FocusMode.ps1) | 03 Utilities | Toggles a social-media block in the hosts file (Facebook, Instagram, Threads, X, TikTok, Snapchat, Reddit, Pinterest, Tumblr, Twitch; optional YouTube, LinkedIn, Discord) so you can focus | Edits hosts in a marked block; backs up first; run again or -Off to undo | To change (not for -Status) |
| [Test-HomeNetwork.ps1](03_Utilities/Test-HomeNetwork.ps1) | 03 Utilities | Checks adapters, Wi-Fi signal, gateway and internet latency, packet loss, DNS speed and proxy settings, then lists problems in plain English | Read-only | No |
| [Get-ActiveConnections.ps1](03_Utilities/Get-ActiveConnections.ps1) | 03 Utilities | Shows which programs have network connections right now, whether each remote end is this PC, your LAN or the internet, whether the program is signed, and plain-English findings | Read-only | Optional |
| [Get-WifiSurvey.ps1](03_Utilities/Get-WifiSurvey.ps1) | 03 Utilities | Surveys the Wi-Fi around you: your connection's band, channel, signal (with approximate dBm), link rate and Wi-Fi standard versus what your adapter supports; every access point using your network name (router, mesh nodes, extenders) with how busy each says it is; every nearby network; how crowded each 2.4, 5 and 6 GHz channel is and the least crowded choice; flags weak signal, being stuck on 2.4 GHz or a farther access point, overlapping channels, old security and look-alike "evil twin" access points; optional watch mode logs signal, dropouts and roams over time | Read-only | No |
| [Get-NetworkDropHistory.ps1](03_Utilities/Get-NetworkDropHistory.ps1) | 03 Utilities | Shows when and why the PC lost its connection over the last days: Wi-Fi drops with the reason Windows logged (weak signal, roaming, driver, you) and failed connects per network, Ethernet link drops and adapter resets, DHCP failures, DNS timeouts, IP conflicts and the longest stretches with no network at all; leaves out drops caused by sleep, wake and shutdown, spots drops that happen at the same hour every day, and explains what the pattern points to | Read-only | No |
| [Get-PathReport.ps1](03_Utilities/Get-PathReport.ps1) | 03 Utilities | Audits the system and user PATH for missing folders, duplicates, quotes, empty and relative entries, unset variables, network paths, system PATH folders that normal users can write to or that sit in one user's profile, and commands shadowed by an earlier folder (including tools overriding built-in Windows commands and the Store "python" alias), then prints findings with fixes and an optional cleaned PATH to paste in yourself | Read-only | No |
| [Measure-WebsiteSpeed.ps1](03_Utilities/Measure-WebsiteSpeed.ps1) | 03 Utilities | Times each step of loading a website (DNS lookup, connect, HTTPS handshake, server wait, download) over several attempts, shows the address used, HTTP status, redirects and certificate expiry, then says whether a slow site is your DNS, your connection, something inspecting HTTPS, or the site itself; compares several sites side by side | Read-only; only contacts the URLs you name | No |
| [Get-DefaultAppsReport.ps1](03_Utilities/Get-DefaultAppsReport.ps1) | 03 Utilities | Shows which app opens each common file type and link type (browser, PDF, photos, video, music, email, archives), which registry key the choice comes from (the old UserChoice or the newer UserChoiceLatest that newer Windows 11 builds use), and whether a default is broken, points to an app that is gone, is unsigned or runs from Downloads or Temp; also shows the default-app format this PC uses and any policy or PC-maker defaults, and ends with plain-English findings | Read-only | No |
| [Get-DnsReport.ps1](03_Utilities/Get-DnsReport.ps1) | 03 Utilities | Shows which DNS servers each connected adapter really uses and who they belong to (your router, a Pi-hole or other device on your network, this PC, Tailscale, a well-known provider like Cloudflare, Google, Quad9, OpenDNS, AdGuard or NextDNS, or an unknown public server), whether each was set by hand or by the router and whether Windows encrypts it; flags DNS changed by hand to an unknown server, IPv6 DNS that skips your IPv4 filter, and Chrome, Edge, Brave, Vivaldi or Firefox using their own encrypted DNS; audits the hosts file for a moved location, redirected sign-in sites, blocked Windows Update or antivirus sites, a blocked "No internet" check and hidden entries; lists NRPT rules and the DNS Client service; optional `-Test` times each server and catches NXDOMAIN hijacking | Read-only; no network calls unless `-Test` | No |
| [Find-SuspiciousStartup.ps1](04_Security/Find-SuspiciousStartup.ps1) | 04 Security | Flags suspicious services, startup entries and scheduled tasks | Read-only | Optional |
| [Test-SecurityPosture.ps1](04_Security/Test-SecurityPosture.ps1) | 04 Security | Checks Defender, firewall, BitLocker, UAC, Secure Boot, TPM, SMBv1, RDP, updates and local accounts, then lists problems with fixes | Read-only | Optional |
| [Get-ListeningPorts.ps1](04_Security/Get-ListeningPorts.ps1) | 04 Security | Lists every program listening for network connections, who can reach it, whether it's signed and whether the firewall lets it in, plus your shared folders and plain-English findings | Read-only | Optional |
| [Find-OutdatedApps.ps1](04_Security/Find-OutdatedApps.ps1) | 04 Security | Lists installed apps and flags what's out of support (old Python, .NET, Node.js, Office, Flash, Java and more), what's missing well-known security fixes, what hasn't been updated in years, whether your Windows 11 version still gets updates, and optionally what winget can upgrade | Read-only | No |
| [Get-BrowserExtensions.ps1](04_Security/Get-BrowserExtensions.ps1) | 04 Security | Lists every extension in Chrome, Edge, Brave, Vivaldi, Opera and Firefox (all profiles) and flags the risky ones: actually granted access to every site plus powerful permissions, not from a store, loaded in developer mode, force-installed by policy, High/Medium ones allowed in Incognito, outdated Manifest V2, abandoned for years, or the same extension in more than one browser or profile | Read-only | No |
| [Get-PrivacyReport.ps1](04_Security/Get-PrivacyReport.ps1) | 04 Security | Shows which apps used your camera, microphone, location, screen capture and other private data recently (and which are using them right now), how many apps are allowed each one, and how Windows' own privacy settings are set (diagnostic data, advertising ID, speech, inking and typing, suggestions, Recall), plus plain-English findings | Read-only | No |
| [Get-WifiProfiles.ps1](04_Security/Get-WifiProfiles.ps1) | 04 Security | Lists every Wi-Fi network this PC remembers with its security (Open, WEP, WPA, WPA2, WPA3), whether it joins automatically, hidden networks, Public/Private category and when it was last used, then flags risky ones (open or WEP networks that auto-join, old WPA/TKIP, open networks marked Private, stale profiles); never reads passwords | Read-only; -Remove / -RemoveStale delete profiles after typing YES | No (removing an all-users profile may need it) |
| [Get-UpdateHealth.ps1](04_Security/Get-UpdateHealth.ps1) | 04 Security | Checks whether Windows Update is actually working: last successful check and install, the newest cumulative and Defender updates, pending restarts and why, the update services, paused updates and leftover policies (WSUS, deferrals, version pins, updates turned off), free space and cache size, and updates that keep failing with what their error codes mean, plus plain-English fixes; optionally lists updates not yet installed | Read-only; no network calls unless `-CheckOnline` | No |
| [Find-RemoteAccess.ps1](04_Security/Find-RemoteAccess.ps1) | 04 Security | Shows every way someone could remotely see or control this PC: Remote Desktop (with NLA, firewall and allowed users), Remote Assistance, Quick Assist, OpenSSH Server and its authorized keys, WinRM, Remote Registry, plus remote-control, support and RMM apps such as TeamViewer, AnyDesk, ScreenConnect, RustDesk and VNC, with install date, whether they start with Windows and which ports they listen on; flags recently installed ones as a possible tech-support scam; also checks for unsigned or user-folder programs listening or holding outbound connections, proxy and VPN settings, portproxy relays, unexpected tunnel adapters, known tunnel and bandwidth-sharing tools (ngrok, cloudflared, frp, Chisel, Tor, reverse SSH, Honeygain and similar), and inbound firewall rules for programs in user folders | Read-only | Optional |
| [Get-SignInHistory.ps1](04_Security/Get-SignInHistory.ps1) | 04 Security | Shows who signed in to this PC over the last two weeks and how (at the keyboard, unlock, Remote Desktop, cached, RunAs) with where remote sign-ins came from, failed password attempts grouped by account, source and reason, lockouts, accounts created, deleted, enabled or renamed, members added to Administrators, and a cleared Security log; also lists local accounts with admin rights and last sign-in, how far back the log goes and whether failed sign-ins are being recorded | Read-only | Optional (needed for failed sign-ins and account changes) |
| [Get-DefenderReport.ps1](04_Security/Get-DefenderReport.ps1) | 04 Security | Deep-dive into Microsoft Defender Antivirus: running mode (normal or passive behind another antivirus), real-time, behavior, download and script scanning, cloud protection, sample submission, PUA blocking, network and tamper protection, engine/platform/signature versions with signature and scan age; lists exclusions and flags risky ones (whole drives, Temp/Downloads/AppData, .exe/.ps1 extensions, powershell.exe); recent detections with what Defender did and whether it worked, allowed threats and failed removals; Defender log warnings (protection turned off, exclusion changes, tamper attempts, failed updates and scans, ASR/Controlled Folder Access/network protection blocks); and Attack Surface Reduction rules by name | Read-only | Optional (needed to see exclusions) |
| [Find-RiskyCertificates.ps1](04_Security/Find-RiskyCertificates.ps1) | 04 Security | Lists every trusted root certificate that didn't come from Windows' own root program, says what each one probably is (adware like Superfish, a developer proxy like Fiddler, antivirus HTTPS scanning, a company or school web filter, home-lab gear) and flags the dangerous ones: a trusted root or CA whose private key is on this PC, roots added only for your user, roots pushed by policy on a home PC, recently issued unknown roots, weak or expired ones; also checks Trusted Publishers and whether automatic root updates are turned off | Read-only | No |
| [Get-FirewallReport.ps1](04_Security/Get-FirewallReport.ps1) | 04 Security | Audits Windows Defender Firewall: each profile (Domain, Private, Public) on or off with its default inbound and outbound action, notifications and logging, which profile your connected networks use (network names hidden), third-party firewalls registered with Security Center, settings and rules set by Group Policy or MDM, and every enabled inbound allow rule grouped and flagged when it applies on Public networks, opens a risky port (RDP, SMB, SSH, VNC, WinRM and more) to any address, points to a program that no longer exists, allows any program on any port, or isn't from Microsoft; optional outbound rules, plus plain-English findings with commands to run yourself | Read-only | Optional |
| [Find-ExposedSecrets.ps1](04_Security/Find-ExposedSecrets.ps1) | 04 Security | Finds secrets left lying around in your own folders (Desktop, Documents, Downloads, Pictures, OneDrive and other synced folders, the Public folder, your profile and any -Path): password, recovery-code and seed-phrase files, browser and password manager exports, .env, .npmrc, .pypirc, .git-credentials, .netrc, AWS/Azure/Google Cloud credentials and service-account keys, kube and Docker config, SSH/PEM/PuTTY private keys without a passphrase, .pfx files, .rdp files with saved passwords, unattend.xml passwords, secrets typed into PowerShell history, and well-known API key formats (AWS, GitHub, Slack, Stripe, Google and more) in small text files; raises the risk when a file is synced, shared, in Public or readable by Everyone, never prints the secrets (masked hints only), and ends with plain-English next steps | Read-only | No |
| [Get-UsbHistory.ps1](04_Security/Get-UsbHistory.ps1) | 04 Security | Shows every USB drive, external disk (including UASP), card reader, USB CD/DVD drive, phone and camera this PC remembers, with first installed, last plugged in and last removed dates, whether it's connected now, drive letter and size (serials masked to the last 4); lists keyboards and mice and flags possible "BadUSB" keystroke-injection gadgets (a USB keyboard that is new, shares hardware with a USB drive, or more keyboards than usual); builds a timeline of arrivals and removals from the event logs; and checks AutoRun/AutoPlay, removable storage deny policies, the USB storage driver, BitLocker To Go write requirement and write protection, with plain-English findings | Read-only | No |
| [Get-HardeningReport.ps1](04_Security/Get-HardeningReport.ps1) | 04 Security | Checks the deeper Windows settings that protect saved passwords and stop malware spreading between PCs: LSA protection, Credential Guard, WDigest plain-text passwords, stored LM hashes, NTLM level, remote admin with local accounts, memory integrity, the vulnerable driver blocklist, Smart App Control, SmartScreen, LLMNR and NetBIOS name lookups, SMB signing, insecure guest file sharing, anonymous access, proxy auto-detect (WPAD), the PowerShell 2.0 engine, script block logging and Windows Script Host, each rated OK/Info/Warn/Risk with plain-English fixes | Read-only | No |
| [Find-HiddenPersistence.ps1](04_Security/Find-HiddenPersistence.ps1) | 04 Security | Checks the quieter places a program can set itself to start with Windows that the Startup tab and Run keys don't show: Winlogon Shell and Userinit, logon scripts, Image File Execution Options debuggers (the "sticky keys" backdoor on sethc.exe and utilman.exe), SilentProcessExit monitors, AppInit_DLLs, AppCertDlls, Winlogon Notify, BootExecute, LSA sign-in packages, print monitors, Netsh helpers, time providers, Active Setup, legacy Explorer Load/Run, policy Run, the screensaver and permanent WMI event subscriptions; finds the program behind each entry and flags unsigned, missing or user-folder programs, with plain-English findings | Read-only | Optional (needed for WMI subscriptions) |
| [Backup-Folders.ps1](05_Backup/Backup-Folders.ps1) | 05 Backup | Backs up Desktop, Documents, Pictures and other folders to a USB drive or NAS with robocopy, copying only new and changed files | Preview by default; never deletes unless `-Mirror` and you type YES | No |
| [Test-BackupHealth.ps1](05_Backup/Test-BackupHealth.ps1) | 05 Backup | Checks System Restore, File History, OneDrive folder backup, system images, the recovery environment, BitLocker recovery keys and your own backup drive or NAS, then shows what isn't backed up and how to fix it | Read-only | Optional |
| [Export-PCSnapshot.ps1](05_Backup/Export-PCSnapshot.ps1) | 05 Backup | Saves a dated "how this PC is set up" snapshot for rebuilding after a reset or on a new PC: a `winget import` file, every installed desktop and Store app, PowerShell modules, printers, mapped drives, user PATH, fonts you added, Windows features and a system summary, plus restore steps; can copy browser bookmarks, zip it, and show apps added, removed or updated since an older snapshot | Changes nothing; writes only the snapshot folder; never saves passwords, keys or variable values | Optional |
| [Export-DriverBackup.ps1](05_Backup/Export-DriverBackup.ps1) | 05 Backup | Backs up the third-party drivers on this PC (network, graphics, audio, storage controllers, Bluetooth, chipset, USB, printers, cameras) so you can put them back after a reset, a clean install or on a new drive: previews every driver package with its provider, version, date, signer, the device using it and its size, then with `-Destination` exports each one with `pnputil` into named folders plus an inventory CSV and plain-English restore steps; warns when the backup is on the Windows disk, checks free space, and can export only in-use drivers or chosen classes and zip the result | Preview by default; with `-Destination` writes only a new backup folder; never changes installed drivers | To export |
| [Compare-BackupCopy.ps1](05_Backup/Compare-BackupCopy.ps1) | 05 Backup | Compares your folders with their copy on a backup drive or NAS and shows what's missing, out of date, a different size, or only in the backup, hash-checks a sample of files (or all of them) to catch silent damage, and totals how much of your data is actually backed up, with plain-English findings; understands the Backup-Folders.ps1 layout and skips OneDrive cloud-only files | Read-only | No |

## 📂 Categories

- **01_Organization**: file and folder tidying, Explorer tweaks
- **02_Performance**: service optimizations, startup, gaming tweaks, telemetry
- **03_Utilities**: quick tools, network diagnostics, cleanup, system shortcuts
- **04_Security**: security posture checks, startup and persistence audits
- **05_Backup**: backups of your files to another drive or NAS

---

## 01_Organization

### Organize_Downloads.py

Sorts everything in your Downloads folder into subfolders like Images, Videos, Documents, Archives and Executables. Anything unrecognized goes to **Other**.

```powershell
python .\01_Organization\Organize_Downloads.py
```

- Needs [Python 3](https://www.python.org/downloads/).
- Edit the `FOLDERS` list at the top of the script to change the categories.

### Survey-Drive.ps1

A read-only survey for that old drive you can't find anything on. It shows the biggest top-level folders and files, space by file type and by kind (Video, Photos, Archives and more), and how old everything is. It also spots leftover Windows installs and lists the Desktop, Documents and Pictures folders inside each old user profile, so you know what's worth rescuing before you wipe anything. Junctions are skipped, so old profiles don't get counted twice.

```powershell
# Quick survey
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Survey-Drive.ps1" -Path H:\

# Full survey with duplicates and a report you can open in a browser
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Survey-Drive.ps1" -Path I:\ -FindDuplicates -HtmlPath "$env:USERPROFILE\Desktop\I-drive.html"
```

| Switch | What it does |
|---|---|
| `-Path <drive or folder>` | What to survey (required) |
| `-Top <n>` | Rows in each "biggest" list (default 25) |
| `-MinLargeMB <n>` | Size cutoff for "Largest files" (default 100) |
| `-FindDuplicates` | Find duplicate files by size, then SHA-256 hash, and total the wasted space |
| `-MinDupMB <n>` | Skip files smaller than this when finding duplicates (default 1) |
| `-Exclude 'a','b'` | Folder names to skip |
| `-CsvPath <file>` | Export every file with size, kind, dates and duplicate group |
| `-HtmlPath <file>` | Save the report as an HTML page |

Works without admin; run as admin to read more of an old Windows install. **Changes nothing.**

### Sort-PhotosByDate.ps1

Turns a messy phone dump or camera card into a tidy `2023\05 - May` library. For each photo or video it reads the "date taken" stamp from the file's EXIF data (JPEG, HEIC and most camera RAW files), falls back to a date in the file name (like `IMG_20230514_...` or `PXL_20230514...`), and finally to the file's Last Modified date. With no switches it only shows the plan: how many files go where and which date source each used. `-Run` moves the files (or `-Copy` copies them) after you type YES. It never deletes anything: name clashes get ` (2)` added, and a file that's byte-for-byte identical to one already in place is left where it is. Every run writes a CSV log, and `-UndoLog` puts moved files back.

```powershell
# Preview (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Sort-PhotosByDate.ps1" -Path "$env:USERPROFILE\Pictures\Phone dump"

# Copy a camera card into your photo library, keeping the originals
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Sort-PhotosByDate.ps1" -Path E:\DCIM -Destination D:\Photos -Run -Copy

# Undo a move
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Sort-PhotosByDate.ps1" -UndoLog "D:\Photos\Sort-PhotosByDate-20261103-090000.csv"
```

| Switch | What it does |
|---|---|
| `-Path <folder>` | Folder to sort (required) |
| `-Destination <folder>` | Where the Year\Month folders go (default: same as `-Path`) |
| `-Run` | Actually move the files (asks you to type YES) |
| `-Copy` | With `-Run`, copy instead of move |
| `-Force` | Skip the YES prompt |
| `-NoFileDate` | Don't use Last Modified; undated files go to `Unknown date` |
| `-NoRecurse` | Only sort files directly in `-Path` |
| `-Extensions '.jpg','.mp4'` | File types to include (default: common photo, RAW and video types) |
| `-MonthFormat Number\|Name\|Flat` | `2023\05`, `2023\05 - May` (default) or `2023-05` |
| `-LogPath <file>` | Where to save the CSV log (default: in the destination) |
| `-UndoLog <file>` | Move files from an earlier run back where they came from |

Works without admin and needs no extra modules. Last Modified can be the date a file was copied rather than taken, so check the "Date source" counts in the preview.

---

### Find-OldLargeFiles.ps1

Answers "what's eating space that I haven't touched in months?" It walks your Downloads, Desktop, Documents, Videos and Pictures (or folders you pass) and lists files that are both older than a cutoff (default 90 days by LastWriteTime) and larger than a size floor (default 50 MB). With no switches it only shows a summary by folder, a breakdown by file type (top extensions by size), the largest matches and plain-English findings (for example installers and archives that are often safe to archive).

OneDrive Files On-Demand cloud-only placeholders are **skipped by default** so their logical cloud size is not counted as freeable local space and moving them does not force a download — pass `-IncludeCloudOnly` to include them (the Summary and Findings report how many were skipped).

`-MoveTo` relocates matches into an archive folder after you type YES, keeping relative paths, never overwriting, and writing a CSV move log (default `<MoveTo>\Find-OldLargeFiles-<time>.csv`, or `-LogPath`) so `-UndoLog` can reverse the run. `-Clean` sends matches to the **Recycle Bin** after YES; add `-Permanent` with `-Clean` for a real delete. Junctions are skipped so linked folders aren't walked twice.

```powershell
# Preview (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-OldLargeFiles.ps1"

# Stricter cutoffs and a CSV of every match
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-OldLargeFiles.ps1" -OlderThanDays 180 -MinSizeMB 100 -CsvPath "$env:USERPROFILE\Desktop\old-large.csv"

# Move old installers and archives from Downloads onto another drive
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-OldLargeFiles.ps1" -Path "$env:USERPROFILE\Downloads" -Extensions '.iso','.zip','.exe','.msi' -MoveTo D:\Archive\OldDownloads

# Undo a previous -MoveTo run
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-OldLargeFiles.ps1" -UndoLog D:\Archive\OldDownloads\Find-OldLargeFiles-20261106-0900.csv

# Send matches to the Recycle Bin (recoverable)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-OldLargeFiles.ps1" -Clean
```

| Switch | What it does |
|---|---|
| `-Path 'a','b'` | Folders to scan (default Downloads, Desktop, Documents, Videos, Pictures) |
| `-OlderThanDays <n>` | Only files last changed at least this many days ago (default 90; 0 = ignore age) |
| `-MinSizeMB <n>` | Only files at least this many MB (default 50; 0 = any size) |
| `-Top <n>` | How many largest files to show on screen (default 40; CSV still has all) |
| `-Extensions '.iso','.zip'` | Only these file types |
| `-Exclude 'a','b'` | Folder names to skip (default `node_modules`, `.git`, `AppData`, recycle/system folders) |
| `-IncludeCloudOnly` | Include OneDrive cloud-only placeholders (skipped by default) |
| `-MoveTo <folder>` | Move matches into this archive folder after typing YES; writes a CSV move log |
| `-LogPath <file>` | Where to write the `-MoveTo` CSV log (default under `-MoveTo`) |
| `-UndoLog <file>` | Reverse a previous `-MoveTo` run from its CSV log (asks YES; never overwrites) |
| `-Clean` | Send matches to the Recycle Bin after typing YES |
| `-Permanent` | With `-Clean` only: permanently delete instead of Recycle Bin |
| `-Force` | With `-MoveTo`, `-Clean` or `-UndoLog`, skip the YES prompt |
| `-CsvPath <file>` | Export every match to CSV |

Works without admin. Preview changes nothing; `-MoveTo` refuses an archive path that overlaps a scanned folder; `-UndoLog` never overwrites an existing file at the original path.

### Find-AppLeftovers.ps1

Uninstallers often leave settings, caches and logs behind. After a few years, `%LOCALAPPDATA%`, `%APPDATA%` and `C:\ProgramData` can hold gigabytes of folders that belong to apps that are long gone. This script lists the top-level folders in those places and in Program Files. It then checks each one against what is still on the PC: installed programs, Store apps, services, startup entries and scheduled tasks.

Folders that match nothing and aren't part of Windows are sorted into **High** (nothing inside changed in 180 days), **Empty** and **Medium** (changed recently, so it could be a portable app or a launcher's data). It also finds Start Menu and Desktop shortcuts (yours and the all-users / Public ones) whose target file or folder is gone. The report ends with the total space you could free from High and Empty folders plus those broken shortcuts. Matching is by name, so read the list before you remove anything.

```powershell
# List likely leftovers in AppData, ProgramData and Program Files, plus broken shortcuts
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-AppLeftovers.ps1"

# Only your own AppData, stricter age cutoff, and show what each kept folder matched
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-AppLeftovers.ps1" -Scope Roaming,Local -Days 365 -ShowMatched

# Only leftovers of at least 10 MB that have not changed in a year, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-AppLeftovers.ps1" -MinSizeMB 10 -OlderThanDays 365 -CsvPath "$env:USERPROFILE\Desktop\leftovers.csv"

# Review High and Empty folders and broken shortcuts one by one and send the ones you pick to the Recycle Bin
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-AppLeftovers.ps1" -Recycle
```

| Switch | What it does |
|---|---|
| `-Days <1-3650>` | Days with no changes before a folder counts as High (default 180) |
| `-MinSizeMB <n>` | Hide leftover folders smaller than this (default 1); empty folders and broken shortcuts always show |
| `-OlderThanDays <n>` | Only show leftover folders and broken shortcuts whose newest item is older than this many days (default 0, off) |
| `-Scope <list>` | Which folder locations to check: any of `Roaming`, `Local`, `LocalPrograms`, `ProgramData`, `ProgramFiles` (default: all). Shortcuts are always checked |
| `-ShowMatched` | Also list the folders that were kept and which app, publisher or path they matched |
| `-CsvPath <file>` | Export every folder checked, with verdict, size and match, plus every broken shortcut, to a CSV (slower: sizes every folder) |
| `-Recycle` | After the report, ask y/N for each High or Empty folder and each broken shortcut and send the ones you approve to the Recycle Bin |

Read-only unless you use `-Recycle`, and even then nothing is permanently deleted: each folder or shortcut needs its own "y" and goes to the Recycle Bin. It never follows or removes junctions and links, and makes no network calls. Works without admin. Some ProgramData and Program Files sizes show as "partial", and `-Recycle` skips folders you don't have rights to.

### Find-DuplicateFiles.ps1

Answers "how many copies of the same photos, videos and installers do I have?" It scans your Downloads, Desktop, Documents, Pictures, Videos and Music (or the folders you name) and finds files that are byte-for-byte identical, even when the names differ.

- **Summary:** files compared, duplicate groups, extra copies and the space you'd get back.
- **By folder / by type:** where the extra copies live and which file types waste the most space.
- **Groups:** the biggest duplicate groups, with the copy that would be kept (KEEP) and the extras.
- **Findings:** plain-English notes, such as "(1)" and "- Copy" files from downloading twice, duplicates in Downloads, and photos imported twice.

It matches by size, then a quick hash of the first 64 KB, then a full SHA-256, so only true copies count. One copy in each group is always kept: the oldest by default, or the one inside a folder you name with -PreferPath. OneDrive cloud-only files and junctions are skipped, so nothing gets downloaded or counted twice.

```powershell
# Preview (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1"

# Photos and videos across two libraries, keep the D:\Photos copy, save a CSV
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -Path D:\Photos,"$env:USERPROFILE\Pictures" -Extensions '.jpg','.jpeg','.heic','.png','.mp4' -PreferPath D:\Photos -CsvPath "$env:USERPROFILE\Desktop\dupes.csv"

# Move the extra copies to another drive (writes a log for undo)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -MoveTo E:\DuplicateHolding

# Undo a previous -MoveTo run
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -UndoLog E:\DuplicateHolding\Find-DuplicateFiles-20261215-0900.csv

# Send the extra copies to the Recycle Bin (recoverable)
powershell -ExecutionPolicy Bypass -File ".\01_Organization\Find-DuplicateFiles.ps1" -Clean
```

| Switch | What it does |
|---|---|
| `-Path 'a','b'` | Folders to scan (default Downloads, Desktop, Documents, Pictures, Videos, Music) |
| `-MinSizeKB <n>` | Ignore files smaller than this (default 100) |
| `-Extensions '.jpg','.mp4'` | Only these file types |
| `-Exclude 'a','b'` | Folder names to skip (default `node_modules`, `.git`, `AppData`, recycle/system folders) |
| `-Keep Oldest|Newest|ShortestPath` | Which copy in each group to keep (default Oldest, by creation date) |
| `-PreferPath 'a','b'` | Always keep the copy inside these folders when a group has one |
| `-Top <n>` | How many groups to list on screen (default 25; CSV has all) |
| `-CsvPath <file>` | Save one row per duplicate file (group, KEEP or extra, size, dates, path, SHA-256) |
| `-MoveTo <folder>` | Move the extra copies here after typing YES; writes a CSV move log |
| `-LogPath <file>` | Where to write the `-MoveTo` log (default inside `-MoveTo`) |
| `-UndoLog <file>` | Put files from a previous `-MoveTo` run back (never overwrites) |
| `-Clean` | Send the extra copies to the Recycle Bin after typing YES |
| `-Force` | With `-MoveTo`, `-Clean` or `-UndoLog`, skip the YES prompt |

Works without admin and makes no network calls. Preview changes nothing; the kept copy is never touched, each file is re-checked (still there, same size, kept copy still present) right before it is moved or recycled, and `-MoveTo` refuses a folder inside one you're scanning.

---

## 02_Performance

### Get-StartupImpact.ps1

A read-only answer to "why does my PC take so long to start?" It lists everything that launches with Windows: startup apps from the registry and Startup folders (with their on/off state from Settings), non-Microsoft scheduled tasks that run at logon or boot, and non-Microsoft auto-start services. For each one that's running it shows CPU time, disk I/O and memory, and rates it High, Medium or Low using Task Manager's cut-offs. It also shows your last boot and whether Fast Startup is on. Run it as admin to add recent boot times and the apps and services Windows itself logged as slowing down boot. It ends with a short list of high-impact startup apps you could turn off.

```powershell
# Quick report
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-StartupImpact.ps1"

# Everything, including disabled items, saved to a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-StartupImpact.ps1" -All -CsvPath "$env:USERPROFILE\Desktop\startup.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also show disabled startup apps and items that aren't running |
| `-Days <n>` | Days of boot history to read when run as admin (default 30) |
| `-CsvPath <file>` | Export the full startup list to CSV |

CPU and disk are totals since each app launched, so apps left open all day can rate higher than Task Manager shows. Works without admin; run as admin for boot history and SYSTEM services. **Changes nothing.**

### Clear-TempAndCache.ps1

Shows how much space your temp folders and caches are using, and clears them only when you ask. It covers your temp folder, C:\Windows\Temp, the Edge, Chrome, Brave and Firefox caches (all profiles, cache only, never cookies, history or passwords), Explorer's thumbnail cache, crash dumps and error reports, the Delivery Optimization cache, and the Windows Update download cache. Only files older than two days are counted, so nothing an app is using right now gets touched. Run it with no switches for a size report; add `-Clean` to delete, and it asks you to type YES first.

```powershell
# Preview: how much each location uses (deletes nothing)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Clear-TempAndCache.ps1"

# Clean just your temp folder and browser caches
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Clear-TempAndCache.ps1" -Clean -Include UserTemp,Edge,Chrome

# As admin: clean everything, closing browsers first
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Clear-TempAndCache.ps1" -Clean -CloseBrowsers
```

| Switch | What it does |
|---|---|
| `-Clean` | Delete the files found (asks you to type YES first) |
| `-Force` | With `-Clean`, skip the YES prompt |
| `-Include <names>` | Only these locations: UserTemp, WindowsTemp, Edge, Chrome, Brave, Firefox, ThumbCache, CrashDumps, DeliveryOpt, WindowsUpdate |
| `-Exclude <names>` | Skip these locations |
| `-OlderThanDays <n>` | Only files older than this many days (default 2; 0 means anything not locked) |
| `-CloseBrowsers` | With `-Clean`, close open browsers so their caches can be cleared; otherwise open browsers are skipped |

Preview works without admin. Cleaning C:\Windows\Temp, Delivery Optimization and the Windows Update cache needs admin, and the Windows Update clean briefly stops and restarts the Windows Update and BITS services. Files in use are skipped. Deleted files don't go to the Recycle Bin, but everything here is a cache that Windows and your apps rebuild.

### Get-PowerReport.ps1

Shows how your PC is set up for power in one place: the active power plan and Windows 11 power mode, when the screen turns off and the PC sleeps or hibernates (plugged in and on battery), which sleep states it supports, Fast Startup, wake timers, which devices can wake it and what woke it last, and the CPU minimum and maximum. On a laptop it also shows battery charge, health (today's full capacity compared to when it was new) and charge cycles. It finishes with a short list of things worth changing, like a CPU capped below 100%, a laptop that never sleeps on battery, or a worn battery. It changes no settings.

```powershell
# Power plan, sleep settings, battery health and findings
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-PowerReport.ps1"

# Also save Windows' detailed battery report to the Desktop and open it
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-PowerReport.ps1" -BatteryReport -Open
```

| Switch | What it does |
|---|---|
| `-BatteryReport` | Also create Windows' detailed battery report (HTML, with capacity and usage history). Laptops only |
| `-OutputPath <folder>` | Where to save the battery report (default: your Desktop) |
| `-Open` | With `-BatteryReport`, open the report in your browser |

Works without admin. Run as administrator to also see which apps or drivers are keeping the PC awake right now. Desktops without a battery skip the battery checks.

### Get-ResourceHogs.ps1

Answers "why is my PC slow right now?" It watches every running app for about 30 seconds, then shows the top CPU users (averaged over the whole sample, not a single moment like Task Manager), the biggest memory users, and the apps reading and writing the most data. Processes with the same name are added together, so all your browser processes show as one row. It also shows overall CPU, memory, commit charge and disk activity, and ends with a short list of findings, like one app using most of the CPU, low free memory, or a disk that's constantly busy. It stops nothing and changes no settings.

```powershell
# Watch for 30 seconds and show the top 10 in each list
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ResourceHogs.ps1"

# Show each process separately, with its process ID
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ResourceHogs.ps1" -PerProcess

# Watch for a minute and save everything to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ResourceHogs.ps1" -Seconds 60 -CsvPath "$env:USERPROFILE\Desktop\hogs.csv"
```

| Switch | What it does |
|---|---|
| `-Seconds <n>` | How long to watch, 5 to 600 seconds (default 30) |
| `-Top <n>` | Rows in each list (default 10) |
| `-PerProcess` | Show each process separately instead of adding up processes with the same name |
| `-CsvPath <file>` | Export every app (or process) with CPU, memory and I/O to CSV |

Works without admin. Run as administrator to include a few protected system processes in the CPU list. Tip: start it, then do whatever feels slow so it shows up in the sample.

### Get-DiskHealth.ps1

A read-only answer to "is my disk dying or full?" It lists each physical disk (model, SSD/HDD, size, bus type, health and operational status — including Predictive Failure / Pred Fail when Windows reports them), every volume with size and free space, and flags drives that are low on space (default: 15% free or under 20 GB).

For each disk it also reports **age** and **updates**:
- **Age** prefers SMART-style `PowerOnHours` from `Get-StorageReliabilityCounter` (shown as days/years powered on). If those counters are missing, it falls back to when Windows first installed/saw the disk via PnP install date, and labels that source clearly (that is not power-on age).
- **Firmware** revision from `Get-PhysicalDisk` / `Get-Disk` / `Win32_DiskDrive`.
- **Firmware updated**: Windows almost never exposes a disk firmware flash date, so this is reported as n/a rather than guessed.
- **Storage driver** version and driver date from `Win32_PnPSignedDriver` matched to the disk's PnP id (this is the Windows driver package date, not a firmware flash).

When Windows exposes them, reliability counters show temperature (and max), wear percent, read/write errors including uncorrected counts, power-on hours and start/stop cycles. These are Windows' SMART-style counters, not a full vendor SMART dump — classic reallocated/pending sector attributes are only visible when the driver surfaces them through those error fields. With `-Path` it lists the largest top-level folders on that drive (a light check only — use Survey-Drive.ps1 for a deep survey). It ends with plain-English findings for Warning / Unhealthy / Failed / Predictive Failure disks, high wear, temperature, corrected and uncorrected I/O errors, and tight free space.

```powershell
# Quick health, age, firmware and free-space report
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DiskHealth.ps1"

# Also list the biggest folders on C:\, and save everything to a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DiskHealth.ps1" -Path C:\ -Top 15 -CsvPath "$env:USERPROFILE\Desktop\disk-health.csv"
```

| Switch | What it does |
|---|---|
| `-WarnPercent <n>` | Flag volumes at or below this free-space percent (default 15) |
| `-WarnGB <n>` | Also flag volumes with under this many GB free (default 20; 0 disables) |
| `-Path <drive or folder>` | Measure the largest top-level folders under this path |
| `-Top <n>` | How many folders to show with `-Path` (default 10) |
| `-CsvPath <file>` | Export disks, age/firmware, volumes and folders to CSV |

Works without admin; run as admin to unlock temperature, wear, error and power-on-hour counters on more disks. **Changes nothing.**

### Get-CrashHistory.ps1

Answers "why does my PC keep crashing or restarting?" It reads the System and Application event logs and puts every problem from the last 30 days in one place. Blue screens are listed with their stop code and a short meaning (for example `0x0000009F DRIVER_POWER_STATE_FAILURE`, a driver failing sleep or wake). Unexpected shutdowns are split into crashes and plain power losses, so you can tell a bad driver from a tripped breaker or a held power button. App crashes and hangs are grouped by app, with how often and when each last happened and which module crashed; when the same DLL crashes several different apps, it gets called out, because that usually points at a graphics driver, overlay or antivirus add-on. It also lists WHEA hardware errors (CPU, memory, PCIe) and disk errors like bad blocks or retried reads, shows the Reliability Monitor stability score, and ends with a numbered list of what to look at first.

```powershell
# Last 30 days: summary, each problem type and findings
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-CrashHistory.ps1"

# Look back 90 days and print every individual event
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-CrashHistory.ps1" -Days 90 -ShowEvents

# Save every event to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-CrashHistory.ps1" -CsvPath "$env:USERPROFILE\Desktop\crashes.csv"
```

| Switch | What it does |
|---|---|
| `-Days <n>` | How many days back to look, 1 to 365 (default 30) |
| `-Top <n>` | Rows in the app crash list (default 10) |
| `-ShowEvents` | Also print every event found, newest first |
| `-CsvPath <file>` | Export every event (time, type, source, app, details) to CSV |

Works without admin. Run as administrator to also list the minidump files in `C:\Windows\Minidump`, which a tool like WinDbg or BlueScreenView can open to name the driver behind a blue screen. **Changes nothing** and makes no network calls. For a timeline view of the same data, run `perfmon /rel` to open Reliability Monitor.

### Get-DriverReport.ps1

Answers "is a driver behind this?" when Wi-Fi drops, audio crackles, the screen stutters or a USB device stops working. It lists every device with a yellow "!" in Device Manager, with the error code and a short meaning (for example code 43, the device reported a problem and was stopped). It shows the version, date and maker of the drivers that matter most: graphics, network, audio, storage, Bluetooth, chipset, camera and Windows Hello sign-in. It flags third-party drivers older than 5 years and any unsigned drivers. Microsoft's built-in drivers are left out of the "old" list by default, because many carry a placeholder 2006 date and are fine. It also reads the third-party packages in the driver store (`C:\Windows\INF\oem*.inf`), counts the ones no connected device uses, and points out older copies that a newer package from the same maker has probably replaced. For those it prints the `pnputil /delete-driver` command but never runs it. Last, it checks whether a policy stops Windows Update from delivering drivers, and ends with a numbered list of what to fix first.

```powershell
# Problem devices, key drivers, old and unsigned drivers, and findings
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DriverReport.ps1"

# Flag drivers older than 3 years and print every driver in use
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DriverReport.ps1" -OlderThanYears 3 -ShowAll

# Save every driver in use to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DriverReport.ps1" -CsvPath "$env:USERPROFILE\Desktop\drivers.csv"
```

| Switch | What it does |
|---|---|
| `-OlderThanYears <n>` | Flag third-party drivers older than this, 1 to 20 (default 5) |
| `-Top <n>` | Rows in the old drivers and driver store lists (default 15) |
| `-IncludeMicrosoft` | Also count Microsoft's built-in drivers as old |
| `-ShowAll` | Also print every driver in use (device, class, maker, version, date, signed) |
| `-CsvPath <file>` | Export every driver in use with its old and unsigned flags to CSV |

Works without admin and needs no extra modules. **Changes nothing** and makes no network calls. An unused driver package can still be needed for something you only plug in now and then, like a printer or a dock, so remove only the ones listed as replaced.

### Find-Bloatware.ps1

A new Windows 11 PC, or one that just took a feature update, comes with apps most people never open: Candy Crush and Solitaire pinned to Start, TikTok and Disney+ promos, News, Weather and Tips, a McAfee or Norton trial, and the PC maker's own utilities. Some sit in the background using memory, and Windows keeps quietly adding more. This script lists what's there and tells you what's safe to remove.

Each app is sorted into **Safe to remove** (games, promos and ad-supported apps), **Optional** (Microsoft extras that are fine to remove if you don't use them, such as News, Weather, Tips, Clipchamp, Maps, Feedback Hub and personal Teams) or **Check first** (things some people rely on: Xbox apps needed for Game Pass and some PC games, Phone Link, Dolby Access, OEM utilities like HP Support Assistant, Dell SupportAssist and Lenovo Vantage that deliver driver and BIOS updates, and trial antivirus that may be your only antivirus). For Store apps it shows the size of the install folder and whether the app is running right now. Desktop trialware and OEM bundles from Programs and Features are listed with their size. Run as admin to also see apps provisioned for every new account, which come back for each new user even after you remove your own copy. Last, it checks the settings that let Windows install suggested apps without asking, show suggestions in Start, tips notifications, the "welcome experience" after updates, lock screen fun facts and Widgets, then ends with a numbered list of what to do first.

```powershell
# Report only (nothing is changed)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Find-Bloatware.ps1"

# Show every removable Store app, not just known bloatware, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Find-Bloatware.ps1" -All -CsvPath "$env:USERPROFILE\Desktop\apps.csv"

# Pick which Store apps to remove, one by one
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Find-Bloatware.ps1" -Remove
```

| Switch | What it does |
|---|---|
| `-All` | List every removable Store app for your account, not just known bloatware (framework, resource and system packages are always skipped) |
| `-NoSize` | Skip measuring each app's install folder (faster) |
| `-Remove` | After you type YES, asks about each matched Store app (y/N) and removes the ones you pick for your account only; they can be reinstalled from the Microsoft Store |
| `-CsvPath <file>` | Export every app and setting found, with level, size, note and the command or click path to remove or turn it off |

Read-only unless you pass `-Remove`. Even then it only removes Store apps for your own account, the same as right-click > Uninstall in Start. It never removes provisioned packages, desktop programs or system packages, and never changes a setting; for those it prints the command or Settings click path for you to use yourself. Makes no network calls. A mock test (`Test-Find-Bloatware.ps1`) checks the report and the removal prompts without touching real apps.

### Get-HiddenSpaceReport.ps1

For when C: is nearly full and you can't see what's using it. Most of that space usually hides in a few places File Explorer doesn't show: the hibernation and page files, restore points, a leftover Windows.old, a WSL or Docker virtual disk that grew and never shrank, an old iPhone backup, a huge Outlook mail cache, or package and AI model caches. This script measures each of them, then lists what's worth shrinking with the exact setting or command to do it. It doesn't follow junctions or count OneDrive cloud-only files, and it never prints Outlook file names (they're usually your email address).

Findings cover: low free space, a full-size hibernation file, a page file set by hand far bigger than what's been used, System Restore using over 10 GB, Windows.old and upgrade temp folders, a component store Windows says needs cleanup, a large search index, hang dumps and runaway CBS logs, a Recycle Bin over 1 GB, virtual disks over 10 GB, iPhone backups not updated in six months, Outlook caches over 10 GB or unused for six months, and any developer or model cache over 2 GB. Temp files, browser caches and the Windows Update cache are covered by Clear-TempAndCache.ps1.

```powershell
# See where the hidden space went (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-HiddenSpaceReport.ps1"

# As admin: also measure restore points and the real size of WinSxS
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-HiddenSpaceReport.ps1" -AnalyzeComponentStore

# Show every row, even small ones, and save them to a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-HiddenSpaceReport.ps1" -All -CsvPath "$env:USERPROFILE\Desktop\hidden-space.csv"
```

| Switch | What it does |
|---|---|
| `-Drive <letter>` | Drive to check for system files, restore points and upgrade leftovers (default: the Windows drive) |
| `-MinMB <n>` | Hide rows smaller than this many MB (default 100) |
| `-All` | Show every row, including small ones and places not found on this PC |
| `-AnalyzeComponentStore` | As admin, run DISM's read-only component store analysis (takes a minute or two) |
| `-CsvPath <file>` | Export every row: group, item, path, size, files, status, note and fix |

Read-only: it deletes nothing, changes no settings and makes no network calls; every fix is printed for you to run yourself. Without admin, System Restore, reserved storage, the component store and a few Windows folders show as "Admin needed" or partly measured.

### Get-MemoryReport.ps1

Answers "is my RAM enough, set up right and healthy?" before you buy more memory or after a "your computer is low on memory" warning. It lists each stick with its slot, size, maker, part number, DDR type and rated vs running speed (serial numbers are never read out), shows how many slots are free and the most the board supports, and hints whether the memory runs in single or dual channel. It compares installed and usable memory, shows what's in use, committed, cached and compressed right now, reads the page file setup and how full it has been since boot, and lists the apps holding the most memory. Last, it checks the event logs for Windows Memory Diagnostic results, low virtual memory warnings (with the apps that used the most each time), WHEA memory errors and apps that crashed out of memory, and ends with a numbered list of what to fix.

Findings cover: 8 GB or less with high commit, commit charge near the limit, low available memory, low virtual memory warnings, Memory Diagnostic errors (or no run on record), WHEA memory errors, out-of-memory crashes, a single stick or sticks sharing one channel, mismatched sticks, memory running well below its rated speed (XMP/EXPO off), free slots for an upgrade with the board's maximum, a page file that's off, tiny or nearly full, memory compression turned off, and a large amount reserved by hardware. For a live view of which app keeps growing, use Get-ResourceHogs.ps1; blue screens are covered by Get-CrashHistory.ps1.

```powershell
# RAM sticks, current use, page file, top apps, health history and findings
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-MemoryReport.ps1"

# Look back a year and print every memory event found (as admin, also shows the memory compression setting)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-MemoryReport.ps1" -Days 365 -All

# Show the top 20 apps and save everything to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-MemoryReport.ps1" -Top 20 -CsvPath "$env:USERPROFILE\Desktop\memory.csv"
```

| Switch | What it does |
|---|---|
| `-Days <n>` | How many days of event logs to check, 1 to 3650 (default 90) |
| `-Top <n>` | Apps in the top memory list, 1 to 100 (default 10) |
| `-All` | Also print every memory event found (test results, low memory warnings, WHEA memory errors, out-of-memory crashes), newest first |
| `-CsvPath <file>` | Export sticks, top apps, events, summary values and findings to one CSV with a Section column |

Read-only: it changes no settings, makes no network calls and never starts the memory test itself; to test the RAM, run `mdsched.exe` and pick "Restart now and check for problems". Without admin, the memory compression setting shows as "Admin needed".

### Get-ThermalReport.ps1

Answers "why does my PC get slow after it's been working for a while?" Laptops and small desktops slow the CPU down when they get too hot or when power is limited, and Windows doesn't tell you. This script watches the CPU for 15 seconds (or `-Seconds`) and shows its actual speed as a percentage of its rated speed (above 100% means turbo), how busy it was, and whether the speed fell as the load went on. It lists every thermal zone Windows exposes with its temperature and "passive limit" (below 100% means Windows is throttling the CPU to cool it), and marks zones whose value never changes as probable placeholders.

It also counts how often firmware limited the CPU speed in the last 7 days (or `-Days`) and for how long, plus any thermal warnings Windows logged, and checks the power settings that quietly cap speed: the power plan's maximum and minimum processor state, the Windows power mode (Best power efficiency, Balanced, Best performance) and whether you're on battery. If an NVIDIA GPU is present it adds GPU temperature, load and clock from `nvidia-smi`. It starts with a summary and ends with numbered findings and what to do about each. Throttling only shows under load, so run it during a game or big job, or add `-Stress` to keep every core busy during the sample.

```powershell
# Watch the CPU for 15 seconds and check the last week of throttling
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ThermalReport.ps1"

# Load every core for a minute and see whether the CPU slows down as it heats up
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ThermalReport.ps1" -Stress -Seconds 60

# Check a month of history and save everything to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ThermalReport.ps1" -Days 30 -CsvPath "$env:USERPROFILE\Desktop\thermal.csv"
```

| Switch | What it does |
|---|---|
| `-Seconds <5-120>` | How long to watch the CPU (default 15) |
| `-Days <1-365>` | How many days of the System log to check for throttling (default 7) |
| `-Stress` | Keep every logical core busy during the sample so throttling shows up; stops on its own when the sample ends, even on Ctrl+C |
| `-CsvPath <file>` | Save every sample, thermal zone, history count, power setting and finding to a CSV |

Read-only: it changes no settings, makes no network calls and writes nothing unless you pass `-CsvPath`. Fixes are printed as suggestions only. Works without admin; as administrator it also tries `MSAcpi_ThermalZoneTemperature` when the temperature counters are missing. Thermal zones are what the motherboard reports to Windows and are often not the CPU core temperature (some PCs report a fixed placeholder), so the speed and throttling numbers are the main signal. With `-Stress`, expect the fans to spin up.

### Get-ContextMenuReport.ps1

Answers "why is right-click in File Explorer slow, hanging, or full of junk?" Archive tools, cloud sync apps, graphics programs and antivirus all add entries to the right-click menu, and each one loads its own DLL into Explorer when you right-click. A DLL that is slow, broken or left behind by an app you uninstalled can make the menu lag or crash Explorer.

The script reads the right-click registrations in the registry and lists three kinds of entries:

- **Menu entries (shell extensions):** context menu handlers for all files, files and folders, folders, folder backgrounds and drives. `-AllFileTypes` also scans handlers registered for single file types such as `.zip` or `.pdf`.
- **Menu commands (registry verbs):** plain registry commands such as "Open with Editor". Windows' own built-in commands are hidden unless you pass `-ShowBuiltIn`.
- **Icon overlays:** the small badges on icons (sync status, shortcuts). Windows loads at most 15 overlay handlers, in alphabetical order with leading spaces first, so any extras never show up.

For each entry it finds the program file behind it (through its CLSID, command line or `DelegateExecute`) and checks whether the file still exists, whether it's digitally signed and by whom, whether it sits in Temp, Downloads, a user profile, Public or a network share, and whether Windows has it on its blocked shell extensions list. It also tells you whether you get the Windows 11 right-click menu or the classic full menu, and whether a policy makes Explorer load only approved shell extensions. Each row is rated **OK**, **Info**, **Warn** or **Risk**, and numbered findings come last, worst first.

```powershell
# Right-click menu report
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ContextMenuReport.ps1"

# Also scan single file types, show built-in Windows commands, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ContextMenuReport.ps1" -AllFileTypes -ShowBuiltIn -CsvPath "$env:USERPROFILE\Desktop\context-menu.csv"
```

| Switch | What it does |
|---|---|
| `-AllFileTypes` | Also list context menu handlers registered for single file types (for example `.zip`, `.pdf`) under `HKEY_CLASSES_ROOT` and `SystemFileAssociations` |
| `-ShowBuiltIn` | Also show Windows' own built-in menu commands (Open, Print, Pin to Start and so on) |
| `-CsvPath <file>` | Save every entry with its status, program file, signature and issues to a CSV |

Read-only: it never changes the registry or turns menu entries on or off, makes no network calls, and writes nothing unless you pass `-CsvPath`. Works without admin. Fixes are printed as suggestions; if you remove a leftover registry key yourself, export it first. Entries that newer Store-style apps add to the Windows 11 menu through their app package aren't stored in these registry keys, so they aren't listed.

### Get-SleepWakeHistory.ps1

Answers "why did my PC wake up at 3 AM?", "why is my laptop warm and drained in my bag?" and "why does it wake right back up after I put it to sleep?". It reads the System log and lists every sleep and wake in the last week: when the PC went to sleep and why (idle timeout, lid or power button, an app), how long it slept, and what woke it. Each wake is sorted into **You** (keyboard, mouse, lid, power button), **Timer** (a scheduled task, named), **Network**, **USB device**, **Power source** or **Unknown**. Modern Standby laptops are covered too.

- **Sleep setup:** classic sleep (S3) or Modern Standby, whether hibernate is available, and whether wake timers are allowed plugged in and on battery.
- **Summary and wake sources:** how often the PC slept, total time asleep, wakes by you versus on its own, wakes at night (11 PM - 6 AM), and wakes less than 2 minutes after sleeping, plus each wake source with its count and last time.
- **What can wake it now:** active wake timers (as admin), enabled scheduled tasks set to "Wake the computer to run this task" (non-Microsoft ones marked), the Automatic Maintenance wake setting, devices armed to wake the PC, and network adapters with Wake on Magic Packet or Wake on Pattern.

It ends with numbered findings, worst first, each with a fix to apply yourself. On a Modern Standby laptop it also points you to the built-in sleep study for overnight battery drain. For sleep settings and what is keeping the PC awake right now, run Get-PowerReport.ps1.

```powershell
# Last 7 days of sleep and wake, plus what can wake the PC now
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SleepWakeHistory.ps1"

# A month of history, every sleep listed, saved to a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SleepWakeHistory.ps1" -Days 30 -ShowAll -CsvPath "$env:USERPROFILE\Desktop\sleep.csv"
```

| Switch | What it does |
|---|---|
| `-Days <n>` | Days of sleep and wake history to read, 1-60 (default 7) |
| `-ShowAll` | List every sleep in the timeline instead of the 25 most recent |
| `-CsvPath <file>` | Save the timeline, wake sources, wake causes and findings to a CSV |

Works without admin; run as admin to also list active wake timers. Makes no network calls and writes nothing unless you pass `-CsvPath`. **Changes nothing.**

### Get-ScheduledTaskHealth.ps1

Answers "what is all this running in the background?", "why does a window flash up every few minutes?" and "is my backup task actually working?". Apps add scheduled tasks for updaters, backups, sync and telemetry, and many keep running, or failing, long after the app is gone.

- **Summary:** how many tasks there are from apps and from Windows, enabled, disabled, running now, failing, broken, run hourly or more often, and whether task history is on.
- **Failing:** tasks whose last run in the last 30 days ended in an error, with the result code and what it means.
- **Broken:** enabled tasks whose program, the script they hand to PowerShell, cmd, wscript or rundll32, or their working folder no longer exists.
- **Frequent:** tasks that repeat every hour or more often, and tasks that start at logon, at boot or when the PC goes idle.
- **History:** with the Task Scheduler history log on, runs, failures, time-limit stops and average and longest run time per task.

It ends with numbered findings, worst first, each with a fix to apply yourself. A failing task with backup, sync or copy in its name is rated Risk, and so is an app task that runs a program from a user, AppData or Temp folder as SYSTEM or with highest privileges. Windows' own tasks (under \Microsoft\) are counted and their failures summarised, but listed one by one only with -IncludeMicrosoft, because many of them "fail" harmlessly. If history is off, the report shows the command to turn it on yourself.

```powershell
# Health check of app-installed scheduled tasks over the last 30 days
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ScheduledTaskHealth.ps1"

# Include Windows' own tasks, last 7 days, everything saved to a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-ScheduledTaskHealth.ps1" -IncludeMicrosoft -Days 7 -CsvPath "$env:USERPROFILE\Desktop\tasks.csv"
```

| Switch | What it does |
|---|---|
| `-Days <n>` | How far back to look for failed runs and history, 1-90 (default 30) |
| `-IncludeMicrosoft` | Also list Windows' own tasks one by one |
| `-ShowAll` | Show every row in each list instead of the first 25 |
| `-CsvPath <file>` | Save one row per task (state, last run and result, program, triggers, run as, history, issues) to a CSV |

Works without admin; run as admin to include tasks owned by SYSTEM and other accounts and to read the history log. Makes no network calls and writes nothing unless you pass `-CsvPath`. **Changes nothing.**

### Get-SearchIndexReport.ps1

Answers "why is Start menu search slow, missing files, or why is SearchIndexer.exe using so much CPU?" It looks at the Windows Search indexer from every angle and tells you what to fix.

- **Service:** whether Windows Search is installed, running and set to start, and whether a rebuild is still pending.
- **Indexer load:** CPU and memory of SearchIndexer, SearchProtocolHost and SearchFilterHost over a short sample.
- **Index size:** how big the index is (admin) and how much space is free on its drive. Windows pauses indexing when the drive is nearly full.
- **Mode and locations:** Classic or Enhanced, every folder you or an app added, and rules that point to a missing folder, a removable drive or a network share. Account IDs show as {SID}.
- **Policies and errors:** any Windows Search group policies, and warnings and errors from the last 14 days, with index corruption called out.
- **Findings:** plain-English problems with the fix to try.

```powershell
# Report (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SearchIndexReport.ps1"

# Longer CPU sample, 60 days of errors, every rule, save a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SearchIndexReport.ps1" -SampleSeconds 30 -Days 60 -All -CsvPath "$env:USERPROFILE\Desktop\search-index.csv"

# Open Indexing Options to add or remove folders
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SearchIndexReport.ps1" -OpenOptions

# Rebuild the index (admin PowerShell; asks you to type YES)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-SearchIndexReport.ps1" -Rebuild
```

| Switch | What it does |
|---|---|
| `-SampleSeconds <n>` | How long to watch indexer CPU and memory (default 10) |
| `-Days <n>` | Days of Windows Search events to read (default 14) |
| `-All` | Show every include and exclude rule and every event ID (default: only added or problem rules, top 10 events) |
| `-CsvPath <file>` | Save checks, locations, events and findings |
| `-OpenOptions` | Open the classic Indexing Options window after the report |
| `-Restart` | Restart the Windows Search service (admin, after YES) |
| `-Rebuild` | Delete and rebuild the index from scratch (admin, after YES); search is incomplete until it finishes |
| `-Force` | With `-Restart` or `-Rebuild`, skip the YES prompt |

Works without admin (the index folder size shows "Admin needed") and makes no network calls. The report only reads the service list, registry, performance counters and event log; nothing changes unless you pass `-Restart` or `-Rebuild` from an admin PowerShell and type YES.

### Get-DisplayReport.ps1

Answers "is my screen and graphics card set up right?" A 144 Hz monitor left at 60 Hz, a screen below its native resolution, or a PC stuck on "Microsoft Basic Display Adapter" are easy to miss, and this report finds each one.

- **Displays:** every active monitor with its name, size, cable type and year made; the current resolution, refresh rate, colour depth and scaling next to the highest it supports. It also notes when a higher refresh rate only works at a lower resolution, which usually means the cable or port is the limit.
- **Graphics cards:** dedicated memory, driver version and age, and any Device Manager error.
- **Settings:** hardware-accelerated GPU scheduling, Game Mode, background recording ("Record what happened"), variable refresh rate, optimizations for windowed games, Auto HDR, transparency and visual effects.
- **Per-app GPU:** apps set to Power saving or High performance in Settings > System > Display > Graphics, flagging entries for apps that are gone.
- **Findings:** each problem in plain English with the setting to change.

```powershell
# Report (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DisplayReport.ps1"

# List every supported resolution and refresh rate, save a CSV
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DisplayReport.ps1" -All -CsvPath "$env:USERPROFILE\Desktop\display.csv"

# Report, then open Advanced display settings to fix the refresh rate
powershell -ExecutionPolicy Bypass -File ".\02_Performance\Get-DisplayReport.ps1" -OpenSettings
```

| Switch | What it does |
|---|---|
| `-All` | List every resolution and refresh rate each monitor supports |
| `-CsvPath <file>` | Save displays, graphics cards, settings and findings (your user folder is written as %USERPROFILE%) |
| `-DriverAgeDays <n>` | Flag graphics drivers older than this many days (default 730) |
| `-OpenSettings` | Open Settings > System > Display > Advanced display after the report |

Works without admin and makes no network calls. It only reads Windows' display API, WMI and the registry and changes no settings; to fix something, follow the Fix line under each finding.

---

## 03_Utilities

### Block-Distractions.ps1

Blocks distracting and risky sites through the Windows hosts file. It works alongside PowerToys Hosts File Editor and only touches its own marked block, so reruns replace the block and `-Undo` removes it. Critical work domains (Microsoft, Google Workspace, GitHub, Apple, Dropbox, UniFi, Zoom and Slack) are protected and never blocked.

```powershell
# Preview (no changes)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Block-Distractions.ps1" -Company

# Apply (run Terminal as administrator)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Block-Distractions.ps1" -Company -Apply

# Remove the block
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Block-Distractions.ps1" -Undo -Apply
```

| Switch | What it blocks |
|---|---|
| `-Social` | Instagram, Facebook, TikTok, X, Snapchat, Reddit, Pinterest, Threads, Twitch, Kick, BeReal |
| `-Shopping` | Whatnot, Fanatics Live, TikTok Shop, Popshop, NTWRK, Temu, Shein |
| `-Adult` | ~330 major adult sites (`-AdultFromSource` adds ~77k more) |
| `-Security` | Known malware, phishing and scam sites (`-SecurityFromSource` adds ~74k more) |
| `-Proxies` | Free VPNs, web proxies and bandwidth-sharing "proxyware" |
| `-Piracy` | Torrent, crack and repack sites |
| `-Gambling` | Sportsbooks, DFS, online and sweepstakes casinos |
| `-Streaming` | Netflix, Hulu, Disney+, Max, Prime Video and more |
| `-Gaming` | Steam, Epic, Roblox, Battle.net, Discord and browser games |
| `-Crypto` | Exchanges, trading apps and meme-coin sites |
| `-YouTube` | All of YouTube (off by default; can't block only Shorts) |
| `-Company` | Workplace preset: everything above except YouTube |
| `-All` | Every category except YouTube |
| `-Custom 'a.com','b.net'` | Your own extra domains |

> **Heads up:** turn off "Secure DNS" (DNS-over-HTTPS) in Chrome, Edge, Brave and Firefox, or browsers will skip the hosts file. The huge `-FromSource` lists can slow down DNS on some PCs.

### Set-FocusMode.ps1

A simple on/off "focus" switch for social media. Running it with no switches toggles a clearly marked block in the Windows hosts file: if the block is missing, the listed sites are mapped to `0.0.0.0` and `::`; if it's already there, the block is removed. Only that marked block is changed, so your other hosts entries are left alone. Before the first change, a copy of the hosts file is saved next to it as `hosts.focus-backup` and is not overwritten later. The default list is Facebook, Instagram, Threads, X/Twitter, TikTok, Snapchat, Reddit, Pinterest, Tumblr and Twitch, including www / m / mobile variants and key app and CDN hostnames. YouTube, LinkedIn and Discord are optional because people often need them for work. For broader category blocklists (shopping, adult, gambling and so on) see `Block-Distractions.ps1`. The two scripts use different markers and can coexist; a site listed in both stays blocked until both blocks are removed.

```powershell
# Toggle focus on or off (run Terminal as administrator)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Set-FocusMode.ps1"

# Turn on, including YouTube
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Set-FocusMode.ps1" -On -IncludeYouTube

# Turn off
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Set-FocusMode.ps1" -Off

# Just check, no changes (admin not required)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Set-FocusMode.ps1" -Status

# Block now and automatically unblock in 45 minutes
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Set-FocusMode.ps1" -On -Minutes 45
```

| Switch | What it does |
|---|---|
| (none) | Toggle: add the focus block if it is missing, remove it if it is present |
| `-On` / `-Block` | Turn focus on (add or refresh the block) |
| `-Off` / `-Unblock` | Turn focus off (remove the block, and any timed unblock task) |
| `-Status` | Show whether the block is present, how many names it has, and which sites are in it. Changes nothing |
| `-IncludeYouTube` | Also block YouTube (hosts cannot block only Shorts) |
| `-IncludeLinkedIn` | Also block LinkedIn (off by default; many people need it for work) |
| `-IncludeDiscord` | Also block Discord (off by default; some teams use it for work) |
| `-Sites 'a.com','b.net'` | Extra domains to block |
| `-Exclude 'a.com'` | Leave these domains unblocked, even if they are in the default list |
| `-Minutes <n>` | After turning focus on, schedule a one-time task to run `-Off` in 1 to 1440 minutes |
| `-Elevate` | If you are not already elevated, relaunch as administrator (approval prompt) |

Needs an elevated Terminal to change the system hosts file; `-Status` does not. After a change, the script flushes the DNS cache — restart your browsers too, and close already-open tabs or apps, which may keep using a connection. **Secure DNS (DNS over HTTPS) in Chrome, Edge or Firefox can skip the hosts file**; turn it off if a site still loads. This script does not change browser settings. Edit the arrays at the top of the script to change the default list.

### Test-HomeNetwork.ps1

A read-only network health check for the "is it my PC, the Wi-Fi, the router or the internet?" question. It lists active adapters with link speed, IP, gateway and DNS servers, reads Wi-Fi signal, band and channel, and pings your gateway, Cloudflare and Google DNS (plus anything you add) for latency, jitter and packet loss. It also times DNS lookups against each server you use and flags unexpected proxy settings, which can be a sign of adware or proxyware, and a hosts file large enough to be a blocklist. It ends with a plain-English list of anything that looks wrong.

```powershell
# Quick check
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Test-HomeNetwork.ps1"

# Longer test, also ping a NAS and find the path MTU
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Test-HomeNetwork.ps1" -Count 50 -Targets '192.168.1.20' -CheckMtu
```

| Switch | What it does |
|---|---|
| `-Count <n>` | Pings sent to each target (default 20) |
| `-Targets 'a','b'` | Extra hosts or IPs to ping, like a NAS, AP or another PC |
| `-DnsName <name>` | Name to look up when timing DNS servers (default www.microsoft.com) |
| `-NoInternet` | Skip the public targets and test only your local network |
| `-CheckMtu` | Find the largest packet that gets through without fragmenting |
| `-HostsWarnThreshold <n>` | Warn when the hosts file has more active entries than this (default 50) |
| `-JsonPath <file>` | Save all results to a JSON file |

Only talks to your gateway, your DNS servers, 1.1.1.1, 8.8.8.8 and targets you name. Works without admin. **Changes nothing.**

---

### Get-ActiveConnections.ps1

A read-only answer to "what is this PC talking to?" It lists every established TCP connection and groups them by program: how many go to the internet, how many stay on your LAN, whether the file is signed and by whom, and the path. Destinations are grouped by remote address and port so a browser with many tabs does not flood the list. Loopback (this PC talking to itself) is hidden unless you pass `-All`. It ends with findings: unsigned programs or programs running from AppData, Temp or Downloads that reach the internet, names that sound like Windows components but are not signed by Microsoft, and programs with an unusually large number of internet connections. This is a snapshot of who is connected, not a bandwidth measurement — see `Get-ListeningPorts.ps1` for inbound listeners and `Test-HomeNetwork.ps1` for latency and Wi-Fi.

```powershell
# Quick snapshot
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-ActiveConnections.ps1"

# Show each process separately, look up remote hostnames, and save every connection to a CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-ActiveConnections.ps1" -PerProcess -Resolve -CsvPath "$env:USERPROFILE\Desktop\connections.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also show loopback connections (this PC talking to itself) |
| `-IncludeOther` | Also include TCP states other than Established (for example SynSent or TimeWait). Listening sockets are left out |
| `-Resolve` | Look up a hostname for each remote address (queries your DNS servers; off by default) |
| `-PerProcess` | Show each process separately instead of adding up processes with the same name |
| `-Top <n>` | How many destination rows to show (default 40). The program list always includes every app |
| `-CsvPath <file>` | Export every connection to CSV |

Makes no network calls unless you pass `-Resolve`. Works without admin; run as admin for the paths and signatures of system processes. **Changes nothing.**

### Get-WifiSurvey.ps1

For "the Wi-Fi is slow or keeps dropping" when `Test-HomeNetwork.ps1` says the router and internet are fine. It asks the Wi-Fi adapter for a fresh scan and shows your connection (band, channel, signal as a percent and approximate dBm, link rate, Wi-Fi standard and the best standard your adapter supports), then every access point broadcasting your network name, such as the router, mesh nodes and extenders, with signal, band, channel and how busy each one reports its channel is. Next come all nearby networks sorted by signal, and a channel table for each band: on 2.4 GHz how many other networks overlap channels 1, 6 and 11 (weighted by signal), on 5 GHz how crowded each 80 MHz block is (DFS blocks marked, since they can pause for radar), and what's on 6 GHz.

It ends with plain-English findings: weak or fair signal, being on 2.4 GHz when your 5 GHz network is in range, staying on a far access point when a closer one is available, a busy channel, a 2.4 GHz channel other than 1, 6 or 11, a much less crowded channel, connecting with an older Wi-Fi standard than your adapter supports, a low link rate despite good signal, open, WEP or TKIP security, and an access point using your network name with weaker security (a misconfigured extender or a look-alike "evil twin"). Use `-WatchSeconds` while walking to the dead spot or while the Wi-Fi is acting up to log signal and link rate every few seconds, count dropouts and see when the PC roams between access points.

On Windows 11 24H2 and later, Windows only shows Wi-Fi details to command-line tools when Location is on (Settings > Privacy & security > Location: **Location services** and **Let desktop apps access your location**). The script tells you if that is blocking it and does not change the setting.

```powershell
# Survey (nothing is changed)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-WifiSurvey.ps1"

# Also watch the connection for 2 minutes
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-WifiSurvey.ps1" -WatchSeconds 120

# Save every access point (and watch samples) to CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-WifiSurvey.ps1" -WatchSeconds 60 -CsvPath "$env:USERPROFILE\Desktop\wifi.csv"
```

| Switch | What it does |
|---|---|
| `-WatchSeconds <n>` | Also sample your connection for this many seconds: signal, link rate, access point, dropouts and roams (default 0 = off) |
| `-Interval <n>` | Seconds between watch samples (default 2) |
| `-Top <n>` | Nearby access points to show on screen (default 30; CSV has all) |
| `-NoScan` | Don't ask the adapter for a fresh scan; use what Windows already has |
| `-CsvPath <file>` | Export every access point found; watch samples go to a second file ending in `-watch.csv` |

Read-only: it never changes settings, Wi-Fi profiles or adapters, never connects or disconnects, and never reads saved Wi-Fi passwords. The only thing it sends is the adapter's normal scan for nearby networks; nothing goes to the internet. Output parsing expects an English Windows display language.

### Get-NetworkDropHistory.ps1

Answers "why does my internet keep dropping?" after it happened. Test-HomeNetwork.ps1 checks the connection right now; this script reads what Windows already logged over the last 7 days (or `-Days`) and puts it on one timeline: Wi-Fi disconnects and the reason Windows gave, failed Wi-Fi connects, Ethernet link drops and adapter resets from your network driver, failures to get an address from the router (DHCP), DNS lookups that timed out, IP address conflicts, and the stretches when no network was connected at all.

Drops right before sleep or shutdown, while the PC is asleep, or right after it wakes are normal, so they're marked `(sleep)` and not counted. The report shows a summary, your adapters with link speed, driver date and whether Windows may turn them off to save power, a per-day bar chart, why Wi-Fi disconnected (out of reach / weak signal, roaming between access points, adapter or driver, sign-in, or you), connects, drops and failures per Wi-Fi network, the longest offline stretches and the most recent problems. It ends with findings, such as frequent weak-signal drops, a cable that keeps losing its link, a network that keeps refusing to connect, DNS timeouts while the connection stayed up, or most drops landing in the same hour of the day (often a router's scheduled reboot).

```powershell
# The last 7 days of network drops with findings
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-NetworkDropHistory.ps1"

# A month of history, saved to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-NetworkDropHistory.ps1" -Days 30 -CsvPath "$env:USERPROFILE\Desktop\network-drops.csv"

# Replace Wi-Fi names with "Network 1", "Network 2"... before sharing the output
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-NetworkDropHistory.ps1" -HideNetworkNames
```

| Switch | What it does |
|---|---|
| `-Days <n>` | How many days back to look, 1 to 60 (default 7) |
| `-Top <n>` | How many recent problems to list in the timeline (default 25) |
| `-IncludeSleep` | Also count drops around sleep, wake and shutdown |
| `-HideNetworkNames` | Show Wi-Fi names as "Network 1", "Network 2"... so the output is safe to share |
| `-CsvPath <file>` | Save every event and offline stretch to a CSV |

Read-only: it only reads local event logs, changes no settings, makes no network calls and writes nothing unless you pass `-CsvPath`. MAC addresses, IP addresses and device IDs are removed from event text, and the names that failed to resolve in DNS are never shown. Works without admin; if Windows won't let it read a log, it says so, and running as administrator includes it. Windows keeps a limited amount of each log, so on a busy PC the oldest days may be missing.

### Get-PathReport.ps1

PATH is the list of folders Windows searches when you type a command, and every installer adds to it while few clean up. This script reads the saved system and user PATH (with `%VARIABLES%` kept as written) in the order Windows searches them and rates each entry **OK**, **Info**, **Warn** or **Risk**:

- **Broken:** folders that no longer exist, `%VARIABLES%` that aren't set, empty entries, quotes, stray spaces and network paths that slow every command when you're offline.
- **Duplicates:** the same folder listed twice, even with different case or a trailing `\`.
- **Unsafe:** relative entries like `.` or `bin` (searched from whatever folder you're in), system PATH folders that Users, Authenticated Users, Everyone or INTERACTIVE can write to (Risk when they come before System32, since any program can drop files there that other accounts and services run), and system PATH folders inside one person's profile.
- **Shadowed commands:** the same command in more than one folder, so only the first ever runs. It flags non-Windows folders that override built-in commands (a `sort.exe` or `find.exe` ahead of System32) and the Microsoft Store `python` alias hiding your real Python.

It also checks the total length and tells you when the current window is still using an older PATH. Findings come last, worst first, each with a fix.

```powershell
# Full report
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-PathReport.ps1"

# Show every shadowed command, a suggested cleaned PATH, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-PathReport.ps1" -ShowCommands -ShowCleaned -CsvPath "$env:USERPROFILE\Desktop\path-report.csv"
```

| Switch | What it does |
|---|---|
| `-ShowCommands` | List every shadowed command, not just the first `-MaxShadowed` |
| `-MaxShadowed <n>` | How many shadowed commands to list (default 25); overrides of Windows commands are always shown |
| `-ShowCleaned` | Print a suggested system and user PATH with duplicates, empty entries, quotes and missing local folders removed (never applied) |
| `-CheckUnc` | Also test whether network (`\\server\share`) entries are reachable (contacts those servers) |
| `-CsvPath <file>` | Save every PATH entry with its status and issues to a CSV |

Read-only: it never edits PATH, makes no network calls unless you pass `-CheckUnc`, and writes nothing unless you pass `-CsvPath`. Works without admin. To apply a cleaned PATH, paste it into Settings > System > About > Advanced system settings > Environment Variables (the system PATH needs admin). Don't use `setx` for PATH: it cuts the value off at 1024 characters.

### Measure-WebsiteSpeed.ps1

Answers "is it me or the website?" It opens the address the way a browser starts to and times every step separately, repeating a few times so one bad attempt doesn't skew things:

- **DNS lookup:** turning the name into an address. The first lookup is the real one; later ones come from the cache.
- **Connect:** the TCP handshake, which shows network distance and Wi-Fi quality.
- **TLS handshake:** the HTTPS setup. If it's much slower than Connect, antivirus HTTPS scanning, a VPN or a proxy is often the cause.
- **Server wait:** from sending the request to the first byte back. If this is the slow part, the site is slow, not your PC.
- **Download:** the rest of the page, plus a one-connection speed estimate for big pages.

For each URL you get the address used (IPv4 or IPv6), HTTP status and redirect, TLS version and certificate expiry, a min / median / max table, and numbered findings. With several URLs it ends with a comparison table. It connects directly even when Windows has a proxy set (and tells you so), and it fetches only the one URL, not images or scripts.

```powershell
# Quick check of one site
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Measure-WebsiteSpeed.ps1" -Url example.com

# Compare two sites, 10 attempts each, follow redirects and save every attempt to a CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Measure-WebsiteSpeed.ps1" -Url "https://www.microsoft.com,https://www.wikipedia.org" -Count 10 -FollowRedirect -CsvPath "$env:USERPROFILE\Desktop\site-speed.csv"
```

| Switch | What it does |
|---|---|
| `-Url 'a','b'` | Addresses to test (required); `https://` is added if missing; a comma-separated string also works |
| `-Count <n>` | Attempts per URL (default 5) |
| `-TimeoutSec <n>` | Give up on a step after this many seconds (default 10) |
| `-IPv4` / `-IPv6` | Only use that kind of address |
| `-FollowRedirect` | Test the final address if the URL redirects (up to 5 hops) |
| `-MaxKB <n>` | Stop downloading after this many KB per attempt (default 5120) |
| `-SlowServerMs <n>` | Call the server slow above this median wait (default 800) |
| `-CsvPath <file>` | Save every timed attempt to a CSV |

Only contacts the URLs you name (and their redirect targets with `-FollowRedirect`), using your normal DNS. Works without admin. **Changes nothing**, and writes nothing unless you pass `-CsvPath`.

### Get-DefaultAppsReport.ps1

Answers "why do my PDFs open in Edge?" and "what opens my photos now?". Windows 11 keeps your default apps in the registry, and newer builds keep a second copy: next to the old `UserChoice` key there is now a `UserChoiceLatest` key, and on PCs that have switched to the new format (a `HashVersion = 1` flag) only `UserChoiceLatest` counts. The two can disagree, which is why some tools report the wrong default.

For each file type (`.pdf`, `.jpg`, `.docx` ...) and link type (`http`, `https`, `mailto` ...) it shows:

- **Opens with:** the app Windows actually uses, and the program file behind it.
- **ProgID:** the internal name of the handler (for example `ChromeHTML`).
- **Stored in:** which key the choice came from: `UserChoiceLatest`, `UserChoice`, or the system default when you never picked an app. When the old and new keys disagree, a note shows what the other key says and whether Windows ignores it.

It also tells you which default-app format this PC uses, whether a company policy or the PC maker set default associations, and how many other apps can open each type. It flags defaults that point to a handler that is no longer registered, program files that are missing, handlers that are not signed, and handlers in Temp, Downloads or a user folder. Each row is rated **OK**, **Info**, **Warn** or **Risk**, and numbered findings come last, worst first.

By default it checks a list of common types. `-All` adds every file and link type where you picked a default app yourself, and `-Extension` / `-Protocol` add your own.

```powershell
# Default apps report for common file and link types
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-DefaultAppsReport.ps1"

# Every type you picked a default for, plus Photoshop files, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-DefaultAppsReport.ps1" -All -Extension '.psd' -CsvPath "$env:USERPROFILE\Desktop\default-apps.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also check every file and link type where you picked a default app yourself |
| `-Extension '.psd','.mkv'` | Extra file types to check |
| `-Protocol 'spotify','zoommtg'` | Extra link types to check |
| `-CsvPath <file>` | Save every row with its details to a CSV |

Read-only: it never changes a default app or the registry, makes no network calls, and writes nothing unless you pass `-CsvPath`. It does not check or repair the hashes Windows uses to protect these keys. Works without admin. To change a default, use Settings > Apps > Default apps. Store apps don't always record a program file, so their row can show "(Store app)" instead of a path.

### Get-DnsReport.ps1

Answers "who answers my DNS lookups?", "why doesn't my Pi-hole see this PC?" and "has something changed my DNS?". Malware and adware change DNS or the hosts file to send you to fake sites or block antivirus updates, and browsers can quietly use their own encrypted DNS that skips your router or ad blocker.

- **DNS servers:** every connected adapter's IPv4 and IPv6 DNS servers, who each one is (your router, a device on your network, this PC, Tailscale, a well-known provider such as Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, Control D or CleanBrowsing, or an unknown public server), whether it was set by hand or handed out by the router, and whether Windows encrypts it (DNS over HTTPS).
- **Encrypted DNS:** the Windows DoH policy and the secure-DNS setting in Chrome, Edge, Brave, Vivaldi and Firefox, including browser policies. Browser providers are shown as host names only.
- **Hosts file:** where Windows reads it from (malware can move it), size, last change and read-only flag, plus entries that point well-known or sign-in sites somewhere else, block Windows Update or antivirus sites, block the Windows "No internet" check, or are hidden after many blank lines or far to the right. Blocks added by Set-FocusMode.ps1 and Block-Distractions.ps1 are recognized.
- **Rules:** Name Resolution Policy (NRPT) rules, the DNS suffix search list and the DNS Client service.

It flags a DNS server set by hand to an unknown public address, IPv6 DNS servers that let lookups skip an IPv4 filter, and browsers that bypass a DNS server on your network. With `-Test` it looks up a few names on each DNS server in use, times them, shows names a filter blocks, and checks a made-up name to catch providers that answer it with an ad page (NXDOMAIN hijacking). Each row is rated **OK**, **Info**, **Warn** or **Risk**, and numbered findings come last, worst first.

```powershell
# DNS report (no lookups)
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-DnsReport.ps1"

# Also test each DNS server, compare with Cloudflare, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\03_Utilities\Get-DnsReport.ps1" -Test -CompareServer 1.1.1.1 -CsvPath "$env:USERPROFILE\Desktop\dns.csv"
```

| Switch | What it does |
|---|---|
| `-Test` | Look up a few names and a made-up name on each DNS server this PC uses |
| `-CompareServer <address>` | With `-Test`, also query this server and compare the answers |
| `-TestName 'a','b'` | Names to look up with `-Test` (default www.microsoft.com, www.wikipedia.org, github.com) |
| `-ShowHosts` | List every active hosts file entry, not just the flagged ones |
| `-HostsPath <file>` | Check a different hosts file, for example a backup copy |
| `-CsvPath <file>` | Save every row with its details to a CSV |

Read-only: it never changes DNS settings, the hosts file or browser settings. It makes no network calls unless you pass `-Test`, and then only DNS lookups to the servers this PC already uses (plus `-CompareServer` if you name one). It writes nothing unless you pass `-CsvPath`. Works without admin.

---

## 04_Security

### Find-SuspiciousStartup.ps1

A read-only security check, written after a real proxyware infection ("WindowsNetService"). It lists services, startup Run keys and non-Microsoft scheduled tasks. It then scores each one on a few red flags: it's unsigned, it runs from an odd location, it has a fake "Windows" or "Microsoft" name, it has no uninstall entry, or it runs through a script host like `node.exe` or `python`.

```powershell
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-SuspiciousStartup.ps1"
```

| Switch | What it does |
|---|---|
| `-All` | Show every item, not just flagged ones |
| `-ShowConnections` | Show live outbound connections of flagged running items |
| `-CsvPath <file>` | Export full results to CSV |

Works without admin; run as admin for full task and signature coverage. **Changes nothing.**

### Test-SecurityPosture.ps1

A quick, read-only security checkup. It reviews Microsoft Defender (real-time protection, signature age, tamper protection), every firewall profile, UAC, legacy SMBv1, Remote Desktop, the Guest account and local admins, recent Windows updates and pending reboots. Run it as admin to also check BitLocker, Secure Boot and the TPM. Each problem comes with a plain-English fix. Nothing is changed.

```powershell
# Quick check
powershell -ExecutionPolicy Bypass -File ".\04_Security\Test-SecurityPosture.ps1"

# Only show problems and save a CSV report
powershell -ExecutionPolicy Bypass -File ".\04_Security\Test-SecurityPosture.ps1" -IssuesOnly -ExportPath .\posture.csv
```

| Switch | What it does |
|---|---|
| `-IssuesOnly` | Shows only warnings and failures |
| `-ExportPath <file>` | Also saves all results to a CSV file |
| `-MaxSignatureAgeDays <n>` | Flags Defender signatures older than this (default 3) |
| `-MaxUpdateAgeDays <n>` | Flags the last installed update if older than this (default 45) |

### Get-ListeningPorts.ps1

A read-only answer to "what is this PC exposing to my network?" It lists every program listening on a TCP port (and UDP with `-IncludeUdp`), whether it's reachable from the network or only from this PC, the process and any Windows services behind it, whether the file is signed and by whom, and whether an enabled inbound firewall rule lets it in. It also shows each network connection's profile (Public, Private or Domain) and the folders you share. It ends with findings: risky ports like Telnet, FTP, SMB, RDP, VNC or WinRM open to the network, unsigned programs or programs running from AppData, Temp or Downloads that are listening, and shared folders while you're on a Public network.

```powershell
# Quick check
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-ListeningPorts.ps1"

# Everything, including loopback-only listeners and UDP, saved to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-ListeningPorts.ps1" -All -IncludeUdp -CsvPath "$env:USERPROFILE\Desktop\ports.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also show listeners that only accept connections from this PC |
| `-IncludeUdp` | Also list UDP endpoints (longer and noisier; DNS, mDNS and SSDP are normal) |
| `-SkipFirewall` | Don't match listeners to firewall rules (faster on PCs with many rules) |
| `-CsvPath <file>` | Export the full listener list to CSV |

Makes no network calls; it only reads Windows' own connection, firewall and share tables. Works without admin; run as admin for the paths and signatures of system services. **Changes nothing.**

### Find-OutdatedApps.ps1

A read-only check of the software on this PC, because old apps are an easy way in. It reads every installed desktop app (all users and your account) and flags the ones that are past end of support, like Flash, Silverlight, Python 2 and old Python 3, old .NET runtimes, old Node.js, Office 2010 through 2019, Adobe Reader XI and Java 6/7. It also flags 7-Zip and WinRAR versions from before well-known exploited bugs were fixed, apps nobody has updated in years, and runtimes installed several times side by side. It checks whether your Windows 11 version and edition still get security updates too. With `-CheckUpdates` it asks winget which apps have newer versions. It ends with a numbered list of what to fix first. Support dates sit in tables at the top of the script so they're easy to check and update.

```powershell
# Quick check (no network calls)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-OutdatedApps.ps1"

# Also ask winget for upgrades, show every app, and save the inventory to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-OutdatedApps.ps1" -CheckUpdates -List -CsvPath "$env:USERPROFILE\Desktop\apps.csv"
```

| Switch | What it does |
|---|---|
| `-CheckUpdates` | Ask winget which apps have newer versions (contacts winget's sources; off by default) |
| `-StaleYears <n>` | Flag apps not installed or updated in this many years (default 3) |
| `-IncludeStore` | Also list Microsoft Store apps for your account (they update themselves, so they aren't flagged) |
| `-IncludeSystem` | Also list entries Windows hides as system components and updates |
| `-List` | Print the full inventory, not just flagged apps |
| `-CsvPath <file>` | Export the full inventory with flags to CSV |

Makes no network calls unless you pass `-CheckUpdates`. No admin needed; apps installed only for other user accounts aren't listed. **Changes nothing**: to update an app, use its own updater or `winget upgrade --id <Id>`.

### Get-BrowserExtensions.ps1

A read-only audit of your browser extensions, because an extension that can "read and change data on all websites" can read your bank and email tabs too. It reads extension files straight from every Chrome, Edge, Brave, Vivaldi, Chromium, Opera and Firefox profile on your account, so the browsers can stay closed. Site access and permissions come from what the browser has actually granted (for example "On click" or specific sites), not only from what the manifest asks for; optional permissions you have not granted are ignored. Each extension gets a High, Medium or Low rating based on that granted site access and permissions (cookies, web request interception, scripting, debugger, native app access, proxy and more). Allowed-in-Incognito is shown as a separate flag and does not raise the risk level. It also flags extensions that didn't come from a store, ones loaded unpacked in developer mode, ones force-installed through browser policy in the registry (a common adware trick on home PCs), High and Medium extensions allowed in Incognito or InPrivate, old Manifest V2 extensions, ones nobody has updated in years, and the same extension appearing in more than one browser or profile (including the same name under different IDs, which is common between Chrome, Edge and Firefox). The listing includes the install date when the browser recorded one. It ends with a numbered list of what to review first. Profiles are shown by folder name (`Default`, `Profile 1`), not by display name.

```powershell
# Quick check: risky extensions and findings
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-BrowserExtensions.ps1"

# Everything in Chrome and Edge, with each extension's permissions
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-BrowserExtensions.ps1" -Browser Chrome,Edge -List -ShowPermissions

# Save the full list to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-BrowserExtensions.ps1" -CsvPath "$env:USERPROFILE\Desktop\extensions.csv"
```

| Switch | What it does |
|---|---|
| `-Browser Chrome,Edge` | Only check these (Chrome, Edge, Brave, Vivaldi, Chromium, Opera, OperaGX, Firefox; default all) |
| `-List` | Show every extension, not just Medium and High risk |
| `-ShowPermissions` | Print each extension's permissions, site access (every site, specific sites, or on click) and ID |
| `-IncludeDisabled` | Also list turned-off extensions (they're counted either way) |
| `-IncludeBuiltIn` | Also list extensions bundled with the browser |
| `-StaleDays <n>` | Flag extensions unchanged for this many days (default 730; 0 = off) |
| `-CsvPath <file>` | Export every extension with permissions, source, install date, Incognito flag and risk to CSV |

No admin needed and no network calls; only your own account's profiles are read. Risk ratings are a guide: a good ad blocker needs broad access too. **Changes nothing**: remove extensions from the browser's own extensions page (`chrome://extensions`, `edge://extensions`, `about:addons`). To stop an extension running in private windows, turn off "Allow in Incognito" or "Run in Private Windows" there.

### Get-PrivacyReport.ps1

Answers "what just turned my webcam light on?" and "which apps have been listening?". Windows keeps a record of the last time each app used the camera, microphone, location, screen capture, contacts, calendar, files and other sensitive features, but Settings shows only part of it. This script reads that record and lists every app that used one of them in the last 30 days, newest first, with **IN USE NOW** for anything active as you run it. Desktop apps show their full path, so an unfamiliar program is easy to spot. It then shows, for each feature, whether it's turned off for the whole PC or just your account and how many apps are allowed or denied. Next comes a table of Windows' own privacy settings: diagnostic data level, advertising ID, tailored experiences, online speech recognition, inking and typing personalization, the website language list, app-launch tracking, Start and lock screen suggestions, and whether Recall has saved snapshots on a Copilot+ PC. It ends with a numbered list of what to look at first, such as a desktop app that used the microphone from a Temp or Downloads folder, or one whose file no longer exists.

```powershell
# Recent use, access per feature, privacy settings and findings
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-PrivacyReport.ps1"

# Only the camera and microphone over the last week
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-PrivacyReport.ps1" -Days 7 -Feature Camera,Microphone

# Every saved app choice, exported to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-PrivacyReport.ps1" -ShowAll -CsvPath "$env:USERPROFILE\Desktop\privacy.csv"
```

| Switch | What it does |
|---|---|
| `-Days <n>` | How far back "Recent use" looks, 1 to 3650 (default 30) |
| `-Feature <names>` | Only check these: Camera, Microphone, Location, ScreenCapture, Contacts, Calendar, CallHistory, Email, Messages, Tasks, Notifications, AccountInfo, Documents, Pictures, Videos, FileSystem, Radios, AppDiagnostics, Presence, Activity |
| `-ShowAll` | Also list every app with a saved allow or deny choice, used or not |
| `-CsvPath <file>` | Export every app entry (feature, app, allowed, last used, in use now, path) to CSV |

Works without admin and needs no extra modules. **Changes nothing** and makes no network calls. It only sees your own account's usage, so apps used by other people on the PC won't show up.

### Get-WifiProfiles.ps1

Answers "which Wi-Fi networks will my laptop join on its own?" Windows remembers every network you've ever joined (hotels, airports, coffee shops, an old router) and many are set to connect automatically, so anyone can set up a hotspot with the same name and your PC joins it. This script lists every saved profile with its security type and cipher, whether it auto-connects, whether it's a hidden network, whether Windows treats it as Public or Private, and when you last connected. It ends with a list of findings, worst first: open or WEP networks that auto-join, WEP and WPA/TKIP networks that can be cracked, open networks marked Private (file sharing on), hidden networks (the PC calls out for them by name everywhere it goes), and profiles you haven't used in a year.

Wi-Fi passwords are never read or shown. Profiles are exported to a temp folder with their keys still encrypted, parsed, and the folder is deleted right away. `-Remove` and `-RemoveStale` delete saved profiles with `netsh wlan delete profile` only after you type YES, and never the network you're connected to.

```powershell
# List saved Wi-Fi networks and findings (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-WifiProfiles.ps1"

# Flag anything unused for 6 months and export a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-WifiProfiles.ps1" -StaleDays 180 -CsvPath "$env:USERPROFILE\Desktop\wifi.csv"

# Forget every stale network (asks YES first)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-WifiProfiles.ps1" -RemoveStale

# Forget specific networks by name
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-WifiProfiles.ps1" -Remove 'Airport Free WiFi','Hotel Guest'
```

| Switch | What it does |
|---|---|
| `-StaleDays <n>` | Flag profiles not connected for this many days (default 365; 0 = off) |
| `-Remove 'a','b'` | Delete these saved profiles after typing YES |
| `-RemoveStale` | Delete every profile flagged as stale after typing YES |
| `-Force` | With `-Remove` or `-RemoveStale`, skip the YES prompt |
| `-CsvPath <file>` | Export the profile table to CSV (contains network names; keep it private) |

Works without admin. A PC with no Wi-Fi adapter, or with the WLAN AutoConfig service stopped, has nothing to report. You'll need the password again to rejoin a removed network.

### Get-UpdateHealth.ps1

"Your device is missing important security and quality fixes" usually has a boring cause: updates paused months ago, one update failing every night with the same error, a restart nobody did, a disabled service, or a policy left behind by an old tweak or debloat tool. This script checks all of that in one pass and ends with a numbered list of what to fix first.

It shows your Windows version and uptime, when Windows last checked for and installed updates, when the newest cumulative update and Defender definitions went in, whether a restart is pending (and which part of Windows is waiting), the state of the six services updates depend on, paused updates, active hours and any Windows Update policies, free space on the system drive and the size of the update download cache. It then reads the local update history, lists failures, flags any update that failed more than once and never succeeded, and explains common error codes such as `0x800F081F` and `0x80070643`.

```powershell
# Check Windows Update health (last 90 days of history)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UpdateHealth.ps1"

# Last 30 days, and also ask Windows Update what's waiting to install
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UpdateHealth.ps1" -Days 30 -CheckOnline

# Save the update history to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UpdateHealth.ps1" -CsvPath "$env:USERPROFILE\Desktop\update-history.csv"
```

| Switch | What it does |
|---|---|
| `-Days <7-730>` | How many days of update history to check (default 90) |
| `-Top <n>` | Rows in the failure list (default 15) |
| `-CheckOnline` | Also ask Windows Update (or your WSUS server) which updates are available but not installed; downloads nothing |
| `-ShowAll` | Print every history entry in the window, not just failures |
| `-CsvPath <file>` | Export the history in the window to a CSV |

Changes nothing: it never installs, pauses, resets or restarts anything, and fixes are printed as suggestions. Without `-CheckOnline` it makes no network calls. Works without admin.

### Find-RemoteAccess.ps1

Tech-support scams almost always end with a remote-control app left on the PC, and older remote setups tend to stay on long after the one job they were for: Remote Desktop opened for a weekend, an SSH server you tried once, a TeamViewer install from years ago. This script lists every way in so you can decide what to keep. It also looks for less obvious ways this PC could be used as a relay.

It checks Windows' own remote features first: Remote Desktop (on or off, Network Level Authentication, port, whether the firewall allows it on Public networks, and who is in Remote Desktop Users), Remote Assistance, Quick Assist (and whether it's running right now), OpenSSH Server with a count of authorized keys (never the keys themselves), WinRM / PowerShell Remoting, the Remote Registry service and `LocalAccountTokenFilterPolicy`. It then looks for about 25 remote-control, remote-support and RMM apps (TeamViewer, AnyDesk, RustDesk, ScreenConnect, Splashtop, LogMeIn/GoTo, Chrome Remote Desktop, Parsec, VNC servers, Atera, NinjaOne and others) in installed programs, services, running processes and startup entries. For each one it shows the version, install date, whether it starts with Windows (unattended access), whether it's running and which ports it listens on. Anything installed in the last 30 days is flagged as a possible scam.

A second section, "Proxy / tunnel / hidden relay", looks for unsigned or user-folder programs that are listening (TCP and UDP) or holding established outbound connections, WinINET and WinHTTP proxy settings, `netsh` portproxy relay rules, saved VPN connections, and TAP / Wintun / WireGuard-style adapters that do not match a known installed VPN. It also searches for known tunnel and bandwidth-sharing tools (ngrok, Cloudflare Tunnel / cloudflared, frp, Chisel, Tor, reverse SSH or plink tasks, Honeygain, IPRoyal Pawns, PacketStream, Peer2Profit, EarnApp, Bright Data, Repocket, Traffmonetizer, Grass) as files, processes, services or scheduled tasks, and inbound firewall allow rules whose program sits in a user-writable folder, plus recently added any-program rules. The report ends with a numbered list of fixes and a reminder that a script cannot promise to catch malware that hides from Windows, with the `Start-MpWDOScan` command printed (never run) for a Microsoft Defender Offline scan.

```powershell
# Show all remote access on this PC
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RemoteAccess.ps1"

# Flag apps installed in the last week, and show firewall rules, service paths, how each app was found, and remote addresses
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RemoteAccess.ps1" -RecentDays 7 -Detailed

# Skip the listening-port and outbound-connection scan; still check proxies, tunnel tools and firewall rules
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RemoteAccess.ps1" -SkipNetwork

# Save the results to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RemoteAccess.ps1" -CsvPath "$env:USERPROFILE\Desktop\remote-access.csv"
```

| Switch | What it does |
|---|---|
| `-RecentDays <1-365>` | Flag remote apps installed within this many days (default 30); also the window for recently added firewall rules |
| `-Detailed` | Also print matching firewall rules, service paths, what each app was found by, and remote addresses for flagged connections |
| `-SkipNetwork` | Skip the scan of listening ports and established outbound connections from unsigned or user-folder programs |
| `-CsvPath <file>` | Export every built-in feature, app, proxy, adapter and tool found to a CSV |

Changes nothing: it never turns features off or uninstalls anything, and fixes are printed as suggestions. Makes no network calls. Works without admin; as admin it can also count keys in the OpenSSH `administrators_authorized_keys` file and see paths of some system processes. Apps are matched by name, so a hit means "look at this", not proof of a problem. `Start-MpWDOScan` is only printed; this script never starts that scan.

### Get-SignInHistory.ps1

"Has anyone been on my PC?" is hard to answer from Event Viewer. This script reads the sign-in records Windows already keeps and turns them into a short report.

It starts with your local accounts: enabled or disabled, administrator or not, last sign-in and password age, and flags an enabled Guest or built-in Administrator, accounts that may not need a password, and accounts nobody has used in months. It then summarizes successful sign-ins over the last 14 days by account and type (at the keyboard, unlock, Remote Desktop, cached/offline, RunAs), points out sign-ins between 1 AM and 5 AM, and lists Remote Desktop sign-ins with the source address and whether it is this PC, your LAN or the internet. Failed sign-ins are grouped by account, type, source and reason in plain English (wrong password, no such user, account disabled, locked out). Account changes cover accounts created, deleted, enabled, disabled or renamed, password resets, lockouts, group membership changes (especially Administrators) and the Security log being cleared. Last, it shows how far back the Security log reaches and whether failed sign-ins are being recorded at all, then ends with a numbered list of what to look at first.

Without admin, Windows hides the Security log, so you get local accounts, basic sign-ins from the System log and Remote Desktop sessions only. Run it as admin for the full report.

```powershell
# Sign-in report for the last 14 days (run as admin for failed attempts and account changes)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-SignInHistory.ps1"

# Look back 60 days and show the most recent individual sign-ins
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-SignInHistory.ps1" -Days 60 -Detailed

# Include network sign-ins (file shares, printers) in the counts
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-SignInHistory.ps1" -IncludeNetwork

# Save every sign-in, failed attempt and account change to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-SignInHistory.ps1" -CsvPath "$env:USERPROFILE\Desktop\sign-ins.csv"
```

| Switch | What it does |
|---|---|
| `-Days <1-365>` | How many days back to look (default 14); the Security log is often only a few weeks deep |
| `-Top <n>` | Rows to show in each list (default 15) |
| `-IncludeNetwork` | Also count successful network sign-ins (type 3), which are noisy on most PCs; failed network sign-ins are always shown |
| `-Detailed` | Also show each account's password age and the most recent individual sign-ins |
| `-CsvPath <file>` | Export every sign-in, failed attempt and account change in the window to a CSV |

Changes nothing: it never turns auditing on, disables accounts or edits groups, and fixes are printed as suggestions. Makes no network calls, including no reverse DNS lookups of the addresses it shows. Works without admin in a limited mode. Addresses are labeled This PC, LAN or Internet from the address alone, so an "Internet" label means "look at this", not proof of a break-in.

### Get-DefenderReport.ps1

Windows Security shows a green tick when Defender is "on", but the tick hides a lot: an exclusion for your whole Downloads folder, a threat that was allowed instead of removed, signature updates that have been failing for a week, or something quietly switching real-time protection off. This script reads what Defender already knows about itself and turns it into one report. (Test-SecurityPosture.ps1 does the quick on/off check; this goes deeper.)

It starts with status: whether Defender is your active antivirus or in passive mode because another one is in charge (and which one Windows Security Center reports), real-time protection, behavior monitoring, scanning of downloads and scripts, cloud protection and automatic sample submission, potentially unwanted app blocking, network protection, tamper protection, engine, platform and signature versions, and how old the signatures (flagged after 3 days) and last quick and full scans are. Exclusions are listed by folder, extension, process and IP address, with risky ones flagged: whole drives, user-writable folders such as Temp, Downloads, AppData and Public, program and script extensions like .exe, .ps1, .js, .vbs and .bat, and broad processes like powershell.exe or cmd.exe. Detections over the last 30 days show the threat, severity, category, file, what Defender did (quarantined, removed, allowed, failed) and whether it worked, with repeats grouped, plus any threats on the allowed list. From the Defender event log it picks out real-time protection being turned off, settings changes (exclusion changes shown one by one), tamper protection blocking a change, failed scans, failed signature, engine and platform updates, engine errors, and blocks or audits by Attack Surface Reduction rules, Controlled Folder Access and network protection. Last, it lists Attack Surface Reduction rules by friendly name with Block, Audit, Warn or Off, Controlled Folder Access state and allowed apps, then ends with a numbered list of what to fix first.

Windows hides exclusions from non-admins ("N/A: Must be an administrator to view exclusions"), and on some PCs the detection history and Defender event log too. Run it as admin for the full report.

```powershell
# Defender report for the last 30 days (run as admin to see exclusions)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-DefenderReport.ps1"

# Look back 90 days and show every detection and event
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-DefenderReport.ps1" -Days 90 -Detailed

# Save detections, events and exclusions to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-DefenderReport.ps1" -CsvPath "$env:USERPROFILE\Desktop\defender.csv"

# Save the whole report as an HTML page
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-DefenderReport.ps1" -HtmlPath "$env:USERPROFILE\Desktop\defender.html"
```

| Switch | What it does |
|---|---|
| `-Days <1-365>` | How many days back to look for detections and events (default 30) |
| `-Detailed` | Show every detection and event instead of the grouped summary, plus each ASR rule GUID and Controlled Folder Access allowed app |
| `-CsvPath <file>` | Export detections, events and exclusions to a CSV with a Type column (Detection, Event, Exclusion) |
| `-HtmlPath <file>` | Also save status, findings, detections, events and exclusions as a simple HTML page |

Changes nothing: it never updates signatures, starts a scan, removes an exclusion or turns a setting on, and fixes are printed as suggestions (a Windows Security click path or a PowerShell command to run yourself). Makes no network calls. Works without admin, but exclusions are hidden until you run it as admin. If Defender is missing, not running or in passive mode, it says so and shows what it can.

### Find-RiskyCertificates.ps1

Every HTTPS padlock depends on the "trusted root" certificates Windows keeps. Adware (Superfish, eDellRoot), antivirus HTTPS scanning, company web filters, developer proxies (Fiddler, mitmproxy, Burp) and malware all work by adding their own root there, and whoever holds that root's private key can make a certificate for any website that your browser accepts without a warning. This script reads the PC and user certificate stores, sets aside everything that came from Windows' root program or ships with Windows, and explains the rest.

Each leftover root gets a level and a reason: **High** for a known adware root or any trusted root or intermediate CA whose private key is stored on this PC; **Medium** for developer proxies, web filters, unknown roots (more so if added only for your user, which needs no admin, or issued in the last year) and policy-pushed roots on a PC that isn't on a domain; **Low** for antivirus scanning roots, home-lab CAs (pfSense, OPNsense, UniFi, Synology and similar), copies of public CAs added by installers, SHA-1 or small keys, and non-Microsoft Trusted Publishers. It also checks whether automatic root updates are turned off by policy, when Windows last refreshed its root list, and whether the Untrusted Certificates list is filled. Each finding says how to export and remove the certificate in certlm.msc or certmgr.msc if you don't want it.

```powershell
# Check trusted roots, intermediate CAs and trusted publishers (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RiskyCertificates.ps1"

# Also list every root that came from Windows
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RiskyCertificates.ps1" -All

# Save every certificate checked to a CSV
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-RiskyCertificates.ps1" -CsvPath "$env:USERPROFILE\Desktop\certs.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also list roots from Windows' root program and roots that ship with Windows |
| `-CsvPath <file>` | Export every certificate checked: store, source, name, issue and expiry dates, private key on this PC, signature, key size, thumbprint, level and reason |

Read-only: it never adds, removes or changes a certificate and makes no network calls. Names can be faked, so a root that only looks like a well-known company is still checked for a private key, weak crypto and a recent issue date. Firefox keeps its own certificate list; Chrome, Edge and most apps use the Windows one.

### Get-FirewallReport.ps1

Windows Security shows a green tick when the firewall is "on", but the tick says nothing about the rules: an app you uninstalled years ago that still has a hole open, a rule that lets anyone reach Remote Desktop or file sharing, or a custom "allow everything" rule left over from troubleshooting. This script reads the firewall's own settings and rules and turns them into one report. (Test-SecurityPosture.ps1 does the quick on/off check; this goes deeper.)

It starts with your connected networks: each one's category (Public, Private or Domain) and the firewall profile it uses. Network names and Wi-Fi SSIDs are never printed. For each profile it shows whether the firewall is on, the default inbound and outbound action, "block all incoming connections", notifications, whether dropped and allowed connections are logged and where the log goes, and which of those settings Group Policy sets. It lists third-party firewalls registered with Windows Security Center and whether they're on, counts rules that come from Group Policy or MDM (Intune and similar), and warns when policy makes the firewall ignore rules created on this PC. Then it reads every enabled inbound allow rule, groups them (Remote Desktop, File and Printer Sharing, each app...) and lists the ones worth a look: rules that let any address reach a risky port (FTP 21, SSH 22, Telnet 23, RPC 135, NetBIOS 137-139, SMB 445, RDP 3389, VNC 5900, WinRM 5985/5986), rules whose program no longer exists because the app was uninstalled, rules that allow any program on any port, and custom or third-party rules, especially those that apply on Public networks. With `-IncludeOutbound` it also counts outbound rules and lists custom ones and those for missing programs. It ends with a numbered list of what to fix, each with the exact command (for example `Disable-NetFirewallRule -Name '...'`) for you to run yourself.

It reads firewall rules, not what's running: to see which programs are actually listening on a port, use Get-ListeningPorts.ps1; Remote Desktop settings, SSH keys and remote-control apps such as TeamViewer or AnyDesk are covered by Find-RemoteAccess.ps1.

```powershell
# Profiles, networks, rule groups, rules worth a look and findings
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-FirewallReport.ps1"

# Print every enabled inbound allow rule and check outbound rules too (as admin, also shows the log file size)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-FirewallReport.ps1" -All -IncludeOutbound

# Save profiles, networks, every rule and the findings to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-FirewallReport.ps1" -CsvPath "$env:USERPROFILE\Desktop\firewall.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also print every enabled inbound allow rule (and every rule group), not just the rules worth a look |
| `-IncludeOutbound` | Also read enabled outbound rules: allow/block counts, custom outbound rules and rules for programs that no longer exist |
| `-CsvPath <file>` | Export profiles, networks, firewall products, every rule (with its rule name for commands) and findings to one CSV with a Section column |

Read-only: it changes no settings, never disables, deletes or adds a rule and makes no network calls; every fix is printed as a command for you to run in an admin PowerShell. Program paths in the report can include your Windows user name, so check before sharing it. Without admin, the firewall log file's size shows as "Admin needed", programs inside other users' folders show as "not checked" (never as missing), and on some PCs Group Policy settings can't be read.

### Find-ExposedSecrets.ps1

Most PCs collect a few dangerous files over the years: a "passwords.txt" on the Desktop, the CSV you exported from Chrome when you switched password managers, a GitHub recovery-codes file in OneDrive, an SSH key without a passphrase in Downloads, a project `.env` file with a live API key, or a command in your PowerShell history where you typed a password. Anyone (or any malware) that gets at those files gets your accounts. This script finds them so you can move them into a password manager or delete them, and it never shows the secrets themselves: only the path, what kind of secret it is, the line number and a masked hint (the first 4 characters and `****`, or just `****` for short values).

It searches your Desktop, Documents, Downloads and Pictures (following OneDrive folder backup if it's on), your OneDrive, Dropbox, Google Drive, iCloud and Nextcloud folders, the Public Desktop, Documents and Downloads, the top of your user profile with `.ssh`, `.aws`, `.azure`, `.kube`, `.docker` and the gcloud settings, PowerShell's history folder, FileZilla's settings, `C:\Windows\Panther` and `Sysprep` (if readable), and any folders you pass with `-Path`. It looks for files named like passwords, logins, credentials, secrets, API keys, recovery or 2FA backup codes, BitLocker recovery keys, seed phrases and password manager Emergency Kits; browser and password manager CSV exports recognized by their column headers (Chrome, Edge, Firefox, Bitwarden, LastPass, 1Password, KeePass), unencrypted Bitwarden JSON exports, 1Password `.1pif`/`.1pux` files and AWS access key CSV downloads (only the number of saved logins is shown); `.env`, `.npmrc`, `.pypirc`, `.git-credentials`, `.netrc`/`_netrc`, tokens in `.git\config` remote URLs, AWS credentials, Azure CLI token files and service principal secrets, Google Cloud service-account and login JSON, kube config and Docker `config.json`; SSH, PEM and PGP private keys (with whether they have a passphrase), PuTTY `.ppk` files with `Encryption: none`, and `.pfx`/`.p12` files; `.rdp` files with a saved password, `unattend.xml`/`sysprep` files with passwords, KeePass databases in synced or shared places and KeePass key files kept next to their database; and PowerShell (`ConsoleHost_history.txt`) and bash history lines with `-Password`/`-Token` values, `ConvertTo-SecureString -AsPlainText`, `cmdkey /pass`, `net user`, passwords in URLs and bearer tokens. In small text files it also looks for well-known key formats: AWS access keys (`AKIA...`) and secret keys, GitHub (`ghp_`, `github_pat_`), Slack (`xox...` and webhooks), Stripe live keys (`sk_live_`), Google API keys (`AIza...`), npm, OpenAI and Anthropic keys, Azure storage account keys, private key blocks and generic `password=` / `api_key=` lines (placeholders like `${VAR}` or `<your-key>` are ignored).

Each item gets a level (High, Medium, Low, Info), raised one step when the file is in a synced folder, a shared (SMB) folder, the Public folder or can be read by Everyone, Users or Authenticated Users, because a synced or shared secret has to be rotated, not just deleted. Keys in their normal place (for example a passphrase-protected key in `.ssh`) are Info and only shown with `-All`. It ends with a numbered list of findings in plain English, each with the next step: save it in your password manager, rotate the key in the service's console, add a passphrase with `ssh-keygen -p`, switch to Git Credential Manager, clean the lines out of your PowerShell history, then delete the file yourself and empty the Recycle Bin.

Certificate stores are covered by Find-RiskyCertificates.ps1 and OpenSSH Server's authorized keys by Find-RemoteAccess.ps1; passwords saved inside browsers and Windows Credential Manager are encrypted by Windows and not checked here.

```powershell
# Search the usual folders and print findings
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-ExposedSecrets.ps1"

# Search every folder in your profile (except AppData\Local caches) and also list Info items
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-ExposedSecrets.ps1" -Deep -All

# Also search a project folder and a USB drive, reading text files up to 5 MB
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-ExposedSecrets.ps1" -Path 'D:\Projects','E:\' -MaxFileMB 5

# Save what was found (masked hints only) to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-ExposedSecrets.ps1" -CsvPath "$env:USERPROFILE\Desktop\secrets-report.csv"
```

| Switch | What it does |
|---|---|
| `-Path <folders>` | Also search these folders and everything under them (project folders, USB drives, mapped NAS shares) |
| `-Deep` | Search every folder under your user profile instead of just the usual ones; AppData\Local and AppData\LocalLow caches are still skipped. Slower |
| `-MaxFileMB <1-100>` | Largest file whose contents are read (default 2). Bigger files are still checked by name; shell history is read up to 20 MB |
| `-All` | Also list Info items such as passphrase-protected keys in `.ssh` and KeePass databases in normal places |
| `-CsvPath <file>` | Export every item (level, kind, path, line numbers, masked hint, extra risk) and the findings to a CSV; secret values are never written |

Read-only: it only lists folders and reads small files, never moves, changes or deletes anything, makes no network calls and never prints or exports a secret value. Cloud-only OneDrive and Dropbox files are checked by name only and never opened, so nothing is downloaded; symbolic links and junctions, `node_modules`, `.git` internals (except `.git\config`), binary files and files over `-MaxFileMB` are not opened. Works without admin. The report and CSV include file paths, which can contain your Windows user name, so check before sharing them. Matches are pattern-based: a hit means "look at this", and a clean result does not prove there are no secrets (Word files, PDFs and photos are checked by name only).

### Get-UsbHistory.ps1

Answers "what has been plugged into this PC?" Windows remembers every USB drive and phone it has ever set up, with the date it first saw it and when it was last plugged in and pulled out. This script reads that record and lists every USB stick, external disk (including fast UASP enclosures such as portable SSDs), card reader, USB CD/DVD drive and phone, camera or media player that connected over USB, with vendor and product, size, serial (last 4 characters only), first installed, last plugged in and last removed, whether it's connected now and its drive letter. Devices first seen in the last 30 days (or `-Days`) are marked `[new]`.

It also lists keyboards and mice (built-in, USB, Bluetooth or virtual), because a gadget that looks like a USB stick but types like a keyboard ("BadUSB", Rubber Ducky style) is a classic attack. It flags a USB keyboard that is part of the same physical device as a USB drive, a USB keyboard first installed in the window, and more keyboards connected than the usual two. A timeline puts device arrivals, first-time setups and removals from the Kernel-PnP, DriverFrameworks and Partition event logs in order. Last, it shows how USB is locked down: AutoRun (`NoDriveTypeAutoRun`, `NoAutorun`), AutoPlay and what it does with a new drive, removable storage deny policies, device installation restrictions, whether the USB storage driver is disabled, whether BitLocker To Go is required to write, and write protection. It starts with a summary and ends with numbered findings and what to do about each.

```powershell
# Every USB drive, phone and keyboard this PC remembers, last 30 days marked as recent
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UsbHistory.ps1"

# Only the last week counts as recent, and list up to 50 devices per section
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UsbHistory.ps1" -Days 7 -Top 50

# Save every device, timeline entry and policy setting to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-UsbHistory.ps1" -CsvPath "$env:USERPROFILE\Desktop\usb-history.csv"
```

| Switch | What it does |
|---|---|
| `-Days <1-365>` | Devices first installed or plugged in within this many days are marked new, and the timeline covers this window (default 30) |
| `-Top <n>` | How many devices per section and timeline entries to show (default 25); the CSV still holds everything |
| `-ShowSerials` | Show full serial numbers and device names exactly as Windows stores them (leave off when sharing the output) |
| `-CsvPath <file>` | Save every device, timeline entry and policy setting to a CSV |

Read-only: it never ejects, blocks or removes a device, changes no settings, makes no network calls and writes nothing unless you pass `-CsvPath`. Serial numbers show only their last 4 characters, device IDs are never shown, and personal names in device names ("Alex's phone"), MAC and IP addresses are masked unless you pass `-ShowSerials`. Works without admin; if Windows won't let it read something (usually the Partition/Diagnostic log), it says so, and running as administrator includes it. Event logs roll over as they fill, so the timeline may not reach back the full window; the first installed and last plugged in dates come from the device record and don't expire.

### Get-HardeningReport.ps1

Goes one level deeper than Test-SecurityPosture.ps1. It checks the settings that decide how easy it is to steal saved passwords from this PC or spread from it to other PCs on the same network. Many of them are off on older or upgraded PCs, and Windows never mentions them. It covers four areas:

- **Credentials:** LSA protection, Credential Guard, WDigest (passwords kept readable in memory), stored LM hashes, NTLM level, cached sign-ins, and whether local admin accounts get full rights over the network.
- **Kernel:** memory integrity (HVCI), the vulnerable driver blocklist, Smart App Control and SmartScreen for apps.
- **Network:** LLMNR and NetBIOS name lookups (anyone on the same Wi-Fi can spoof these to grab a password hash), SMB signing, insecure guest file sharing, anonymous access and "Automatically detect proxy" (WPAD).
- **Scripting:** the PowerShell 2.0 engine (which attackers use to get around logging), script block logging and Windows Script Host (.vbs/.js files).

Each check is rated **OK**, **Info** (fine for most people, but worth knowing), **Warn** (worth fixing) or **Risk** (fix soon). The report ends with numbered findings, worst first, and the exact setting to change for each.

```powershell
# Full report
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-HardeningReport.ps1"

# Only what needs fixing, saved to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Get-HardeningReport.ps1" -IssuesOnly -CsvPath "$env:USERPROFILE\Desktop\hardening.csv"
```

| Switch | What it does |
|---|---|
| `-IssuesOnly` | Show only Warn and Risk rows (findings are always shown) |
| `-CsvPath <file>` | Save every check with its status, current value, why it matters and the fix to a CSV |

Read-only: it reads the registry and Device Guard status, changes no settings, makes no network calls and writes nothing unless you pass `-CsvPath`. Fixes are printed as suggestions only. Works without admin. Some fixes (requiring SMB signing, turning off NetBIOS) can break very old NAS boxes or printers, and the report says so next to them. Restart after changing any of these settings.

### Find-HiddenPersistence.ps1

Task Manager's Startup tab only shows the Run keys and Startup folders. Malware, adware and some "optimizer" tools also use older, quieter places that those lists never show, and this script checks them:

- **Winlogon:** Shell (normally `explorer.exe`) and Userinit (normally `userinit.exe`). Extra programs added after the comma in Userinit start at every sign-in, before Explorer.
- **Logon scripts:** `UserInitMprLogonScript` and Group Policy startup, shutdown, logon and logoff scripts.
- **Debugger hijacks:** Image File Execution Options "Debugger" values, which run another program whenever a chosen program starts. A debugger on `sethc.exe`, `utilman.exe` or the other sign-in screen tools is the classic "sticky keys" backdoor. Also SilentProcessExit monitor programs.
- **DLLs loaded into many programs:** AppInit_DLLs, AppCertDlls and the legacy Winlogon Notify list.
- **Early boot:** BootExecute and SetupExecute (normally only `autocheck autochk *`).
- **Sign-in packages:** LSA authentication, notification and security packages, LSA extensions and SecurityProviders, which load into the Windows sign-in process.
- **Helpers:** print monitors, Netsh helper DLLs and time providers.
- **Other logon spots:** Active Setup, the legacy Explorer Load and Run values, policy Run keys, the Terminal Server initial program and the screensaver (a `.scr` file is a program).
- **WMI event subscriptions:** permanent WMI event consumers that run a command or script when an event happens.

For each entry it finds the program file behind it (including the DLL or script that rundll32, wscript or PowerShell runs), checks whether the file exists and who signed it, and whether it sits in Temp, Downloads, a user profile, the Public folder, ProgramData or a network share. Known Windows defaults are hidden unless you pass `-All`. Each row is rated **OK**, **Info**, **Warn** or **Risk**, and numbered findings come last, worst first, with fixes you apply yourself.

The normal startup places are covered elsewhere: Run / RunOnce keys, Startup folders, services and scheduled tasks by Find-SuspiciousStartup.ps1 and Get-StartupImpact.ps1.

```powershell
# Check the hidden startup spots (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-HiddenPersistence.ps1"

# Also show the Windows defaults, and save every entry to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\04_Security\Find-HiddenPersistence.ps1" -All -CsvPath "$env:USERPROFILE\Desktop\hidden-persistence.csv"
```

| Switch | What it does |
|---|---|
| `-All` | Also list the known Windows defaults and Microsoft's built-in entries (hidden by default) |
| `-CsvPath <file>` | Save every entry found, including built-in ones, with its status, program file, signature and issues to a CSV |

Read-only: it reads the registry and the WMI repository, changes nothing, makes no network calls and writes nothing unless you pass `-CsvPath`. Works without admin; without admin, the permanent WMI event subscriptions usually can't be read and show as "Admin needed". Company and school PCs often have logon scripts or policy shells on purpose, so check with IT before removing anything there. A mock test (`Test-Find-HiddenPersistence.ps1`) checks the report against a clean PC and a PC with planted entries.

---

## 05_Backup

### Backup-Folders.ps1

A simple, safe backup to another drive or a NAS share. It copies your Desktop, Documents, Pictures, Videos and Music (or folders you pick) into `<Destination>\<PC name>\`, and reruns copy only what's new or changed. By default it only previews: it shows how many files and how much data would be copied and whether it fits on the destination. `-Run` copies but never deletes anything in the backup. `-Mirror` makes the backup an exact match, deleting files you've removed, and asks you to type YES first. It refuses to back up into one of the folders it's backing up.

```powershell
# Preview (changes nothing)
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Backup-Folders.ps1" -Destination E:\Backups

# Copy for real and keep a log
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Backup-Folders.ps1" -Destination E:\Backups -Run -LogPath .\backup.log

# Back up your own folders to a NAS share
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Backup-Folders.ps1" -Source "$env:USERPROFILE\Documents","D:\Projects" -Destination \\nas\backup -Run
```

| Switch | What it does |
|---|---|
| `-Destination <folder or share>` | Where the backup goes (required) |
| `-Source 'a','b'` | Folders to back up (default Desktop, Documents, Pictures, Videos, Music) |
| `-Run` | Actually copy; without it the script only previews |
| `-Mirror` | Make the backup match the source exactly, deleting extra files there (needs `-Run` and typed YES) |
| `-ExcludeDirs 'a','b'` | Folder names to skip (default `node_modules`, `.git` and system folders) |
| `-ExcludeFiles 'a','b'` | File patterns to skip (default `desktop.ini`, `Thumbs.db`, Office lock files, `*.tmp`) |
| `-Threads <n>` | Files copied in parallel (default 8) |
| `-LogPath <file>` | Append robocopy output to a log file |

Works without admin. Only writes to the destination you name, and only with `-Run`.

---

### Test-BackupHealth.ps1

Answers "if this drive died tonight, what would I lose?" It checks every common way a Windows 11 PC gets backed up: System Restore and the age of the newest restore point, File History and when it last finished, whether Desktop, Documents and Pictures are backed up to OneDrive (and whether OneDrive is running), system image backups on connected drives, whether the Windows Recovery Environment is enabled, and, if the system drive uses BitLocker, whether a recovery key exists. Point `-BackupPath` at your own backup drive or NAS share (it understands the `<Destination>\<PC name>` layout from `Backup-Folders.ps1`) to check it's reachable, has free space and was written recently. It finishes with how much of your personal folders has no backup at all, and a list of findings with fixes.

```powershell
# Quick check
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Test-BackupHealth.ps1"

# Also check your USB backup, flag anything older than 3 days, and save a CSV
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Test-BackupHealth.ps1" -BackupPath E:\Backups -MaxAgeDays 3 -CsvPath "$env:USERPROFILE\Desktop\backup-health.csv"
```

| Switch | What it does |
|---|---|
| `-BackupPath 'a','b'` | Backup folders or shares to check (reachable, free space, newest change) |
| `-MaxAgeDays <n>` | Flag backups older than this many days (default 7) |
| `-MaxScanFiles <n>` | Most files to look at per backup path when finding the newest (default 50000) |
| `-CsvPath <file>` | Save every check and finding to a CSV |

Read-only: it changes nothing and starts no backups. Works without admin; run as administrator to also count restore points and check the recovery environment and BitLocker.

### Export-PCSnapshot.ps1

File backups save your documents, but not the list of everything you'd have to set up again after a reset or on a new PC. This script writes that list into one dated folder: an `apps-winget.json` you can feed straight to `winget import`, every installed desktop app (name, version, publisher, install date) and Microsoft Store app, PowerShell modules you added, printers with their drivers and ports, mapped network drives, the folders in your user PATH, fonts you installed, the Windows optional features you turned on, and a short system summary (Windows version, model, CPU, memory, disks). A `RESTORE.txt` in the folder walks through putting it all back. Run it again later with `-Compare` pointed at an older snapshot to see which apps were added, removed or updated in between.

It never saves passwords, product keys, Wi-Fi keys, serial numbers or environment variable values (only their names). `-IncludeBookmarks` also copies the bookmark files from Chrome, Edge and Brave profiles. The snapshot names your apps, printers and shares, so keep it with your private backups.

```powershell
# Save a snapshot to Documents\PC-Snapshots
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-PCSnapshot.ps1"

# Save to your backup drive, with bookmarks, and zip it
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-PCSnapshot.ps1" -OutputPath E:\Backups\Snapshots -IncludeBookmarks -Zip

# See what changed since an older snapshot
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-PCSnapshot.ps1" -Compare "$env:USERPROFILE\Documents\PC-Snapshots\MYPC_2026-10-01_0900"

# On the new PC, reinstall apps from the snapshot folder
winget import -i .\apps-winget.json --accept-package-agreements --accept-source-agreements
```

| Switch | What it does |
|---|---|
| `-OutputPath <folder>` | Where snapshots go (default `Documents\PC-Snapshots`); each run makes a new `<PC name>_<date>` folder |
| `-Compare <folder>` | An older snapshot to compare apps against (also saves `changes-since-compare.csv`) |
| `-NoWinget` | Skip `winget export` (no `apps-winget.json`) |
| `-IncludeBookmarks` | Copy Chrome, Edge and Brave bookmark files into the snapshot (Firefox not included) |
| `-Zip` | Also pack the snapshot into a `.zip` next to the folder |

Changes nothing on the PC. `winget export` may refresh winget's package list from Microsoft if it's out of date; use `-NoWinget` to avoid that. Works without admin; run as administrator to also list Windows optional features.

### Export-DriverBackup.ps1

Windows brings drivers for most hardware, but the ones from your PC maker, Windows Update or a vendor download (Wi-Fi and Ethernet, graphics, audio, storage controllers, Bluetooth, chipset, card readers, printers, cameras) are lost in a reset or clean install, and without the network driver you may not even get online to download the rest. This script lists those third-party driver packages and backs them up so you can put them back in one command.

Run without switches, it only previews: every package in the driver store (`oemNN.inf` and the vendor's original INF name), its class, provider, version, date and signer, whether a device plugged in right now uses it and which one, and the size of its folder in `DriverStore\FileRepository`. Network, graphics, audio, storage, Bluetooth, chipset, USB, printer and camera drivers are flagged, and it shows how many packages would be exported and roughly how much space they need. With `-Destination` (run as administrator) it creates `<Destination>\<PC name>_Drivers_<yyyy-MM-dd_HHmm>` and exports each package with `pnputil /export-driver` into its own folder named by class, provider and INF (for example `Net_Intel_netwtw10`), copying the driver store folder or using `Export-WindowsDriver` if pnputil can't. Next to them it writes `drivers.csv` (the inventory), `summary.txt` and a `RESTORE.txt` that walks through `pnputil /add-driver "<folder>\*.inf" /subdirs /install`, Device Manager's "Update driver > Browse my computer", "Load driver" in Windows setup when it can't see your drive, and DISM from the recovery environment. It warns when the destination is on the same disk as Windows (a backup on the drive you're about to wipe isn't a backup) and stops before copying if there isn't enough free space.

Settings and printers are covered by Export-PCSnapshot.ps1, and driver problems by Get-DriverReport.ps1. Vendor control panel apps (graphics or audio consoles) aren't part of a driver package, so reinstall those from the vendor or the Microsoft Store.

```powershell
# Preview what would be backed up (writes nothing, no admin needed)
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-DriverBackup.ps1"

# Save the driver list to a CSV on the Desktop
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-DriverBackup.ps1" -CsvPath "$env:USERPROFILE\Desktop\drivers.csv"

# Back up every third-party driver to a USB drive and zip it (run as administrator)
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-DriverBackup.ps1" -Destination E:\Backups -Zip

# Only the network and storage drivers for devices plugged in now
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Export-DriverBackup.ps1" -Destination E:\Backups -InUseOnly -Class Network,Storage

# On the reinstalled PC, put them all back (Terminal as administrator)
pnputil /add-driver "E:\Backups\MYPC_Drivers_2026-12-01_0900\*.inf" /subdirs /install
```

| Switch | What it does |
|---|---|
| `-Destination <folder>` | Export the drivers into a new `<PC name>_Drivers_<date>` folder here (needs admin); without it the script only previews |
| `-Zip` | Also pack the backup folder into a `.zip` next to it |
| `-InUseOnly` | Only include drivers used by a device that is present now (skips old versions and unplugged devices) |
| `-Class <names>` | Only these driver classes, for example `Net`, `Display`, `Media`, `SCSIAdapter`, `HDC`, `Bluetooth`, `System`, `USB`, `Printer`, `Camera`; wildcards and the friendly names `Network`, `Graphics`, `Audio`, `Storage`, `Webcam` and `Chipset` work |
| `-CsvPath <file>` | Save the driver inventory to a CSV (also works in preview mode) |

Preview by default: it only reads the driver list and writes nothing. With `-Destination` it creates only the new backup folder (and zip), never overwrites an existing folder, never installs, removes or changes drivers, deletes nothing and makes no network calls. The preview works without admin; exporting needs an administrator prompt and the script says so and stops if it doesn't have one. Device IDs and hardware IDs (which can include serial numbers) are never shown or saved; the backup holds driver and device names and your PC name.

### Compare-BackupCopy.ps1

A backup drive that has files on it isn't proof you can restore from it. Copies stop halfway, folders get skipped, and files can silently go bad. This script walks your folders and the backup side by side and sorts every file into:

- **Missing:** in your folder but not in the backup.
- **Outdated:** changed since it was last backed up.
- **Different:** a different size, but the backup copy isn't older (usually an interrupted copy).
- **Damaged / Unreadable:** same size and date, but the contents don't match, or the backup copy won't open. Found by the SHA-256 hash check on a random sample of files, or on every file with `-HashAll`.
- **Extra:** only in the backup, usually files you deleted or moved. They're your only copy now.

You get a per-folder table, the percentage of your data that's backed up and current, the worst files first, and numbered findings with fixes. It understands the `<Backup>\<PC name>\<folder>` layout from `Backup-Folders.ps1`. Otherwise it looks for `<Backup>\<folder>`, and with one `-Source` it compares straight against `-Backup`. OneDrive files that are only in the cloud are counted and skipped, so nothing gets downloaded.

```powershell
# Check the default folders against a Backup-Folders.ps1 backup
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Compare-BackupCopy.ps1" -Backup E:\Backups

# Full byte-for-byte check of one folder on a NAS, with a CSV of every problem
powershell -ExecutionPolicy Bypass -File ".\05_Backup\Compare-BackupCopy.ps1" -Backup \\nas\backup\Documents -Source "$env:USERPROFILE\Documents" -HashAll -CsvPath "$env:USERPROFILE\Desktop\backup-compare.csv"
```

| Switch | What it does |
|---|---|
| `-Backup <folder or share>` | The backup to check (required) |
| `-Source 'a','b'` | Folders that should be in the backup (default Desktop, Documents, Pictures, Videos, Music) |
| `-HashSample <n>` | Matching files per folder to verify by hash (default 25; 0 = off) |
| `-HashAll` | Verify every matching file by hash (slow on large folders or a NAS) |
| `-ToleranceSeconds <n>` | Ignore date differences up to this many seconds (default 2, for FAT32/exFAT drives) |
| `-ExcludeDirs 'a','b'` | Folder names to skip (default `node_modules`, `.git` and system folders, same as `Backup-Folders.ps1`) |
| `-ExcludeFiles 'a','b'` | File patterns to skip (default `desktop.ini`, `Thumbs.db`, Office lock files, `*.tmp`) |
| `-Top <n>` | Problem files to list on screen (default 20; the CSV has all) |
| `-CsvPath <file>` | Save every problem file and every hash-checked file to a CSV |

Read-only: it never copies, changes or deletes anything on either side, and writes nothing unless you pass `-CsvPath`. Works without admin. The CSV lists your file names, so keep it private.

---

## 🚀 How to run scripts

1. Download or clone the repo.
2. Open **Terminal** (right-click Start). Use **Terminal (Admin)** when a script needs it.
3. `cd` into the repo folder and run the command shown for that script.
4. If Windows says a file is blocked, run `Unblock-File .\path\to\script.ps1` first.

## ⚠️ Important

- Always read the header comments first. They list the safety level, any dry-run or WhatIf support, and undo steps.
- Create a System Restore Point before running anything from `02_Performance` or heavy tweaks.
- Some changes may be reset by Windows feature updates.
- Use responsibly. You break it, you keep both pieces 🪟💥

## 🤝 Contributing

Found a better way, or fixed something that broke in 24H2? PRs welcome. Good comments, parameters and switches, and undo steps are appreciated.

## 📜 License

MIT License: free to use, modify and share. No warranty; run at your own risk.
