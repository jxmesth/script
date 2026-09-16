<#
.SYNOPSIS
    Fast Windows workstation setup with hardening, applications, Chrome policies,
    Google Drive startup, dark mode and verification.
.DESCRIPTION
    Run from a normal PowerShell window. The script automatically elevates.
    Chrome and Google Drive require one interactive Google authentication on first use.
    No Google password is stored in this script, the registry or a scheduled task.

    Safe to run via: irm <url> | iex
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-optimized.ps1 -GmailAddress "name@gmail.com"
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-optimized.ps1 -GmailAddress "name@gmail.com" -ForceChromeSignIn
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [AllowEmptyString()]
    [ValidateScript({
        if ([string]::IsNullOrWhiteSpace($_)) { return $true }
        if ($_ -match '^[^\s@]+@[^\s@]+\.[^\s@]+$') { return $true }
        throw "GmailAddress '$_' is not a valid email address."
    })]
    [string]$GmailAddress = '',

    [switch]$ForceChromeSignIn,
    [switch]$SkipHardening,
    [switch]$SkipVerification
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
}
catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

# -----------------------------------------------------------------------------
# 1. Elevation - works from a file and from an iex pipeline
# -----------------------------------------------------------------------------
$identity   = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal  = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdmin    = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    # $PSCommandPath is empty when the script is piped into Invoke-Expression,
    # so materialize the current script body to disk before relaunching.
    $selfPath = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($selfPath) -or -not (Test-Path $selfPath)) {
        $selfPath = Join-Path $env:TEMP 'workstation-setup-bootstrap.ps1'
        $MyInvocation.MyCommand.ScriptBlock.ToString() |
            Set-Content -Path $selfPath -Encoding UTF8 -Force
    }

    $arguments = [System.Collections.Generic.List[string]]::new()
    $arguments.AddRange([string[]]@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $selfPath)))
    if ($GmailAddress)      { $arguments.AddRange([string[]]@('-GmailAddress', ('"{0}"' -f $GmailAddress))) }
    if ($ForceChromeSignIn) { $arguments.Add('-ForceChromeSignIn') }
    if ($SkipHardening)     { $arguments.Add('-SkipHardening') }
    if ($SkipVerification)  { $arguments.Add('-SkipVerification') }

    Start-Process powershell.exe -Verb RunAs -ArgumentList ($arguments -join ' ')
    exit
}

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
Write-Host "`n=== Starting optimized workstation setup ===`n" -ForegroundColor Cyan

# -----------------------------------------------------------------------------
# 2. Shared helpers and result tracking
# -----------------------------------------------------------------------------
$script:Results = [System.Collections.Generic.List[psobject]]::new()

$script:ToolPaths = @(
    "$env:ProgramFiles\nodejs"
    "$env:APPDATA\npm"
    "$env:LOCALAPPDATA\pnpm"
    "$env:USERPROFILE\.local\bin"
    "$env:LOCALAPPDATA\Programs\oh-my-posh\bin"
    "$env:ProgramData\chocolatey\bin"
    "$env:LOCALAPPDATA\Microsoft\WindowsApps"
)

function Add-Result {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][ValidateSet('OK', 'WARN', 'FAIL', 'SKIP')][string]$Status,
        [string]$Detail = ''
    )
    $script:Results.Add([pscustomobject]@{
        Category = $Category
        Item     = $Item
        Status   = $Status
        Detail   = $Detail
    })
}

function Update-SessionEnvironment {
    param([string[]]$EnsurePath = @())

    foreach ($scope in 'Machine', 'User') {
        $variables = [Environment]::GetEnvironmentVariables($scope)
        foreach ($name in $variables.Keys) {
            if ($name -ne 'Path') {
                [Environment]::SetEnvironmentVariable([string]$name, [string]$variables[$name], 'Process')
            }
        }
    }

    # HashSet dedupe instead of an O(n^2) Where-Object scan per candidate.
    $seen  = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $paths = [System.Collections.Generic.List[string]]::new()

    $candidates = @(
        [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';'
        [Environment]::GetEnvironmentVariable('Path', 'User')    -split ';'
        $env:Path -split ';'
        $EnsurePath
    )
    foreach ($candidate in $candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        $normalized = $candidate.Trim().TrimEnd('\')
        if ($seen.Add($normalized)) { $paths.Add($normalized) }
    }

    $env:Path = $paths -join ';'
    $script:EnvStale = $false
}

$script:EnvStale = $true

function Test-CommandAvailable {
    param(
        [Parameter(Mandatory)][string]$Name,
        [string[]]$EnsurePath = @()
    )
    if (Get-Command $Name -ErrorAction SilentlyContinue) { return $true }
    # Only pay for an environment rebuild when something may have changed.
    if ($script:EnvStale) {
        Update-SessionEnvironment -EnsurePath $EnsurePath
        return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
    }
    return $false
}

function Set-RegValues {
    <#
        Creates the key once and writes every value in a single pass.
        Integer values are written as DWord, strings as String.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Values
    )
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    $key = Get-Item -Path $Path
    foreach ($name in $Values.Keys) {
        $value = $Values[$name]
        $type  = if ($value -is [string]) { 'String' } else { 'DWord' }
        $key.SetValue($name, $value, [Microsoft.Win32.RegistryValueKind]$type)
    }
    $key.Close()
}

function Get-DownloadsFolder {
    try {
        $shellFolders = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $valueName    = '{374DE290-123F-4565-9164-39C4925E467B}'
        $rawPath      = (Get-ItemProperty -Path $shellFolders -Name $valueName -ErrorAction Stop).$valueName
        $expandedPath = [Environment]::ExpandEnvironmentVariables($rawPath)
        if ($expandedPath) {
            New-Item -Path $expandedPath -ItemType Directory -Force | Out-Null
            return $expandedPath
        }
    }
    catch { }

    $fallback = Join-Path $env:USERPROFILE 'Downloads'
    New-Item -Path $fallback -ItemType Directory -Force | Out-Null
    return $fallback
}

# --- Asynchronous installer prefetch -----------------------------------------
# Large installers download in the background while Chocolatey and the hardening
# sections run, instead of blocking the script at the end.
$script:Prefetch = @{}
$script:HttpClient = $null
try {
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $script:HttpClient = [System.Net.Http.HttpClient]::new()
    $script:HttpClient.Timeout = [TimeSpan]::FromMinutes(15)
}
catch {
    $script:HttpClient = $null
}

function Start-Prefetch {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$FileName
    )
    if (-not $script:HttpClient) { return }
    try {
        $script:Prefetch[$Name] = [pscustomobject]@{
            Task = $script:HttpClient.GetByteArrayAsync($Url)
            Path = Join-Path $env:TEMP $FileName
        }
    }
    catch { }
}

function Complete-Prefetch {
    param([Parameter(Mandatory)][string]$Name)
    if (-not $script:Prefetch.ContainsKey($Name)) { return $null }
    $entry = $script:Prefetch[$Name]
    try {
        $bytes = $entry.Task.GetAwaiter().GetResult()
        [System.IO.File]::WriteAllBytes($entry.Path, $bytes)
        return $entry.Path
    }
    catch {
        return $null
    }
}

function Install-FromWeb {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$FileName,
        [string[]]$ArgumentList = @(),
        [int[]]$SuccessExitCodes = @(0, 1641, 3010),
        [string]$PrefetchKey,
        [switch]$Msi
    )
    $installerPath = $null
    try {
        if ($PrefetchKey) { $installerPath = Complete-Prefetch -Name $PrefetchKey }

        if (-not $installerPath) {
            Write-Host "  Downloading $Name..." -ForegroundColor DarkGray
            $installerPath = Join-Path $env:TEMP $FileName
            Invoke-WebRequest -Uri $Url -OutFile $installerPath -UseBasicParsing -ErrorAction Stop
        }
        else {
            Write-Host "  Using prefetched $Name installer." -ForegroundColor DarkGray
        }

        if ($Msi) {
            $msiArgs = @('/i', ('"{0}"' -f $installerPath), '/qn', '/norestart') + $ArgumentList
            $process = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
        }
        else {
            $process = Start-Process $installerPath -ArgumentList $ArgumentList -Wait -PassThru
        }

        if ($process.ExitCode -notin $SuccessExitCodes) {
            throw "$Name installer returned exit code $($process.ExitCode)."
        }
        $script:EnvStale = $true
        return $true
    }
    catch {
        Write-Warning "$Name installation failed: $($_.Exception.Message)"
        return $false
    }
    finally {
        if ($installerPath) { Remove-Item $installerPath -Force -ErrorAction SilentlyContinue }
    }
}

function Test-RegValue {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Expected
    )
    try {
        $actual = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
        if ([string]$actual -eq [string]$Expected) {
            Add-Result $Category $Item 'OK'
        }
        else {
            Add-Result $Category $Item 'WARN' "Expected $Expected, found $actual"
        }
    }
    catch {
        Add-Result $Category $Item 'FAIL' 'Value not set'
    }
}

# -----------------------------------------------------------------------------
# 3. Kick off installer downloads immediately
# -----------------------------------------------------------------------------
function Get-GoogleDriveExecutable {
    $searchPaths = @(
        "$env:ProgramFiles\Google\Drive File Stream\*\GoogleDriveFS.exe"
        "${env:ProgramFiles(x86)}\Google\Drive File Stream\*\GoogleDriveFS.exe"
    )
    return Get-ChildItem -Path $searchPaths -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

function Get-ChromeExecutable {
    $possiblePaths = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    foreach ($path in $possiblePaths) {
        if ($path -and (Test-Path $path)) { return $path }
    }
    return $null
}

$driveExe  = Get-GoogleDriveExecutable
$chromeExe = Get-ChromeExecutable

if (-not $driveExe) {
    Start-Prefetch -Name 'Drive' `
        -Url 'https://dl.google.com/drive-file-stream/GoogleDriveSetup.exe' `
        -FileName 'GoogleDriveSetup.exe'
}
if (-not $chromeExe) {
    Start-Prefetch -Name 'Chrome' `
        -Url 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi' `
        -FileName 'googlechromestandaloneenterprise64.msi'
}

# -----------------------------------------------------------------------------
# 4. Basic hardening
# -----------------------------------------------------------------------------
$protocolRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$lsaPath      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$wdigestPath  = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'

if (-not $SkipHardening) {
    Write-Host 'Hardening: applying protocol, authentication and service settings...' -ForegroundColor Yellow

    $protocolPlan = @(
        @{ Names = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1'); Enabled = 0; DisabledByDefault = 1 }
        @{ Names = @('TLS 1.2', 'TLS 1.3');                       Enabled = 1; DisabledByDefault = 0 }
    )
    foreach ($plan in $protocolPlan) {
        foreach ($protocol in $plan.Names) {
            foreach ($role in @('Client', 'Server')) {
                Set-RegValues -Path (Join-Path $protocolRoot "$protocol\$role") -Values ([ordered]@{
                    Enabled           = $plan.Enabled
                    DisabledByDefault = $plan.DisabledByDefault
                })
            }
        }
    }
    Add-Result 'Hardening' 'SCHANNEL protocol policy' 'OK' 'Legacy disabled, TLS 1.2 and 1.3 enabled'

    try {
        if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false | Out-Null
            Add-Result 'Hardening' 'SMBv1 configuration' 'OK' 'Disabled'
        }
        else {
            Add-Result 'Hardening' 'SMBv1 configuration' 'OK' 'Already disabled'
        }
    }
    catch {
        Add-Result 'Hardening' 'SMBv1 configuration' 'WARN' $_.Exception.Message
    }

    $netBtPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    if (Test-Path $netBtPath) {
        foreach ($interface in (Get-ChildItem $netBtPath)) {
            Set-RegValues -Path $interface.PSPath -Values ([ordered]@{ NetbiosOptions = 2 })
        }
        Add-Result 'Hardening' 'NetBIOS over TCP/IP' 'OK' 'Disabled on all interfaces'
    }

    Set-RegValues -Path $lsaPath     -Values ([ordered]@{ LmCompatibilityLevel = 5 })
    Set-RegValues -Path $wdigestPath -Values ([ordered]@{ UseLogonCredential   = 0 })

    try {
        $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
        if ($guest.Enabled) { Disable-LocalUser -Name 'Guest' -ErrorAction Stop }
        Add-Result 'Hardening' 'Guest account disabled' 'OK'
    }
    catch {
        & net.exe user Guest /active:no 2>$null | Out-Null
        Add-Result 'Hardening' 'Guest account disabled' 'OK' 'Applied with net.exe'
    }

    try {
        $audio = Get-Service -Name AudioSrv -ErrorAction Stop
        if ($audio.Status -ne 'Stopped') { Stop-Service -Name AudioSrv -Force -ErrorAction SilentlyContinue }
        Set-Service -Name AudioSrv -StartupType Disabled -ErrorAction Stop
        Add-Result 'Hardening' 'Windows Audio disabled' 'OK'
    }
    catch {
        Add-Result 'Hardening' 'Windows Audio disabled' 'WARN' $_.Exception.Message
    }
}
else {
    Add-Result 'Hardening' 'Hardening section' 'SKIP' 'Requested by parameter'
}

# -----------------------------------------------------------------------------
# 5. Windows Update policy and dark mode
# -----------------------------------------------------------------------------
Write-Host 'Windows: configuring update policy and dark mode...' -ForegroundColor Yellow

$wuRoot   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$wuPolicy = Join-Path $wuRoot 'AU'

Set-RegValues -Path $wuPolicy -Values ([ordered]@{
    NoAutoUpdate                  = 0
    AUOptions                     = 3
    NoAutoRebootWithLoggedOnUsers = 1
    RebootWarningTimeoutEnabled   = 0
    ScheduledInstallDay           = 0
    ScheduledInstallTime          = 3
})
Set-RegValues -Path $wuRoot -Values ([ordered]@{
    SetActiveHours   = 1
    ActiveHoursStart = 6
    ActiveHoursEnd   = 23
})
Add-Result 'Windows' 'Update policy' 'OK' 'Download and notify, active hours 06:00 to 23:00'

$personalise        = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$defaultPersonalise = 'Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'

foreach ($themePath in @($personalise, $defaultPersonalise)) {
    Set-RegValues -Path $themePath -Values ([ordered]@{
        AppsUseLightTheme   = 0
        SystemUsesLightTheme = 0
    })
}
Add-Result 'Windows' 'Dark mode' 'OK' 'Applied to current user and default profile'

# Explorer restart is deferred to the end of the run so it does not interrupt
# the installers or the interactive Google sign-in windows.
$script:RestartExplorer = $true

# -----------------------------------------------------------------------------
# 6. Edge policies
# -----------------------------------------------------------------------------
Write-Host 'Edge: applying first-run and search policies...' -ForegroundColor Yellow

$edgePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
Set-RegValues -Path $edgePolicy -Values ([ordered]@{
    HideFirstRunExperience          = 1
    BrowserSignin                   = 0
    NewTabPageContentEnabled        = 0
    PromotionalTabsEnabled          = 0
    DefaultSearchProviderEnabled    = 1
    DefaultSearchProviderName       = 'Google'
    DefaultSearchProviderKeyword    = 'google.com'
    DefaultSearchProviderSearchURL  = 'https://www.google.com/search?q={searchTerms}'
    DefaultSearchProviderSuggestURL = 'https://www.google.com/complete/search?output=chrome&q={searchTerms}'
    DefaultSearchProviderIconURL    = 'https://www.google.com/favicon.ico'
})
Add-Result 'Edge' 'Policies' 'OK' 'First run hidden, Google set as default search'

# -----------------------------------------------------------------------------
# 7. Chocolatey and applications - one package transaction
# -----------------------------------------------------------------------------
Write-Host 'Chocolatey: checking installation...' -ForegroundColor Yellow

if (-not (Test-CommandAvailable -Name choco -EnsurePath $script:ToolPaths)) {
    try {
        Set-ExecutionPolicy Bypass -Scope Process -Force
        Invoke-Expression ((New-Object Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
        Add-Result 'Chocolatey' 'Installation' 'OK' 'Installed'
    }
    catch {
        Add-Result 'Chocolatey' 'Installation' 'FAIL' $_.Exception.Message
    }
}
else {
    Add-Result 'Chocolatey' 'Installation' 'OK' 'Already present'
}

$packages = @(
    'winfsp'
    'rclone'
    'qbittorrent'
    '7zip'
    'git'
    'wiztree'
    'tailscale'
    'vscode'
    'nodejs'
    'vcredist140'
    'ffmpeg'
    'powershell-core'
    'vlc'
)

function Get-ChocoInstalledPackages {
    # Reading the lib folder is a single filesystem call. The previous approach
    # shelled out to "choco list" once per package, which is slow and unreliable
    # because choco list returns exit code 0 whether or not a match is found.
    $chocoInstall = $env:ChocolateyInstall
    if (-not $chocoInstall) { $chocoInstall = Join-Path $env:ProgramData 'chocolatey' }
    $libPath = Join-Path $chocoInstall 'lib'

    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (Test-Path $libPath) {
        foreach ($dir in (Get-ChildItem -Path $libPath -Directory -ErrorAction SilentlyContinue)) {
            [void]$set.Add($dir.Name)
        }
    }
    return $set
}

if (Test-CommandAvailable -Name choco -EnsurePath $script:ToolPaths) {
    choco feature enable -n allowGlobalConfirmation --limit-output | Out-Null

    $installedPackages = Get-ChocoInstalledPackages
    $missingPackages   = [System.Collections.Generic.List[string]]::new()

    foreach ($package in $packages) {
        if ($installedPackages.Contains($package)) {
            Add-Result 'Chocolatey' $package 'OK' 'Already installed'
        }
        else {
            $missingPackages.Add($package)
        }
    }

    if ($missingPackages.Count -gt 0) {
        Write-Host "Apps: installing $($missingPackages.Count) Chocolatey packages in one transaction..." -ForegroundColor Yellow
        & choco install @($missingPackages) -y --no-progress --limit-output --ignore-checksums
        $installExit = $LASTEXITCODE

        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths

        $installedPackages = Get-ChocoInstalledPackages
        foreach ($package in $missingPackages) {
            if ($installedPackages.Contains($package)) {
                Add-Result 'Chocolatey' $package 'OK' 'Installed'
            }
            else {
                Add-Result 'Chocolatey' $package 'FAIL' "Transaction exit code $installExit"
            }
        }
    }
}
else {
    foreach ($package in $packages) {
        Add-Result 'Chocolatey' $package 'SKIP' 'Chocolatey unavailable'
    }
}

# -----------------------------------------------------------------------------
# 8. Windows Terminal default profile set to PowerShell 7 (pwsh)
# -----------------------------------------------------------------------------
Write-Host 'Windows Terminal: setting default profile to PowerShell 7...' -ForegroundColor Yellow

$pwshExe        = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$pwshInstalled  = (Test-Path $pwshExe) -or (Test-CommandAvailable -Name pwsh -EnsurePath $script:ToolPaths)
$pwshProfileGuid = '{574e775e-4f2a-5b96-ac1e-a2962a402336}'
$wtSettingsPath  = Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json'

if ($pwshInstalled) {
    try {
        if (Test-Path $wtSettingsPath) {
            Copy-Item $wtSettingsPath "$wtSettingsPath.bak" -Force
            $wtSettings = Get-Content -Path $wtSettingsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop

            if ($wtSettings.PSObject.Properties.Name -contains 'defaultProfile') {
                $wtSettings.defaultProfile = $pwshProfileGuid
            }
            else {
                $wtSettings | Add-Member -MemberType NoteProperty -Name defaultProfile -Value $pwshProfileGuid -Force
            }

            $wtSettings | ConvertTo-Json -Depth 32 | Set-Content -Path $wtSettingsPath -Encoding UTF8 -ErrorAction Stop
            Add-Result 'Windows Terminal' 'Default profile' 'OK' 'Set to PowerShell 7 (existing settings updated)'
        }
        else {
            New-Item -Path (Split-Path $wtSettingsPath -Parent) -ItemType Directory -Force | Out-Null
            $seedSettings = [ordered]@{
                '$help'        = 'https://aka.ms/terminal-documentation'
                '$schema'      = 'https://aka.ms/terminal-profiles-schema'
                defaultProfile = $pwshProfileGuid
                profiles       = [ordered]@{
                    defaults = @{}
                    list     = @(
                        [ordered]@{
                            guid   = $pwshProfileGuid
                            name   = 'PowerShell'
                            source = 'Windows.Terminal.PowershellCore'
                        }
                    )
                }
            }
            $seedSettings | ConvertTo-Json -Depth 32 | Set-Content -Path $wtSettingsPath -Encoding UTF8 -ErrorAction Stop
            Add-Result 'Windows Terminal' 'Default profile' 'OK' 'Seeded settings with PowerShell 7 default'
        }
    }
    catch {
        Add-Result 'Windows Terminal' 'Default profile' 'WARN' $_.Exception.Message
    }
}
else {
    Add-Result 'Windows Terminal' 'Default profile' 'SKIP' 'pwsh not available'
}

# -----------------------------------------------------------------------------
# 9. qBittorrent configuration
# -----------------------------------------------------------------------------
Write-Host 'qBittorrent: writing configuration...' -ForegroundColor Yellow

$qbConfigDir  = Join-Path $env:APPDATA 'qBittorrent'
$qbConfigFile = Join-Path $qbConfigDir 'qBittorrent.ini'
New-Item -Path $qbConfigDir -ItemType Directory -Force | Out-Null

if (Test-Path $qbConfigFile) {
    Copy-Item $qbConfigFile "$qbConfigFile.bak" -Force
}

$userPath = $env:USERPROFILE
$qbConfig = @"
[AddNewTorrentDialog]
SavePathHistory=$userPath\Downloads\z
DownloadPathHistory=$userPath\Downloads\temp
RememberLastSavePath=true

[LegalNotice]
Accepted=true

[Application]
FileLogger\AgeType=1
GUI\Notifications\TorrentAdded=false
FileLogger\DeleteOld=true
FileLogger\Age=1
FileLogger\Path=$userPath\AppData\Local\qBittorrent\logs
FileLogger\MaxSizeBytes=66560
FileLogger\Backup=true
FileLogger\Enabled=true

[BitTorrent]
Session\QueueingSystemEnabled=false
Session\ShareLimitAction=Remove
Session\TempPathEnabled=true
Session\GlobalUPSpeedLimit=0
Session\GlobalMaxRatio=0
Session\DefaultSavePath=$userPath\Downloads\z
Session\Port=35196
Session\SSL\Port=60785
Session\StartPaused=false

[GUI]
Log\Enabled=false
DownloadTrackerFavicon=false

[Meta]
MigrationVersion=8

[Preferences]
General\CloseToTrayNotified=true
General\Locale=en

[Core]
AutoDeleteAddedTorrentFile=IfAdded
"@

try {
    # Create the target download folders so qBittorrent does not prompt on first run.
    foreach ($folder in @("$userPath\Downloads\z", "$userPath\Downloads\temp")) {
        New-Item -Path $folder -ItemType Directory -Force | Out-Null
    }
    Set-Content -Path $qbConfigFile -Value $qbConfig -Encoding UTF8 -ErrorAction Stop
    Add-Result 'Configuration' 'qBittorrent' 'OK' $qbConfigFile
}
catch {
    Add-Result 'Configuration' 'qBittorrent' 'FAIL' $_.Exception.Message
}

# -----------------------------------------------------------------------------
# 10. uv, Python, pnpm, OpenCode and Oh My Posh
# -----------------------------------------------------------------------------
Write-Host 'Developer tools: installing only missing components...' -ForegroundColor Yellow

if (-not (Test-CommandAvailable -Name uv -EnsurePath $script:ToolPaths)) {
    try {
        Invoke-RestMethod 'https://astral.sh/uv/install.ps1' | Invoke-Expression
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
    }
    catch {
        Add-Result 'Tools' 'uv' 'FAIL' $_.Exception.Message
    }
}

if (Test-CommandAvailable -Name uv -EnsurePath $script:ToolPaths) {
    Add-Result 'Tools' 'uv' 'OK'
    try {
        & uv python find 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { & uv python install }

        if ($LASTEXITCODE -eq 0) {
            Add-Result 'Tools' 'uv Python runtime' 'OK'
        }
        else {
            Add-Result 'Tools' 'uv Python runtime' 'WARN' "Exit code $LASTEXITCODE"
        }
    }
    catch {
        Add-Result 'Tools' 'uv Python runtime' 'WARN' $_.Exception.Message
    }
}

if (-not (Test-CommandAvailable -Name pnpm -EnsurePath $script:ToolPaths)) {
    if (Test-CommandAvailable -Name corepack -EnsurePath $script:ToolPaths) {
        & corepack enable
        & corepack prepare pnpm@latest --activate
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
    }
    elseif (Test-CommandAvailable -Name npm -EnsurePath $script:ToolPaths) {
        & npm install --global pnpm --no-audit --no-fund
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
    }
}
Add-Result 'Tools' 'pnpm' $(if (Test-CommandAvailable -Name pnpm -EnsurePath $script:ToolPaths) { 'OK' } else { 'WARN' })

if (-not (Test-CommandAvailable -Name opencode -EnsurePath $script:ToolPaths)) {
    if (Test-CommandAvailable -Name npm -EnsurePath $script:ToolPaths) {
        & npm install --global opencode-ai --no-audit --no-fund
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
    }
}
Add-Result 'Tools' 'opencode' $(if (Test-CommandAvailable -Name opencode -EnsurePath $script:ToolPaths) { 'OK' } else { 'WARN' })

if (-not (Test-CommandAvailable -Name oh-my-posh -EnsurePath $script:ToolPaths)) {
    try {
        Invoke-RestMethod 'https://ohmyposh.dev/install.ps1' | Invoke-Expression
        $script:EnvStale = $true
        Update-SessionEnvironment -EnsurePath $script:ToolPaths
    }
    catch {
        Add-Result 'Tools' 'Oh My Posh' 'FAIL' $_.Exception.Message
    }
}
Add-Result 'Tools' 'Oh My Posh' $(if (Test-CommandAvailable -Name oh-my-posh -EnsurePath $script:ToolPaths) { 'OK' } else { 'WARN' })

# -----------------------------------------------------------------------------
# 11. Google Drive for desktop
# -----------------------------------------------------------------------------
Write-Host 'Google Drive: checking installation...' -ForegroundColor Yellow

if (-not $driveExe) {
    $driveInstalled = Install-FromWeb `
        -Name 'Google Drive for desktop' `
        -Url 'https://dl.google.com/drive-file-stream/GoogleDriveSetup.exe' `
        -FileName 'GoogleDriveSetup.exe' `
        -PrefetchKey 'Drive' `
        -ArgumentList @('--silent', '--desktop_shortcut=false', '--gsuite_shortcuts=false')

    if ($driveInstalled) {
        Start-Sleep -Seconds 2
        $driveExe = Get-GoogleDriveExecutable
    }
}

if ($driveExe) {
    Add-Result 'Applications' 'Google Drive' 'OK' $driveExe.FullName
    try {
        Register-ScheduledTask `
            -TaskName 'Start Google Drive' `
            -Action    (New-ScheduledTaskAction -Execute $driveExe.FullName) `
            -Trigger   (New-ScheduledTaskTrigger -AtLogOn -User $identity.Name) `
            -Principal (New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited) `
            -Description 'Starts Google Drive for desktop when the user signs in.' `
            -Force | Out-Null
        Add-Result 'Startup' 'Google Drive at logon' 'OK' $identity.Name
    }
    catch {
        Add-Result 'Startup' 'Google Drive at logon' 'WARN' $_.Exception.Message
    }

    if (-not (Get-Process GoogleDriveFS -ErrorAction SilentlyContinue)) {
        Start-Process $driveExe.FullName
    }
}
else {
    Add-Result 'Applications' 'Google Drive' 'FAIL' 'Executable not found after installation'
}

# -----------------------------------------------------------------------------
# 12. Chrome installation, sign-in policies and DuckDuckGo shortcut
# -----------------------------------------------------------------------------
Write-Host 'Chrome: checking installation and applying sign-in and search policies...' -ForegroundColor Yellow

if (-not $chromeExe) {
    $chromeInstalled = Install-FromWeb `
        -Name 'Google Chrome Enterprise' `
        -Url 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi' `
        -FileName 'googlechromestandaloneenterprise64.msi' `
        -PrefetchKey 'Chrome' `
        -Msi

    if ($chromeInstalled) {
        Start-Sleep -Seconds 2
        $chromeExe = Get-ChromeExecutable
    }
    else {
        Add-Result 'Applications' 'Google Chrome' 'FAIL' 'MSI installation failed'
    }
}

$chromePolicy = 'HKLM:\SOFTWARE\Policies\Google\Chrome'

# Built once and reused for both the write and the verification pass.
$duckDuckGoSiteSearch = @(
    [ordered]@{
        name                = 'DuckDuckGo'
        shortcut            = 'ddg'
        url                 = 'https://duckduckgo.com/?q={searchTerms}'
        featured            = $false
        allow_user_override = $true
    }
) | ConvertTo-Json -Depth 5 -Compress

if ($chromeExe) {
    Add-Result 'Applications' 'Google Chrome' 'OK' $chromeExe

    $browserSigninValue = if ($ForceChromeSignIn) { 2 } else { 1 }
    $chromeValues = [ordered]@{
        BrowserSignin          = $browserSigninValue
        HideFirstRunExperience = 1
        SiteSearchSettings     = $duckDuckGoSiteSearch
    }
    if ($GmailAddress) { $chromeValues['RestrictSigninToPattern'] = $GmailAddress }

    try {
        Set-RegValues -Path $chromePolicy -Values $chromeValues
        Add-Result 'Chrome' 'Browser sign-in policy' 'OK' "BrowserSignin=$browserSigninValue"
        Add-Result 'Chrome' 'DuckDuckGo search shortcut' 'OK' 'Type ddg followed by Space or Tab'

        if ($GmailAddress) {
            Add-Result 'Chrome' 'Permitted primary account' 'OK' $GmailAddress
        }
        else {
            Add-Result 'Chrome' 'Permitted primary account' 'SKIP' 'No GmailAddress parameter supplied'
        }
    }
    catch {
        Add-Result 'Chrome' 'Policy write' 'FAIL' $_.Exception.Message
    }

    $signInUrl = if ($GmailAddress) {
        'https://accounts.google.com/AccountChooser?Email=' +
            [uri]::EscapeDataString($GmailAddress) +
            '&continue=https%3A%2F%2Fmail.google.com%2F'
    }
    else {
        'https://accounts.google.com/'
    }

    try {
        Start-Process -FilePath $chromeExe -ArgumentList @('--new-window', $signInUrl) -ErrorAction Stop
        Add-Result 'Chrome' 'Google sign-in window' 'OK' 'Chrome started'
    }
    catch {
        Add-Result 'Chrome' 'Google sign-in window' 'WARN' $_.Exception.Message
    }
}
else {
    Add-Result 'Applications' 'Google Chrome' 'FAIL' 'chrome.exe not found after installation'
}

# -----------------------------------------------------------------------------
# 13. Verification
# -----------------------------------------------------------------------------
if (-not $SkipVerification) {
    Write-Host 'Verification: checking applied settings and installed commands...' -ForegroundColor Yellow

    if (-not $SkipHardening) {
        foreach ($protocol in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) {
            Test-RegValue 'Verify' "$protocol disabled" "$protocolRoot\$protocol\Server" Enabled 0
        }
        foreach ($protocol in @('TLS 1.2', 'TLS 1.3')) {
            Test-RegValue 'Verify' "$protocol enabled" "$protocolRoot\$protocol\Server" Enabled 1
        }
        Test-RegValue 'Verify' 'NTLMv1 disabled'          $lsaPath     LmCompatibilityLevel 5
        Test-RegValue 'Verify' 'WDigest caching disabled' $wdigestPath UseLogonCredential   0
    }

    Test-RegValue 'Verify' 'Update download and notify'   $wuPolicy    AUOptions                     3
    Test-RegValue 'Verify' 'No reboot while logged on'    $wuPolicy    NoAutoRebootWithLoggedOnUsers 1
    Test-RegValue 'Verify' 'Dark mode for applications'   $personalise AppsUseLightTheme             0
    Test-RegValue 'Verify' 'Edge first run hidden'        $edgePolicy  HideFirstRunExperience        1
    Test-RegValue 'Verify' 'Chrome browser sign-in'       $chromePolicy BrowserSignin $(if ($ForceChromeSignIn) { 2 } else { 1 })
    Test-RegValue 'Verify' 'DuckDuckGo search shortcut'   $chromePolicy SiteSearchSettings $duckDuckGoSiteSearch

    if ($GmailAddress) {
        Test-RegValue 'Verify' 'Chrome account restriction' $chromePolicy RestrictSigninToPattern $GmailAddress
    }

    if (Test-Path $wtSettingsPath) {
        try {
            $wtDefault = (Get-Content -Path $wtSettingsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).defaultProfile
            if ($wtDefault -eq $pwshProfileGuid) {
                Add-Result 'Verify' 'Windows Terminal default profile' 'OK' 'PowerShell 7 (pwsh)'
            }
            else {
                Add-Result 'Verify' 'Windows Terminal default profile' 'WARN' "defaultProfile is $wtDefault"
            }
        }
        catch {
            Add-Result 'Verify' 'Windows Terminal default profile' 'WARN' $_.Exception.Message
        }
    }
    else {
        Add-Result 'Verify' 'Windows Terminal default profile' 'SKIP' 'settings.json not found'
    }

    Update-SessionEnvironment -EnsurePath $script:ToolPaths
    foreach ($command in @('choco', 'git', 'node', 'npm', 'uv', 'pnpm', 'opencode', 'oh-my-posh', 'rclone', 'ffmpeg')) {
        $found = Get-Command $command -ErrorAction SilentlyContinue
        if ($found) {
            Add-Result 'PATH' $command 'OK' $found.Source
        }
        else {
            Add-Result 'PATH' $command 'WARN' 'Not resolvable in this session'
        }
    }
}
else {
    Add-Result 'Verification' 'Verification pass' 'SKIP' 'Requested by parameter'
}

# -----------------------------------------------------------------------------
# 14. Deferred Explorer restart and cleanup
# -----------------------------------------------------------------------------
if ($script:RestartExplorer) {
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) {
        Start-Process explorer.exe
    }
}

if ($script:HttpClient) { $script:HttpClient.Dispose() }

# -----------------------------------------------------------------------------
# 15. Summary
# -----------------------------------------------------------------------------
$stopwatch.Stop()

Write-Host "`n"
Write-Host ('=' * 100) -ForegroundColor Cyan
Write-Host ' SETUP SUMMARY' -ForegroundColor Cyan
Write-Host ('=' * 100) -ForegroundColor Cyan

$script:Results |
    Sort-Object Category, Item |
    Format-Table Category, Item, Status, Detail -AutoSize -Wrap

$counts = @{ OK = 0; WARN = 0; FAIL = 0; SKIP = 0 }
foreach ($result in $script:Results) { $counts[$result.Status]++ }

Write-Host ("OK: {0}   WARN: {1}   FAIL: {2}   SKIP: {3}   Elapsed: {4:mm\:ss}" -f `
    $counts.OK, $counts.WARN, $counts.FAIL, $counts.SKIP, $stopwatch.Elapsed) -ForegroundColor Cyan

try {
    $logPath = Join-Path (Get-DownloadsFolder) ("setup-summary-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $script:Results | Export-Csv -Path $logPath -NoTypeInformation -Encoding UTF8
    Write-Host "Full summary saved to: $logPath" -ForegroundColor DarkGray
}
catch {
    Write-Warning "Could not save summary CSV: $($_.Exception.Message)"
}

Write-Host "`nFirst-run action required:" -ForegroundColor Yellow
Write-Host '1. Complete the Google sign-in opened in Chrome.' -ForegroundColor White
Write-Host '2. Complete Google Drive authentication when its sign-in window appears.' -ForegroundColor White
Write-Host '3. Subsequent Windows sign-ins will start Drive and resume synchronization automatically.' -ForegroundColor White
Write-Host '4. In Chrome, type ddg, press Space or Tab, and then enter your DuckDuckGo search.' -ForegroundColor White

Write-Host "`n=== Setup complete. Restart Windows to fully apply protocol and service changes. ===`n" -ForegroundColor Green
