<#

.SYNOPSIS

    Windows workstation setup with baseline hardening, applications, browser

    policies, Google Drive startup, dark mode and verification.



.DESCRIPTION

    Save this file as setup.ps1 and run it from disk. The script elevates

    itself when required.



    Security design:

      - No remote script is piped into Invoke-Expression.

      - Chocolatey package checksums are enforced (no --ignore-checksums).

      - Downloaded installers and bootstrap scripts are Authenticode-validated

        before execution, and can optionally be pinned to a SHA-256 hash.

      - Registry areas are exported to a backup folder before modification.

      - HKLM policy writes are skipped on domain-joined or MDM-enrolled devices

        unless -AllowManagedDevice is supplied, to avoid conflicting with GPO

        or Intune.

      - Developer tools fetched from npm are installed only at pinned versions

        unless -AllowUnpinnedVersions is supplied.

      - Exit code: 0 = success, 2 = completed with warnings, 1 = failures.



    Chrome and Google Drive require one interactive Google authentication on

    first use. No Google password is stored in this script, the registry or a

    scheduled task.



    Run under the same account that will use the workstation. If a standard

    user elevates with separate administrator credentials, per-user settings

    (HKCU, AppData) would be written to the administrator profile. The script

    detects and reports this condition.



.EXAMPLE

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -GoogleAccountEmail "name@gmail.com"



.EXAMPLE

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1 -GoogleAccountEmail "name@gmail.com" -ForceChromeSignIn -PnpmVersion "10.0.0" -OpenCodeVersion "1.0.0"

#>

[CmdletBinding()]

param(

    [Alias('GmailAddress')]

    [AllowEmptyString()]

    [ValidateScript({

        if ([string]::IsNullOrWhiteSpace($_)) { return $true }

        if ($_ -match '^[^\s@]+@[^\s@]+\.[^\s@]+$') { return $true }

        throw "GoogleAccountEmail '$_' is not a valid email address."

    })]

    [string]$GoogleAccountEmail = '',



    # Requires a Chrome profile sign-in (Chrome policy BrowserSignin = 2).

    [switch]$ForceChromeSignIn,



    [switch]$SkipHardening,

    [switch]$SkipNetBIOS,

    [switch]$DisableAudio,

    [switch]$SkipOptionalApps,

    [switch]$SkipVerification,

    [switch]$AllowManagedDevice,

    [switch]$AllowUnpinnedVersions,

    [switch]$RestartExplorer,



    # Optional pins. When supplied, the downloaded file must match exactly.

    [string]$ChocolateyInstallerSha256 = '',

    [string]$ChromeInstallerSha256     = '',

    [string]$DriveInstallerSha256      = '',



    # npm-delivered tools. Leave empty to skip unless -AllowUnpinnedVersions.

    [string]$PnpmVersion     = '',

    [string]$OpenCodeVersion = '',



    # qBittorrent listening port. 0 = let qBittorrent choose a random port.

    [ValidateRange(0, 65535)]

    [int]$QBittorrentPort = 0,



    # Internal: set when the script relaunches itself elevated.

    [switch]$Elevated

)



Set-StrictMode -Version Latest

$ErrorActionPreference = 'Stop'

$ProgressPreference    = 'SilentlyContinue'

$ScriptVersion         = '2.0.1'



try {

    [Net.ServicePointManager]::SecurityProtocol =

        [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

}

catch {

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

}



# -----------------------------------------------------------------------------

# 1. Elevation - file execution only

# -----------------------------------------------------------------------------

$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()

$principal = [Security.Principal.WindowsPrincipal]::new($identity)

$isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)



if (-not $isAdmin) {

    if ([string]::IsNullOrWhiteSpace($PSCommandPath) -or -not (Test-Path -LiteralPath $PSCommandPath)) {

        throw 'Save this script to disk and run it with -File. Execution through Invoke-Expression is not supported.'

    }



    $arguments = [System.Collections.Generic.List[string]]::new()

    $arguments.AddRange([string[]]@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Elevated'))



    foreach ($entry in $PSBoundParameters.GetEnumerator()) {

        if ($entry.Key -eq 'Elevated') { continue }

        if ($entry.Value -is [System.Management.Automation.SwitchParameter]) {

            if ($entry.Value.IsPresent) { $arguments.Add("-$($entry.Key)") }

        }

        elseif (-not [string]::IsNullOrEmpty([string]$entry.Value)) {

            $arguments.Add("-$($entry.Key)")

            $arguments.Add(('"{0}"' -f ([string]$entry.Value -replace '"', '')))

        }

    }



    Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList ($arguments -join ' ')

    exit 0

}



$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

$startTime = Get-Date

Write-Host "`n=== Starting workstation setup v$ScriptVersion ===`n" -ForegroundColor Cyan



# -----------------------------------------------------------------------------

# 2. Shared helpers and result tracking

# -----------------------------------------------------------------------------

$script:Results        = [System.Collections.Generic.List[psobject]]::new()

$script:RebootRequired = $false

$script:WorkDir        = Join-Path $env:TEMP ("workstation-setup-{0}" -f ([guid]::NewGuid().ToString('N')))

$script:BackupDir      = Join-Path $env:ProgramData ("WorkstationSetup\Backup-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

New-Item -Path $script:WorkDir   -ItemType Directory -Force | Out-Null

New-Item -Path $script:BackupDir -ItemType Directory -Force | Out-Null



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



function Invoke-Native {

    <#

        Runs a native executable and returns its exit code. Native stderr does

        not raise terminating errors under Windows PowerShell 5.1 because the

        error preference is relaxed for the duration of the call.

    #>

    param(

        [Parameter(Mandatory)][string]$FilePath,

        [string[]]$Arguments = @(),

        [switch]$Quiet

    )

    $previous = $ErrorActionPreference

    $ErrorActionPreference = 'Continue'

    try {

        & $FilePath @Arguments 2>&1 | ForEach-Object {

            if (-not $Quiet) { Write-Host "    $_" -ForegroundColor DarkGray }

        }

        return [int]$LASTEXITCODE

    }

    finally {

        $ErrorActionPreference = $previous

    }

}



function ConvertFrom-Jsonc {

    <#

        Strips // and /* */ comments outside quoted JSON strings as well as

        trailing commas so Windows PowerShell 5.1 ConvertFrom-Json can parse

        JSONC files such as Windows Terminal settings.json.

    #>

    param([Parameter(Mandatory)][string]$Text)

    $clean = [regex]::Replace($Text, '"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/', {

        param($m)

        if ($m.Value.StartsWith('"')) { $m.Value } else { '' }

    })

    $clean = $clean -replace ',\s*(?=[\]\}])', ''

    return $clean | ConvertFrom-Json

}



function Update-SessionPath {

    <#

        Refreshes PATH and ChocolateyInstall only. Other process variables are

        left untouched so process-specific values are not overwritten.

    #>

    param([string[]]$EnsurePath = @())



    $seen  = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    $paths = [System.Collections.Generic.List[string]]::new()



    $candidates = @(

        ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')

        ([Environment]::GetEnvironmentVariable('Path', 'User') -split ';')

        ($env:Path -split ';')

        $EnsurePath

    )

    foreach ($candidate in $candidates) {

        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }

        $expanded   = [Environment]::ExpandEnvironmentVariables($candidate.Trim())

        $normalized = $expanded.TrimEnd('\')

        if ($seen.Add($normalized)) { $paths.Add($normalized) }

    }

    $env:Path = $paths -join ';'



    $chocoInstall = [Environment]::GetEnvironmentVariable('ChocolateyInstall', 'Machine')

    if ($chocoInstall) { $env:ChocolateyInstall = $chocoInstall }

}



function Test-CommandAvailable {

    param(

        [Parameter(Mandatory)][string]$Name,

        [string[]]$EnsurePath = $script:ToolPaths

    )

    if (Get-Command $Name -ErrorAction SilentlyContinue) { return $true }

    Update-SessionPath -EnsurePath $EnsurePath

    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)

}



function Set-RegValues {

    <#

        Creates the key if required and writes each value. Integers are written

        as DWord and strings as String. Uses New-ItemProperty because registry

        keys returned by Get-Item are opened read-only.

    #>

    param(

        [Parameter(Mandatory)][string]$Path,

        [Parameter(Mandatory)][System.Collections.IDictionary]$Values

    )

    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }

    foreach ($name in $Values.Keys) {

        $value = $Values[$name]

        $type  = if ($value -is [string]) { 'String' } else { 'DWord' }

        New-ItemProperty -LiteralPath $Path -Name $name -Value $value -PropertyType $type -Force | Out-Null

    }

}



function Backup-RegistryKey {

    param(

        [Parameter(Mandatory)][string]$NativePath,

        [Parameter(Mandatory)][string]$FileName

    )

    $target = Join-Path $script:BackupDir $FileName

    $exit = Invoke-Native -FilePath reg.exe -Arguments @('export', $NativePath, $target, '/y') -Quiet

    if ($exit -eq 0) {

        Add-Result 'Backup' $NativePath 'OK' $target

    }

    else {

        # A missing key is expected when the area has never been configured.

        Add-Result 'Backup' $NativePath 'SKIP' 'Key not present or not exportable'

    }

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

    catch {

        Write-Verbose "Downloads folder lookup failed: $($_.Exception.Message)"

    }

    $fallback = Join-Path $env:USERPROFILE 'Downloads'

    New-Item -Path $fallback -ItemType Directory -Force | Out-Null

    return $fallback

}



function Assert-FileTrust {

    <#

        Validates the Authenticode signature, the expected signer and, when

        supplied, a pinned SHA-256 hash. Throws on any mismatch.

    #>

    param(

        [Parameter(Mandatory)][string]$Path,

        [Parameter(Mandatory)][string]$SignerPattern,

        [string]$ExpectedSha256 = ''

    )

    $signature = Get-AuthenticodeSignature -FilePath $Path

    if ($signature.Status -ne 'Valid') {

        throw "Signature validation failed for $Path ($($signature.Status))."

    }

    $subject = $signature.SignerCertificate.Subject

    if ($subject -notmatch $SignerPattern) {

        throw "Unexpected signer for ${Path}: $subject"

    }

    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash

    if ($ExpectedSha256 -and ($hash -ne $ExpectedSha256.ToUpperInvariant())) {

        throw "SHA-256 mismatch for $Path. Expected $ExpectedSha256, found $hash."

    }

    return [pscustomobject]@{ Signer = $subject; Sha256 = $hash }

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

        $actual = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name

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



# --- Background installer prefetch -------------------------------------------

# Downloads stream directly to disk in a background job while other sections run.

$script:Prefetch = @{}



function Start-Prefetch {

    param(

        [Parameter(Mandatory)][string]$Name,

        [Parameter(Mandatory)][string]$Url,

        [Parameter(Mandatory)][string]$FileName

    )

    $path = Join-Path $script:WorkDir $FileName

    try {

        $job = Start-Job -ScriptBlock {

            param($u, $p)

            $ProgressPreference = 'SilentlyContinue'

            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

            Invoke-WebRequest -Uri $u -OutFile $p -UseBasicParsing -ErrorAction Stop

        } -ArgumentList $Url, $path

        $script:Prefetch[$Name] = [pscustomobject]@{ Job = $job; Path = $path }

    }

    catch {

        Write-Warning "Prefetch for $Name could not start: $($_.Exception.Message)"

    }

}



function Complete-Prefetch {

    param([Parameter(Mandatory)][string]$Name)

    if (-not $script:Prefetch.ContainsKey($Name)) { return $null }

    $entry = $script:Prefetch[$Name]

    try {

        Wait-Job -Job $entry.Job -Timeout 900 | Out-Null

        if ($entry.Job.State -ne 'Completed') {

            Write-Warning "Prefetch for $Name ended in state $($entry.Job.State)."

            return $null

        }

        Receive-Job -Job $entry.Job -ErrorAction Stop | Out-Null

        if (Test-Path -LiteralPath $entry.Path) { return $entry.Path }

        return $null

    }

    catch {

        Write-Warning "Prefetch for $Name failed: $($_.Exception.Message)"

        return $null

    }

    finally {

        Remove-Job -Job $entry.Job -Force -ErrorAction SilentlyContinue

    }

}



function Install-FromWeb {

    param(

        [Parameter(Mandatory)][string]$Name,

        [Parameter(Mandatory)][string]$Url,

        [Parameter(Mandatory)][string]$FileName,

        [Parameter(Mandatory)][string]$SignerPattern,

        [string]$ExpectedSha256 = '',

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

            $installerPath = Join-Path $script:WorkDir $FileName

            Invoke-WebRequest -Uri $Url -OutFile $installerPath -UseBasicParsing -ErrorAction Stop

        }

        else {

            Write-Host "  Using prefetched $Name installer." -ForegroundColor DarkGray

        }



        $trust = Assert-FileTrust -Path $installerPath -SignerPattern $SignerPattern -ExpectedSha256 $ExpectedSha256

        Add-Result 'Integrity' $Name 'OK' "Signer: $($trust.Signer); SHA-256: $($trust.Sha256)"



        if ($Msi) {

            $msiArgs = @('/i', ('"{0}"' -f $installerPath), '/qn', '/norestart') + $ArgumentList

            $process = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru

        }

        else {

            $startParams = @{

                FilePath = $installerPath

                Wait     = $true

                PassThru = $true

            }

            if ($ArgumentList.Count -gt 0) {

                $startParams['ArgumentList'] = $ArgumentList

            }

            $process = Start-Process @startParams

        }



        if ($process.ExitCode -notin $SuccessExitCodes) {

            throw "$Name installer returned exit code $($process.ExitCode)."

        }

        if ($process.ExitCode -in @(1641, 3010)) { $script:RebootRequired = $true }

        return $true

    }

    catch {

        Add-Result 'Integrity' $Name 'FAIL' $_.Exception.Message

        Write-Warning "$Name installation failed: $($_.Exception.Message)"

        return $false

    }

    finally {

        if ($installerPath) { Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue }

    }

}



function Get-InteractiveUser {

    try {

        $explorer = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop |

            Select-Object -First 1

        if ($explorer) {

            $owner = Invoke-CimMethod -InputObject $explorer -MethodName GetOwner -ErrorAction Stop

            if ($owner.ReturnValue -eq 0) { return "$($owner.Domain)\$($owner.User)" }

        }

    }

    catch {

        Write-Verbose "Interactive user lookup failed: $($_.Exception.Message)"

    }

    return $null

}



function Test-ManagedDevice {

    $reasons = [System.Collections.Generic.List[string]]::new()

    try {

        if ((Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) {

            $reasons.Add('Active Directory domain-joined')

        }

    }

    catch { Write-Verbose 'Domain membership check failed.' }



    $enrollments = 'HKLM:\SOFTWARE\Microsoft\Enrollments'

    if (Test-Path $enrollments) {

        foreach ($key in (Get-ChildItem $enrollments -ErrorAction SilentlyContinue)) {

            $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue

            if ($props -and $props.PSObject.Properties['ProviderID'] -and $props.ProviderID -eq 'MS DM Server') {

                $reasons.Add('MDM-enrolled')

                break

            }

        }

    }

    return ,$reasons

}



# -----------------------------------------------------------------------------

# 3. Inventory, context checks and policy gating

# -----------------------------------------------------------------------------

$os      = Get-CimInstance Win32_OperatingSystem

$osBuild = [int]$os.BuildNumber

Add-Result 'Inventory' 'Operating system' 'OK' "$($os.Caption), build $osBuild"

Add-Result 'Inventory' 'PowerShell' 'OK' $PSVersionTable.PSVersion.ToString()

Add-Result 'Inventory' 'Script version' 'OK' $ScriptVersion

if ($PSCommandPath) {

    Add-Result 'Inventory' 'Script SHA-256' 'OK' (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash

}



$interactiveUser = Get-InteractiveUser

if ($interactiveUser -and ($interactiveUser -ne $identity.Name)) {

    Add-Result 'Context' 'Elevated account' 'WARN' "Running as $($identity.Name) but signed-in user is $interactiveUser. Per-user settings will apply to $($identity.Name)."

}

else {

    Add-Result 'Context' 'Elevated account' 'OK' $identity.Name

}



$managedReasons = Test-ManagedDevice

$policyWritesAllowed = ($managedReasons.Count -eq 0) -or $AllowManagedDevice

if ($managedReasons.Count -gt 0) {

    $status = if ($AllowManagedDevice) { 'WARN' } else { 'SKIP' }

    Add-Result 'Context' 'Managed device' $status (($managedReasons -join ', ') + $(if ($AllowManagedDevice) { '; policy writes forced by parameter' } else { '; HKLM policy writes skipped' }))

}



# -----------------------------------------------------------------------------

# 4. Start installer downloads in the background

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

        if ($path -and (Test-Path -LiteralPath $path)) { return $path }

    }

    return $null

}



$driveUrl  = 'https://dl.google.com/drive-file-stream/GoogleDriveSetup.exe'

$chromeUrl = 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'



$driveExe  = Get-GoogleDriveExecutable

$chromeExe = Get-ChromeExecutable



if (-not $driveExe)  { Start-Prefetch -Name 'Drive'  -Url $driveUrl  -FileName 'GoogleDriveSetup.exe' }

if (-not $chromeExe) { Start-Prefetch -Name 'Chrome' -Url $chromeUrl -FileName 'googlechromestandaloneenterprise64.msi' }



# -----------------------------------------------------------------------------

# 5. Registry backup

# -----------------------------------------------------------------------------

Write-Host 'Backup: exporting registry areas that this script modifies...' -ForegroundColor Yellow

$backupPlan = [ordered]@{

    'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols' = 'schannel-protocols.reg'

    'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'                                 = 'lsa.reg'

    'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'           = 'wdigest.reg'

    'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'        = 'netbt-interfaces.reg'

    'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'                    = 'windowsupdate-policy.reg'

    'HKLM\SOFTWARE\Policies\Microsoft\Edge'                                     = 'edge-policy.reg'

    'HKLM\SOFTWARE\Policies\Google\Chrome'                                      = 'chrome-policy.reg'

    'HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'         = 'personalize-hkcu.reg'

}

foreach ($key in $backupPlan.Keys) { Backup-RegistryKey -NativePath $key -FileName $backupPlan[$key] }



try {

    Get-Service -Name AudioSrv, LanmanServer -ErrorAction SilentlyContinue |

        Select-Object Name, Status, StartType |

        Export-Csv -Path (Join-Path $script:BackupDir 'services.csv') -NoTypeInformation -Encoding UTF8

}

catch {

    Add-Result 'Backup' 'Service state' 'WARN' $_.Exception.Message

}



# -----------------------------------------------------------------------------

# 6. Baseline hardening

# -----------------------------------------------------------------------------

$protocolRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'

$lsaPath      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

$wdigestPath  = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'



# TLS 1.3 in SCHANNEL is supported from build 20348 (Windows Server 2022)

# and Windows 11. On older builds the TLS 1.3 key is not written.

$tls13Supported = $osBuild -ge 20348

$enabledProtocols = @('TLS 1.2')

if ($tls13Supported) { $enabledProtocols += 'TLS 1.3' }

$disabledProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')



$hardeningApplied = $false

if ($SkipHardening) {

    Add-Result 'Hardening' 'Hardening section' 'SKIP' 'Requested by parameter'

}

elseif (-not $policyWritesAllowed) {

    Add-Result 'Hardening' 'Hardening section' 'SKIP' 'Managed device; apply through GPO or Intune baseline'

}

else {

    $hardeningApplied = $true

    Write-Host 'Hardening: applying protocol, authentication and account settings...' -ForegroundColor Yellow



    try {

        foreach ($protocol in $disabledProtocols) {

            foreach ($role in @('Client', 'Server')) {

                Set-RegValues -Path (Join-Path $protocolRoot "$protocol\$role") -Values ([ordered]@{

                    Enabled           = 0

                    DisabledByDefault = 1

                })

            }

        }

        foreach ($protocol in $enabledProtocols) {

            foreach ($role in @('Client', 'Server')) {

                Set-RegValues -Path (Join-Path $protocolRoot "$protocol\$role") -Values ([ordered]@{

                    Enabled           = 1

                    DisabledByDefault = 0

                })

            }

        }

        Add-Result 'Hardening' 'SCHANNEL protocol policy' 'OK' ("Legacy disabled; enabled: {0}" -f ($enabledProtocols -join ', '))

        if (-not $tls13Supported) {

            Add-Result 'Hardening' 'TLS 1.3' 'SKIP' "Not supported by SCHANNEL on build $osBuild"

        }

        $script:RebootRequired = $true

    }

    catch {

        Add-Result 'Hardening' 'SCHANNEL protocol policy' 'FAIL' $_.Exception.Message

    }



    try {

        if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) {

            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false | Out-Null

            Add-Result 'Hardening' 'SMBv1 server' 'OK' 'Disabled'

        }

        else {

            Add-Result 'Hardening' 'SMBv1 server' 'OK' 'Already disabled'

        }

    }

    catch {

        Add-Result 'Hardening' 'SMBv1 server' 'WARN' $_.Exception.Message

    }



    if ($SkipNetBIOS) {

        Add-Result 'Hardening' 'NetBIOS over TCP/IP' 'SKIP' 'Requested by parameter'

    }

    else {

        $netBtPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'

        try {

            $count = 0

            foreach ($interface in (Get-ChildItem $netBtPath -ErrorAction Stop)) {

                Set-RegValues -Path $interface.PSPath -Values ([ordered]@{ NetbiosOptions = 2 })

                $count++

            }

            Add-Result 'Hardening' 'NetBIOS over TCP/IP' 'OK' "Disabled on $count existing interfaces; adapters added later are not covered"

        }

        catch {

            Add-Result 'Hardening' 'NetBIOS over TCP/IP' 'WARN' $_.Exception.Message

        }

    }



    try {

        # NTLMv2 only; refuse LM and NTLMv1. Test legacy NAS, printers and appliances.

        Set-RegValues -Path $lsaPath     -Values ([ordered]@{ LmCompatibilityLevel = 5 })

        Set-RegValues -Path $wdigestPath -Values ([ordered]@{ UseLogonCredential   = 0 })

        Add-Result 'Hardening' 'NTLMv2 only and WDigest caching off' 'OK'

    }

    catch {

        Add-Result 'Hardening' 'NTLMv2 only and WDigest caching off' 'FAIL' $_.Exception.Message

    }



    # Resolve the built-in Guest account by its well-known RID (501) so the

    # step works on localized Windows editions.

    try {

        $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -match '-501$' } | Select-Object -First 1

        if (-not $guest) {

            Add-Result 'Hardening' 'Guest account disabled' 'SKIP' 'Built-in Guest account not found'

        }

        elseif ($guest.Enabled) {

            Disable-LocalUser -SID $guest.SID -ErrorAction Stop

            Add-Result 'Hardening' 'Guest account disabled' 'OK' "Disabled $($guest.Name)"

        }

        else {

            Add-Result 'Hardening' 'Guest account disabled' 'OK' "Already disabled ($($guest.Name))"

        }

    }

    catch {

        Add-Result 'Hardening' 'Guest account disabled' 'FAIL' $_.Exception.Message

    }

}



if ($DisableAudio) {

    try {

        $audio = Get-Service -Name AudioSrv -ErrorAction Stop

        if ($audio.Status -ne 'Stopped') { Stop-Service -Name AudioSrv -Force -ErrorAction Stop }

        Set-Service -Name AudioSrv -StartupType Disabled -ErrorAction Stop

        Add-Result 'Hardening' 'Windows Audio disabled' 'OK' 'Requested by parameter'

    }

    catch {

        Add-Result 'Hardening' 'Windows Audio disabled' 'WARN' $_.Exception.Message

    }

}



# -----------------------------------------------------------------------------

# 7. Windows Update policy and dark mode

# -----------------------------------------------------------------------------

Write-Host 'Windows: configuring update policy and dark mode...' -ForegroundColor Yellow



$wuRoot   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'

$wuPolicy = Join-Path $wuRoot 'AU'



if ($policyWritesAllowed) {

    try {

        Set-RegValues -Path $wuPolicy -Values ([ordered]@{

            NoAutoUpdate                  = 0

            AUOptions                     = 3

            NoAutoRebootWithLoggedOnUsers = 1

        })

        Set-RegValues -Path $wuRoot -Values ([ordered]@{

            SetActiveHours   = 1

            ActiveHoursStart = 6

            ActiveHoursEnd   = 23

        })

        Add-Result 'Windows' 'Update policy' 'OK' 'Download and notify, active hours 06:00 to 23:00'

    }

    catch {

        Add-Result 'Windows' 'Update policy' 'FAIL' $_.Exception.Message

    }

}

else {

    Add-Result 'Windows' 'Update policy' 'SKIP' 'Managed device'

}



$themeValues = [ordered]@{ AppsUseLightTheme = 0; SystemUsesLightTheme = 0 }

$personalise = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'



try {

    Set-RegValues -Path $personalise -Values $themeValues

    Add-Result 'Windows' 'Dark mode (current user)' 'OK' $identity.Name

}

catch {

    Add-Result 'Windows' 'Dark mode (current user)' 'FAIL' $_.Exception.Message

}



# Apply to the real default-user template so new profiles inherit dark mode.

# HKU\.DEFAULT is the system sign-in profile, not the template for new users.

$defaultHiveName = 'WorkstationSetupDefaultUser'

$defaultHiveFile = $null

try {

    $profileList     = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop

    $defaultHiveFile = Join-Path ([Environment]::ExpandEnvironmentVariables($profileList.Default)) 'NTUSER.DAT'

}

catch {

    $defaultHiveFile = Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT'

}



if (Test-Path -LiteralPath $defaultHiveFile) {

    $loaded = $false

    try {

        $exit = Invoke-Native -FilePath reg.exe -Arguments @('load', "HKU\$defaultHiveName", $defaultHiveFile) -Quiet

        if ($exit -ne 0) { throw "reg load returned $exit" }

        $loaded = $true

        Set-RegValues -Path "Registry::HKEY_USERS\$defaultHiveName\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Values $themeValues

        Add-Result 'Windows' 'Dark mode (new user profiles)' 'OK' $defaultHiveFile

    }

    catch {

        Add-Result 'Windows' 'Dark mode (new user profiles)' 'WARN' $_.Exception.Message

    }

    finally {

        if ($loaded) {

            [GC]::Collect()

            [GC]::WaitForPendingFinalizers()

            $exit = Invoke-Native -FilePath reg.exe -Arguments @('unload', "HKU\$defaultHiveName") -Quiet

            if ($exit -ne 0) {

                Add-Result 'Windows' 'Default user hive unload' 'WARN' 'Hive still loaded; it will be released at reboot'

            }

        }

    }

}

else {

    Add-Result 'Windows' 'Dark mode (new user profiles)' 'SKIP' 'Default user hive not found'

}



# -----------------------------------------------------------------------------

# 8. Edge policies

# -----------------------------------------------------------------------------

$edgePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'



if ($policyWritesAllowed) {

    Write-Host 'Edge: applying first-run and search policies...' -ForegroundColor Yellow

    try {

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

        Add-Result 'Edge' 'Policies' 'OK' 'First run hidden, Google set as default search; confirm at edge://policy'

    }

    catch {

        Add-Result 'Edge' 'Policies' 'FAIL' $_.Exception.Message

    }

}

else {

    Add-Result 'Edge' 'Policies' 'SKIP' 'Managed device'

}



# -----------------------------------------------------------------------------

# 9. Chocolatey and applications - checksums enforced

# -----------------------------------------------------------------------------

Write-Host 'Chocolatey: checking installation...' -ForegroundColor Yellow



if (-not (Test-CommandAvailable -Name choco)) {

    $chocoScript = Join-Path $script:WorkDir 'chocolatey-install.ps1'

    try {

        Invoke-WebRequest -Uri 'https://community.chocolatey.org/install.ps1' -OutFile $chocoScript -UseBasicParsing -ErrorAction Stop

        $trust = Assert-FileTrust -Path $chocoScript -SignerPattern 'Chocolatey' -ExpectedSha256 $ChocolateyInstallerSha256

        Add-Result 'Integrity' 'Chocolatey bootstrap script' 'OK' "Signer: $($trust.Signer); SHA-256: $($trust.Sha256)"



        $exit = Invoke-Native -FilePath powershell.exe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $chocoScript)

        if ($exit -ne 0) { throw "Chocolatey installer returned exit code $exit." }



        Update-SessionPath -EnsurePath $script:ToolPaths

        Add-Result 'Chocolatey' 'Installation' 'OK' 'Installed'

    }

    catch {

        Add-Result 'Chocolatey' 'Installation' 'FAIL' $_.Exception.Message

    }

    finally {

        Remove-Item -LiteralPath $chocoScript -Force -ErrorAction SilentlyContinue

    }

}

else {

    Add-Result 'Chocolatey' 'Installation' 'OK' 'Already present'

}



# uv and Oh My Posh are installed through Chocolatey instead of remote

# install scripts, so they inherit package checksum validation.

$corePackages = @(

    '7zip'

    'git'

    'vscode'

    'nodejs'

    'vcredist140'

    'powershell-core'

    'uv'

    'oh-my-posh'

)

$optionalPackages = @(

    'winfsp'

    'rclone'

    'qbittorrent'

    'wiztree'

    'tailscale'

    'ffmpeg'

    'vlc'

)

$packages = if ($SkipOptionalApps) { $corePackages } else { $corePackages + $optionalPackages }

if ($SkipOptionalApps) {

    Add-Result 'Chocolatey' 'Optional packages' 'SKIP' ($optionalPackages -join ', ')

}



function Get-ChocoInstalledPackages {

    $chocoInstall = $env:ChocolateyInstall

    if (-not $chocoInstall) { $chocoInstall = Join-Path $env:ProgramData 'chocolatey' }

    $libPath = Join-Path $chocoInstall 'lib'



    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    if (Test-Path -LiteralPath $libPath) {

        foreach ($dir in (Get-ChildItem -LiteralPath $libPath -Directory -ErrorAction SilentlyContinue)) {

            [void]$set.Add($dir.Name)

        }

    }

    # Unary comma prevents PowerShell from enumerating the set into strings.

    return ,$set

}



if (Test-CommandAvailable -Name choco) {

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

        Write-Host "Apps: installing $($missingPackages.Count) Chocolatey packages..." -ForegroundColor Yellow

        $chocoArgs   = @('install') + $missingPackages.ToArray() + @('-y', '--no-progress', '--limit-output')

        $installExit = Invoke-Native -FilePath choco -Arguments $chocoArgs

        if ($installExit -in @(1641, 3010)) { $script:RebootRequired = $true }



        Update-SessionPath -EnsurePath $script:ToolPaths



        $installedPackages = Get-ChocoInstalledPackages

        foreach ($package in $missingPackages) {

            if ($installedPackages.Contains($package)) {

                Add-Result 'Chocolatey' $package 'OK' 'Installed'

            }

            else {

                Add-Result 'Chocolatey' $package 'FAIL' "Not installed; transaction exit code $installExit"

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

# 10. Windows Terminal default profile set to PowerShell 7 (pwsh)

# -----------------------------------------------------------------------------

Write-Host 'Windows Terminal: setting default profile to PowerShell 7...' -ForegroundColor Yellow



$pwshExe         = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'

$pwshInstalled   = (Test-Path -LiteralPath $pwshExe) -or (Test-CommandAvailable -Name pwsh)

$pwshProfileGuid = '{574e775e-4f2a-5b96-ac1e-a2962a402336}'

$wtSettingsPaths = @(

    Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json'

    Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\LocalState\settings.json'

    Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\settings.json'

) | Where-Object { Test-Path -LiteralPath $_ }



if (-not $pwshInstalled) {

    Add-Result 'Windows Terminal' 'Default profile' 'SKIP' 'pwsh not available'

}

elseif (-not $wtSettingsPaths) {

    Add-Result 'Windows Terminal' 'Default profile' 'SKIP' 'settings.json not found; open Windows Terminal once and rerun'

}

else {

    if (Get-Process -Name WindowsTerminal -ErrorAction SilentlyContinue) {

        Add-Result 'Windows Terminal' 'Running instance' 'WARN' 'Close Windows Terminal; an open instance may overwrite settings.json'

    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    foreach ($wtSettingsPath in $wtSettingsPaths) {

        try {

            Copy-Item -LiteralPath $wtSettingsPath -Destination (Join-Path $script:BackupDir ('wt-settings-{0}.json' -f [guid]::NewGuid().ToString('N').Substring(0, 8))) -Force

            $wtSettings = ConvertFrom-Jsonc -Text (Get-Content -LiteralPath $wtSettingsPath -Raw)



            if ($wtSettings.PSObject.Properties['defaultProfile']) {

                $wtSettings.defaultProfile = $pwshProfileGuid

            }

            else {

                $wtSettings | Add-Member -MemberType NoteProperty -Name defaultProfile -Value $pwshProfileGuid -Force

            }



            [System.IO.File]::WriteAllText($wtSettingsPath, ($wtSettings | ConvertTo-Json -Depth 32), $utf8NoBom)

            Add-Result 'Windows Terminal' 'Default profile' 'OK' $wtSettingsPath

        }

        catch {

            Add-Result 'Windows Terminal' 'Default profile' 'WARN' "$wtSettingsPath : $($_.Exception.Message)"

        }

    }

}



# -----------------------------------------------------------------------------

# 11. qBittorrent configuration

# -----------------------------------------------------------------------------

if ($SkipOptionalApps) {

    Add-Result 'Configuration' 'qBittorrent' 'SKIP' 'Optional applications skipped'

}

else {

    Write-Host 'qBittorrent: writing configuration...' -ForegroundColor Yellow



    $qbConfigDir  = Join-Path $env:APPDATA 'qBittorrent'

    $qbConfigFile = Join-Path $qbConfigDir 'qBittorrent.ini'

    $downloadsWin = Get-DownloadsFolder

    $saveDirWin   = Join-Path $downloadsWin 'z'

    $tempDirWin   = Join-Path $downloadsWin 'temp'

    $logsDirWin   = Join-Path $env:LOCALAPPDATA 'qBittorrent\logs'



    # Qt QSettings INI format treats backslashes as escape characters; use

    # forward slashes so paths such as .../temp are not corrupted.

    $saveDirIni = $saveDirWin -replace '\\', '/'

    $tempDirIni = $tempDirWin -replace '\\', '/'

    $logsDirIni = $logsDirWin -replace '\\', '/'



    $btLines = [System.Collections.Generic.List[string]]::new()

    $btLines.AddRange([string[]]@(

        'Session\QueueingSystemEnabled=false'

        'Session\ShareLimitAction=Remove'

        'Session\TempPathEnabled=true'

        "Session\TempPath=$tempDirIni"

        'Session\GlobalUPSpeedLimit=0'

        'Session\GlobalMaxRatio=0'

        "Session\DefaultSavePath=$saveDirIni"

    ))

    if ($QBittorrentPort -gt 0) {

        $btLines.Add("Session\Port=$QBittorrentPort")

    }

    $btLines.Add('Session\StartPaused=false')

    $btBlock = $btLines -join "`r`n"



    $qbConfig = @"

[AddNewTorrentDialog]

SavePathHistory=$saveDirIni

DownloadPathHistory=$tempDirIni

RememberLastSavePath=true



[LegalNotice]

Accepted=true



[Application]

FileLogger\AgeType=1

GUI\Notifications\TorrentAdded=false

FileLogger\DeleteOld=true

FileLogger\Age=1

FileLogger\Path=$logsDirIni

FileLogger\MaxSizeBytes=66560

FileLogger\Backup=true

FileLogger\Enabled=true



[BitTorrent]

$btBlock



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

        # Stop qBittorrent so it does not overwrite the file on exit.

        $qbProcesses = @(Get-Process -Name qbittorrent -ErrorAction SilentlyContinue)

        if ($qbProcesses.Count -gt 0) {

            $qbProcesses | Stop-Process -Force

            $qbProcesses | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue

        }



        New-Item -Path $qbConfigDir -ItemType Directory -Force | Out-Null

        if (Test-Path -LiteralPath $qbConfigFile) {

            Copy-Item -LiteralPath $qbConfigFile -Destination (Join-Path $script:BackupDir 'qBittorrent.ini') -Force

        }

        foreach ($folder in @($saveDirWin, $tempDirWin, $logsDirWin)) {

            New-Item -Path $folder -ItemType Directory -Force | Out-Null

        }

        [System.IO.File]::WriteAllText($qbConfigFile, $qbConfig, [System.Text.UTF8Encoding]::new($false))

        $portDetail = if ($QBittorrentPort -gt 0) { "fixed port $QBittorrentPort" } else { 'random port' }

        Add-Result 'Configuration' 'qBittorrent' 'OK' "$qbConfigFile ($portDetail)"

    }

    catch {

        Add-Result 'Configuration' 'qBittorrent' 'FAIL' $_.Exception.Message

    }

}



# -----------------------------------------------------------------------------

# 12. Python runtime (uv), pnpm and OpenCode - pinned versions

# -----------------------------------------------------------------------------

Write-Host 'Developer tools: installing only missing components...' -ForegroundColor Yellow



if (Test-CommandAvailable -Name uv) {

    $findExit = Invoke-Native -FilePath uv -Arguments @('python', 'find') -Quiet

    if ($findExit -eq 0) {

        Add-Result 'Tools' 'uv Python runtime' 'OK' 'Already present'

    }

    else {

        $installExit = Invoke-Native -FilePath uv -Arguments @('python', 'install')

        if ($installExit -eq 0) {

            Add-Result 'Tools' 'uv Python runtime' 'OK' 'Installed'

        }

        else {

            Add-Result 'Tools' 'uv Python runtime' 'WARN' "Exit code $installExit"

        }

    }

}

else {

    Add-Result 'Tools' 'uv Python runtime' 'WARN' 'uv not available'

}



function Resolve-PackageSpec {

    param([string]$Name, [string]$Version)

    if ($Version)               { return "$Name@$Version" }

    if ($AllowUnpinnedVersions) { return "$Name@latest" }

    return $null

}



# pnpm

if (Test-CommandAvailable -Name pnpm) {

    Add-Result 'Tools' 'pnpm' 'OK' 'Already present'

}

else {

    $pnpmSpec = Resolve-PackageSpec -Name 'pnpm' -Version $PnpmVersion

    if (-not $pnpmSpec) {

        Add-Result 'Tools' 'pnpm' 'SKIP' 'No -PnpmVersion supplied and -AllowUnpinnedVersions not set'

    }

    else {

        $exit = 1

        if (Test-CommandAvailable -Name corepack) {

            $exit = Invoke-Native -FilePath corepack -Arguments @('enable')

            if ($exit -eq 0) { $exit = Invoke-Native -FilePath corepack -Arguments @('prepare', $pnpmSpec, '--activate') }

        }

        if ($exit -ne 0 -and (Test-CommandAvailable -Name npm)) {

            $exit = Invoke-Native -FilePath npm -Arguments @('install', '--global', $pnpmSpec, '--no-audit', '--no-fund')

        }

        Update-SessionPath -EnsurePath $script:ToolPaths

        if ($exit -eq 0 -and (Test-CommandAvailable -Name pnpm)) {

            Add-Result 'Tools' 'pnpm' 'OK' $pnpmSpec

        }

        else {

            Add-Result 'Tools' 'pnpm' 'FAIL' "Exit code $exit"

        }

    }

}



# OpenCode

if (Test-CommandAvailable -Name opencode) {

    Add-Result 'Tools' 'opencode' 'OK' 'Already present'

}

elseif (-not (Test-CommandAvailable -Name npm)) {

    Add-Result 'Tools' 'opencode' 'FAIL' 'npm not available'

}

else {

    # Official OpenCode npm installation: npm install -g @opencode/cli

    $openCodeSpec = Resolve-PackageSpec -Name '@opencode/cli' -Version $OpenCodeVersion

    if (-not $openCodeSpec) {

        Add-Result 'Tools' 'opencode' 'SKIP' 'No -OpenCodeVersion supplied and -AllowUnpinnedVersions not set'

    }

    else {

        $exit = Invoke-Native -FilePath npm -Arguments @('install', '--global', $openCodeSpec, '--no-audit', '--no-fund')

        Update-SessionPath -EnsurePath $script:ToolPaths

        if ($exit -eq 0 -and (Test-CommandAvailable -Name opencode)) {

            Add-Result 'Tools' 'opencode' 'OK' $openCodeSpec

        }

        else {

            Add-Result 'Tools' 'opencode' 'FAIL' "Exit code $exit"

        }

    }

}



# -----------------------------------------------------------------------------

# 13. Google Drive for desktop

# -----------------------------------------------------------------------------

Write-Host 'Google Drive: checking installation...' -ForegroundColor Yellow



if (-not $driveExe) {

    $driveInstalled = Install-FromWeb -Name 'Google Drive for desktop' -Url $driveUrl `

        -FileName 'GoogleDriveSetup.exe' -PrefetchKey 'Drive' -SignerPattern 'Google LLC' `

        -ExpectedSha256 $DriveInstallerSha256 `

        -ArgumentList @('--silent', '--desktop_shortcut=false', '--gsuite_shortcuts=false')



    if ($driveInstalled) {

        Start-Sleep -Seconds 2

        $driveExe = Get-GoogleDriveExecutable

    }

}



function Test-DriveNativeStartup {

    $runKeys = @(

        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'

        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'

    )

    foreach ($runKey in $runKeys) {

        $props = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue

        if (-not $props) { continue }

        foreach ($property in $props.PSObject.Properties) {

            if ($property.Name -like 'PS*') { continue }

            if ([string]$property.Value -match 'GoogleDriveFS\.exe') { return "$runKey\$($property.Name)" }

        }

    }

    return $null

}



if ($driveExe) {

    Add-Result 'Applications' 'Google Drive' 'OK' $driveExe.FullName



    $nativeStartup = Test-DriveNativeStartup

    if ($nativeStartup) {

        Add-Result 'Startup' 'Google Drive at logon' 'OK' "Native startup entry present: $nativeStartup"

    }

    else {

        try {

            # Point the task at a version-independent launcher path where

            # available so it survives Drive auto-updates.

            $launcher = Join-Path $env:ProgramFiles 'Google\Drive File Stream\launch.bat'

            $target   = if (Test-Path -LiteralPath $launcher) { $launcher } else { $driveExe.FullName }



            $taskParams = @{

                TaskName    = 'Start Google Drive'

                Action      = New-ScheduledTaskAction -Execute $target

                Trigger     = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name

                Principal   = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited

                Description = 'Starts Google Drive for desktop when the user signs in.'

                Force       = $true

            }

            Register-ScheduledTask @taskParams | Out-Null

            Add-Result 'Startup' 'Google Drive at logon' 'OK' "Scheduled task for $($identity.Name)"

        }

        catch {

            Add-Result 'Startup' 'Google Drive at logon' 'WARN' $_.Exception.Message

        }

    }



    if (-not (Get-Process -Name GoogleDriveFS -ErrorAction SilentlyContinue)) {

        try {

            Start-Process -FilePath $driveExe.FullName

        }

        catch {

            Add-Result 'Applications' 'Google Drive launch' 'WARN' $_.Exception.Message

        }

    }

}

else {

    Add-Result 'Applications' 'Google Drive' 'FAIL' 'Executable not found after installation'

}



# -----------------------------------------------------------------------------

# 14. File Explorer Quick Access - keep Desktop, Downloads and Google Drive

# -----------------------------------------------------------------------------

# Desired state: only Desktop, Downloads and the Google Drive mount are pinned.

# Every other Quick Access entry (Documents, Pictures, Music, Videos, other

# pinned folders) is removed, and frequent folders are hidden so Windows does

# not add them back automatically. Pinning uses Explorer's own pintohome verb.

# That verb toggles the pin, so the current state is always checked first.

Write-Host 'Explorer: configuring Quick Access (Desktop, Downloads, Google Drive)...' -ForegroundColor Yellow



$script:QuickAccessNamespace = 'shell:::{679F85CB-0220-4080-B29B-5540CC05AAB6}'

$script:DriveTaskName        = 'Pin Google Drive to Quick Access'

$script:DriveHelperDir       = Join-Path $env:LOCALAPPDATA 'WorkstationSetup'

$script:DriveHelperPath      = Join-Path $script:DriveHelperDir 'Pin-GoogleDriveQuickAccess.ps1'

$script:DrivePinnedMarker    = Join-Path $script:DriveHelperDir 'google-drive-pinned.flag'



function ConvertTo-QuickAccessKey {

    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }

    $trimmed = $Path.Trim()

    # Keep drive roots as "G:\"; trim the trailing slash on folders.

    if ($trimmed -match '^[A-Za-z]:\\?$') { return ($trimmed.Substring(0, 2) + '\').ToUpperInvariant() }

    return $trimmed.TrimEnd('\').ToUpperInvariant()

}



function Get-QuickAccessItems {

    $shell = New-Object -ComObject Shell.Application

    $items = [System.Collections.Generic.List[psobject]]::new()

    foreach ($item in @($shell.Namespace($script:QuickAccessNamespace).Items())) {

        $pinned = $null

        try { $pinned = $item.ExtendedProperty('System.Home.IsPinned') } catch { $pinned = $null }

        $items.Add([pscustomobject]@{

            Name   = $item.Name

            Path   = $item.Path

            Key    = ConvertTo-QuickAccessKey $item.Path

            # Where Windows does not expose the property, treat the entry as pinned.

            Pinned = if ($null -eq $pinned) { $true } else { [bool]$pinned }

            Item   = $item

        })

    }

    return ,$items

}



function Set-QuickAccessPin {

    param(

        [Parameter(Mandatory)][string]$Path,

        [switch]$Unpin

    )

    $key      = ConvertTo-QuickAccessKey $Path

    $existing = (Get-QuickAccessItems) | Where-Object { $_.Key -eq $key } | Select-Object -First 1



    if ($Unpin) {

        if (-not $existing) { return 'Not present' }

        $verb = if ($existing.Pinned) { 'unpinfromhome' } else { 'removefromhome' }

        $existing.Item.InvokeVerb($verb)

        Start-Sleep -Milliseconds 400

        # Some entries (for example default frequent folders) ignore one verb.

        $still = (Get-QuickAccessItems) | Where-Object { $_.Key -eq $key } | Select-Object -First 1

        if ($still) {

            $fallback = if ($verb -eq 'unpinfromhome') { 'removefromhome' } else { 'unpinfromhome' }

            $still.Item.InvokeVerb($fallback)

            Start-Sleep -Milliseconds 400

            if ((Get-QuickAccessItems) | Where-Object { $_.Key -eq $key }) { throw 'Entry is still present after unpin' }

        }

        return 'Removed'

    }



    if ($existing -and $existing.Pinned) { return 'Already pinned' }

    if (-not (Test-Path -LiteralPath $Path)) { throw "Path not found: $Path" }

    $shell = New-Object -ComObject Shell.Application

    $shell.Namespace($Path).Self.InvokeVerb('pintohome')

    Start-Sleep -Milliseconds 400

    $check = (Get-QuickAccessItems) | Where-Object { $_.Key -eq $key -and $_.Pinned } | Select-Object -First 1

    if (-not $check) { throw 'Pin was not applied' }

    return 'Pinned'

}



function Get-GoogleDriveMountRoot {

    # Google Drive for desktop mounts a virtual drive labelled "Google Drive"

    # (G: by default, but the letter can differ). It appears only after sign-in.

    foreach ($disk in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue)) {

        if ($disk.VolumeName -eq 'Google Drive') { return ($disk.DeviceID + '\') }

    }

    return $null

}



$script:QuickAccessKeep = [ordered]@{

    'Desktop'   = [Environment]::GetFolderPath('Desktop')

    'Downloads' = Get-DownloadsFolder

}

$script:QuickAccessConfigured = $false



try {

    # Back up the Quick Access pin database before changing it.

    $qaDatabase = Join-Path $env:APPDATA 'Microsoft\Windows\Recent\AutomaticDestinations\f01b4d95cf55d32a.automaticDestinations-ms'

    if (Test-Path -LiteralPath $qaDatabase) {

        Copy-Item -LiteralPath $qaDatabase -Destination (Join-Path $script:BackupDir 'quick-access-pins.automaticDestinations-ms') -Force

        Add-Result 'Backup' 'Quick Access pins' 'OK' $qaDatabase

    }



    # Hide frequent folders so Music, Videos, etc. are not re-added automatically.

    Set-RegValues -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer' -Values ([ordered]@{ ShowFrequent = 0 })

    Add-Result 'Explorer' 'Quick Access frequent folders' 'OK' 'Hidden'



    # Pin the folders to keep first, so they hold the top positions.

    foreach ($name in $script:QuickAccessKeep.Keys) {

        try {

            $outcome = Set-QuickAccessPin -Path $script:QuickAccessKeep[$name]

            Add-Result 'Explorer' "Quick Access: $name" 'OK' "$outcome ($($script:QuickAccessKeep[$name]))"

        }

        catch {

            Add-Result 'Explorer' "Quick Access: $name" 'WARN' $_.Exception.Message

        }

    }



    # Remove everything else. The Google Drive mount is preserved if present.

    $keepKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($path in $script:QuickAccessKeep.Values) { [void]$keepKeys.Add((ConvertTo-QuickAccessKey $path)) }

    $driveRoot = Get-GoogleDriveMountRoot

    if ($driveRoot) { [void]$keepKeys.Add((ConvertTo-QuickAccessKey $driveRoot)) }



    foreach ($entry in (Get-QuickAccessItems)) {

        if ($keepKeys.Contains($entry.Key)) { continue }

        try {

            [void](Set-QuickAccessPin -Path $entry.Path -Unpin)

            Add-Result 'Explorer' "Quick Access: $($entry.Name)" 'OK' 'Removed'

        }

        catch {

            Add-Result 'Explorer' "Quick Access: $($entry.Name)" 'WARN' $_.Exception.Message

        }

    }

    $script:QuickAccessConfigured = $true

}

catch {

    Add-Result 'Explorer' 'Quick Access' 'FAIL' $_.Exception.Message

}



# --- Google Drive pin ---------------------------------------------------------

# On a fresh install the Drive volume does not exist until the user completes

# Google Drive sign-in, which happens after this script finishes. In that case

# a per-user scheduled task waits for the mount, pins it once, and then stands

# down. If Drive is already mounted (re-run), it is pinned immediately.

$driveHelper = @'

$ErrorActionPreference = 'Stop'

$namespace = 'shell:::{679F85CB-0220-4080-B29B-5540CC05AAB6}'

$marker    = '__MARKER__'

if (Test-Path -LiteralPath $marker) { exit 0 }

$deadline = (Get-Date).AddMinutes(30)

$root = $null

while (-not $root -and (Get-Date) -lt $deadline) {

    $disk = Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue |

        Where-Object { $_.VolumeName -eq 'Google Drive' } | Select-Object -First 1

    if ($disk) { $root = $disk.DeviceID + '\' } else { Start-Sleep -Seconds 15 }

}

if (-not $root) { exit 1 }

$shell  = New-Object -ComObject Shell.Application

$pinned = $false

foreach ($item in @($shell.Namespace($namespace).Items())) {

    if ($item.Path -and ($item.Path.TrimEnd('\') -ieq $root.TrimEnd('\'))) {

        $flag = $null

        try { $flag = $item.ExtendedProperty('System.Home.IsPinned') } catch { $flag = $null }

        if ($null -eq $flag -or [bool]$flag) { $pinned = $true }

    }

}

# pintohome toggles, so it is invoked only when the drive is not already pinned.

if (-not $pinned) { $shell.Namespace($root).Self.InvokeVerb('pintohome') }

Set-Content -LiteralPath $marker -Value ("Pinned {0} at {1:s}" -f $root, (Get-Date)) -Encoding ASCII

Unregister-ScheduledTask -TaskName '__TASK__' -Confirm:$false -ErrorAction SilentlyContinue

exit 0

'@



if (-not $script:QuickAccessConfigured) {

    Add-Result 'Explorer' 'Quick Access: Google Drive' 'SKIP' 'Quick Access configuration failed'

}

elseif ($driveRoot) {

    try {

        $outcome = Set-QuickAccessPin -Path $driveRoot

        Add-Result 'Explorer' 'Quick Access: Google Drive' 'OK' "$outcome ($driveRoot)"

        Unregister-ScheduledTask -TaskName $script:DriveTaskName -Confirm:$false -ErrorAction SilentlyContinue

    }

    catch {

        Add-Result 'Explorer' 'Quick Access: Google Drive' 'WARN' $_.Exception.Message

    }

}

elseif (-not $driveExe) {

    Add-Result 'Explorer' 'Quick Access: Google Drive' 'SKIP' 'Google Drive for desktop is not installed'

}

else {

    try {

        New-Item -Path $script:DriveHelperDir -ItemType Directory -Force | Out-Null

        Remove-Item -LiteralPath $script:DrivePinnedMarker -Force -ErrorAction SilentlyContinue

        $helperText = $driveHelper.Replace('__MARKER__', $script:DrivePinnedMarker).Replace('__TASK__', $script:DriveTaskName)

        [System.IO.File]::WriteAllText($script:DriveHelperPath, $helperText, [System.Text.UTF8Encoding]::new($false))



        $taskParams = @{

            TaskName    = $script:DriveTaskName

            Action      = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $script:DriveHelperPath)

            Trigger     = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name

            Principal   = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited

            Settings    = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 35) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

            Description = 'Pins the Google Drive for desktop volume to File Explorer Quick Access once it is mounted.'

            Force       = $true

        }

        Register-ScheduledTask @taskParams | Out-Null

        # Start now so the pin is applied as soon as the user signs in to Drive.

        Start-ScheduledTask -TaskName $script:DriveTaskName

        Add-Result 'Explorer' 'Quick Access: Google Drive' 'SKIP' 'Pending Drive sign-in; task will pin it within 30 minutes or at next logon'

    }

    catch {

        Add-Result 'Explorer' 'Quick Access: Google Drive' 'WARN' $_.Exception.Message

    }

}



# -----------------------------------------------------------------------------

# 15. Chrome installation, sign-in policies and DuckDuckGo shortcut

# -----------------------------------------------------------------------------

Write-Host 'Chrome: checking installation and applying policies...' -ForegroundColor Yellow



if (-not $chromeExe) {

    $chromeInstalled = Install-FromWeb -Name 'Google Chrome Enterprise' -Url $chromeUrl `

        -FileName 'googlechromestandaloneenterprise64.msi' -PrefetchKey 'Chrome' `

        -SignerPattern 'Google LLC' -ExpectedSha256 $ChromeInstallerSha256 -Msi



    if ($chromeInstalled) {

        Start-Sleep -Seconds 2

        $chromeExe = Get-ChromeExecutable

    }

}



$chromePolicy       = 'HKLM:\SOFTWARE\Policies\Google\Chrome'

$browserSigninValue = if ($ForceChromeSignIn) { 2 } else { 1 }



# Chrome treats RestrictSigninToPattern as a regular expression. Escape the

# address and anchor it so only that exact account matches.

$signinPattern = if ($GoogleAccountEmail) { '^' + [regex]::Escape($GoogleAccountEmail) + '$' } else { '' }



$duckDuckGoSiteSearch = @(

    [ordered]@{

        name                = 'DuckDuckGo'

        shortcut            = 'ddg'

        url                 = 'https://duckduckgo.com/?q={searchTerms}'

        featured            = $false

        allow_user_override = $true

    }

) | ConvertTo-Json -Depth 5 -Compress

# ConvertTo-Json does not wrap a single-element array in PowerShell 5.1.

if (-not $duckDuckGoSiteSearch.StartsWith('[')) { $duckDuckGoSiteSearch = "[$duckDuckGoSiteSearch]" }



$chromePoliciesApplied = $false

if ($chromeExe) {

    Add-Result 'Applications' 'Google Chrome' 'OK' $chromeExe



    if ($policyWritesAllowed) {

        $chromeValues = [ordered]@{

            BrowserSignin          = $browserSigninValue

            HideFirstRunExperience = 1

            SiteSearchSettings     = $duckDuckGoSiteSearch

        }

        if ($signinPattern) { $chromeValues['RestrictSigninToPattern'] = $signinPattern }



        try {

            Set-RegValues -Path $chromePolicy -Values $chromeValues

            $chromePoliciesApplied = $true

            Add-Result 'Chrome' 'Browser sign-in policy' 'OK' "BrowserSignin=$browserSigninValue; confirm at chrome://policy"

            Add-Result 'Chrome' 'DuckDuckGo search shortcut' 'OK' 'Type ddg followed by Space or Tab'

            if ($signinPattern) {

                Add-Result 'Chrome' 'Permitted primary account' 'OK' $signinPattern

            }

            else {

                Add-Result 'Chrome' 'Permitted primary account' 'SKIP' 'No GoogleAccountEmail supplied'

            }

        }

        catch {

            Add-Result 'Chrome' 'Policy write' 'FAIL' $_.Exception.Message

        }

    }

    else {

        Add-Result 'Chrome' 'Policies' 'SKIP' 'Managed device'

    }



    $signInUrl = if ($GoogleAccountEmail) {

        'https://accounts.google.com/AccountChooser?Email=' +

            [uri]::EscapeDataString($GoogleAccountEmail) +

            '&continue=https%3A%2F%2Fmail.google.com%2F'

    }

    else {

        'https://accounts.google.com/'

    }



    try {

        Start-Process -FilePath $chromeExe -ArgumentList @('--new-window', $signInUrl)

        Add-Result 'Chrome' 'Google sign-in window' 'OK' 'Website sign-in opened; Chrome profile sign-in is separate'

    }

    catch {

        Add-Result 'Chrome' 'Google sign-in window' 'WARN' $_.Exception.Message

    }

}

else {

    Add-Result 'Applications' 'Google Chrome' 'FAIL' 'chrome.exe not found after installation'

}



# -----------------------------------------------------------------------------

# 16. Verification

# -----------------------------------------------------------------------------

if (-not $SkipVerification) {

    Write-Host 'Verification: checking applied settings and installed commands...' -ForegroundColor Yellow



    if ($hardeningApplied) {

        foreach ($protocol in $disabledProtocols) {

            foreach ($role in @('Client', 'Server')) {

                Test-RegValue 'Verify' "$protocol $role disabled" "$protocolRoot\$protocol\$role" 'Enabled' 0

            }

        }

        foreach ($protocol in $enabledProtocols) {

            foreach ($role in @('Client', 'Server')) {

                Test-RegValue 'Verify' "$protocol $role enabled" "$protocolRoot\$protocol\$role" 'Enabled' 1

            }

        }

        Test-RegValue 'Verify' 'NTLMv2 only'              $lsaPath     'LmCompatibilityLevel' 5

        Test-RegValue 'Verify' 'WDigest caching disabled' $wdigestPath 'UseLogonCredential'   0

    }



    if ($policyWritesAllowed) {

        Test-RegValue 'Verify' 'Update download and notify' $wuPolicy   'AUOptions'                     3

        Test-RegValue 'Verify' 'No reboot while logged on'  $wuPolicy   'NoAutoRebootWithLoggedOnUsers' 1

        Test-RegValue 'Verify' 'Edge first run hidden'      $edgePolicy 'HideFirstRunExperience'        1

    }



    Test-RegValue 'Verify' 'Dark mode for applications' $personalise 'AppsUseLightTheme' 0



    if ($chromePoliciesApplied) {

        Test-RegValue 'Verify' 'Chrome browser sign-in'     $chromePolicy 'BrowserSignin'      $browserSigninValue

        Test-RegValue 'Verify' 'DuckDuckGo search shortcut' $chromePolicy 'SiteSearchSettings' $duckDuckGoSiteSearch

        if ($signinPattern) {

            Test-RegValue 'Verify' 'Chrome account restriction' $chromePolicy 'RestrictSigninToPattern' $signinPattern

        }

    }



    if ($script:QuickAccessConfigured) {

        Test-RegValue 'Verify' 'Quick Access frequent folders hidden' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer' 'ShowFrequent' 0

        try {

            $qaNow     = Get-QuickAccessItems

            $qaPinned  = @($qaNow | Where-Object { $_.Pinned } | ForEach-Object { $_.Key })

            foreach ($name in $script:QuickAccessKeep.Keys) {

                if ($qaPinned -contains (ConvertTo-QuickAccessKey $script:QuickAccessKeep[$name])) {

                    Add-Result 'Verify' "Quick Access pinned: $name" 'OK'

                }

                else {

                    Add-Result 'Verify' "Quick Access pinned: $name" 'WARN' 'Not pinned'

                }

            }

            $removed = @{

                'Documents' = [Environment]::GetFolderPath('MyDocuments')

                'Pictures'  = [Environment]::GetFolderPath('MyPictures')

                'Music'     = [Environment]::GetFolderPath('MyMusic')

                'Videos'    = [Environment]::GetFolderPath('MyVideos')

            }

            foreach ($name in $removed.Keys) {

                $key = ConvertTo-QuickAccessKey $removed[$name]

                if ($qaNow | Where-Object { $_.Key -eq $key }) {

                    Add-Result 'Verify' "Quick Access removed: $name" 'WARN' 'Still present'

                }

                else {

                    Add-Result 'Verify' "Quick Access removed: $name" 'OK'

                }

            }

        }

        catch {

            Add-Result 'Verify' 'Quick Access state' 'WARN' $_.Exception.Message

        }

    }



    foreach ($wtSettingsPath in @($wtSettingsPaths)) {

        if (-not $wtSettingsPath) { continue }

        try {

            $wtDefault = (ConvertFrom-Jsonc -Text (Get-Content -LiteralPath $wtSettingsPath -Raw)).defaultProfile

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



    Update-SessionPath -EnsurePath $script:ToolPaths

    $commands = @('choco', 'git', 'node', 'npm', 'uv', 'pnpm', 'opencode', 'oh-my-posh', 'pwsh')

    if (-not $SkipOptionalApps) { $commands += @('rclone', 'ffmpeg') }

    foreach ($command in $commands) {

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

# 17. Optional Explorer restart and cleanup

# -----------------------------------------------------------------------------

if ($RestartExplorer) {

    try {

        Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue

        Start-Sleep -Milliseconds 800

        if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }

    }

    catch {

        Add-Result 'Windows' 'Explorer restart' 'WARN' $_.Exception.Message

    }

}



foreach ($entry in $script:Prefetch.Values) {

    Remove-Job -Job $entry.Job -Force -ErrorAction SilentlyContinue

}

Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue



# -----------------------------------------------------------------------------

# 18. Summary and exit code

# -----------------------------------------------------------------------------

$stopwatch.Stop()



Write-Host "`n"

Write-Host ('=' * 100) -ForegroundColor Cyan

Write-Host ' SETUP SUMMARY' -ForegroundColor Cyan

Write-Host ('=' * 100) -ForegroundColor Cyan



$script:Results |

    Sort-Object Category, Item |

    Format-Table Category, Item, Status, Detail -AutoSize -Wrap |

    Out-String -Width 220 |

    Write-Host



$counts = @{ OK = 0; WARN = 0; FAIL = 0; SKIP = 0 }

foreach ($result in $script:Results) { $counts[$result.Status]++ }



Write-Host ("OK: {0}   WARN: {1}   FAIL: {2}   SKIP: {3}   Elapsed: {4:mm\:ss}" -f

    $counts.OK, $counts.WARN, $counts.FAIL, $counts.SKIP, $stopwatch.Elapsed) -ForegroundColor Cyan



try {

    $logPath = Join-Path (Get-DownloadsFolder) ("setup-summary-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

    $metadata = [pscustomobject]@{

        Category = 'Run'

        Item     = 'Metadata'

        Status   = 'OK'

        Detail   = "Computer=$env:COMPUTERNAME; User=$($identity.Name); Start=$($startTime.ToString('s')); End=$((Get-Date).ToString('s')); RebootRequired=$($script:RebootRequired); Backup=$($script:BackupDir)"

    }

    @($metadata) + $script:Results | Export-Csv -Path $logPath -NoTypeInformation -Encoding UTF8

    Write-Host "Full summary saved to: $logPath" -ForegroundColor DarkGray

    Write-Host "Registry and configuration backups: $($script:BackupDir)" -ForegroundColor DarkGray

}

catch {

    Write-Warning "Could not save summary CSV: $($_.Exception.Message)"

}



Write-Host "`nFirst-run actions required:" -ForegroundColor Yellow

Write-Host '1. Complete the Google sign-in opened in Chrome. Signing in to the website does not sign in the Chrome profile; use the profile icon for that.' -ForegroundColor White

Write-Host '2. Confirm applied browser policies at chrome://policy and edge://policy.' -ForegroundColor White

Write-Host '3. Complete Google Drive authentication when its sign-in window appears. The Google Drive volume is then pinned to Quick Access automatically.' -ForegroundColor White

Write-Host '4. In Chrome, type ddg, press Space or Tab, and then enter your DuckDuckGo search.' -ForegroundColor White

if (-not $RestartExplorer) {

    Write-Host '5. Sign out and back in to apply dark mode fully.' -ForegroundColor White

}



if ($script:RebootRequired) {

    Write-Host "`nA restart is required to apply protocol changes and complete installations." -ForegroundColor Yellow

}



if ($counts.FAIL -gt 0) {

    Write-Host "`n=== Setup completed with failures. Review the summary above. ===`n" -ForegroundColor Red

    $exitCode = 1

}

elseif ($counts.WARN -gt 0) {

    Write-Host "`n=== Setup completed with warnings. ===`n" -ForegroundColor Yellow

    $exitCode = 2

}

else {

    Write-Host "`n=== Setup completed successfully. ===`n" -ForegroundColor Green

    $exitCode = 0

}



# Keep the self-elevated window open so the summary can be read.

if ($Elevated) { [void](https://www.google.com/search?q=Read-Host) }

exit $exitCode

