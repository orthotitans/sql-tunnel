#Requires -Version 7.0
<#
.SYNOPSIS
    Idempotently installs SQL Tunnel Gateway or Client as a restricted Windows Service.
.DESCRIPTION
    Validates OS support, administrator elevation (unless -WhatIf/-DryRun), instance ID,
    configuration semantics, TCP port availability, and certificate prerequisites before
    making changes (WIN-02). Installs binaries to Program Files\SqlTunnel\<Role> (or -InstallRoot),
    configures %ProgramData%\SqlTunnel\<Role> (or -DataRoot) with strict NTFS ACLs for SYSTEM,
    Administrators, and NT SERVICE\<ServiceName> (explicitly removing Users/Everyone access),
    registers the Windows service with delayed/auto startup and bounded failure recovery
    (5s / 15s / 60s, reset 24h per WIN-04), and optionally creates an explicit, non-wildcard
    Gateway inbound firewall rule when -ConfigureFirewall is specified.
.PARAMETER Role
    Service role to install: Gateway or Client.
.PARAMETER InstanceId
    Lowercase ASCII instance identifier (defaults to 'default').
.PARAMETER SourceDir
    Directory containing published binaries for the selected role. Auto-detected when run
    from a release bundle or repository artifacts/release folder.
.PARAMETER ConfigPath
    Path to initial JSON configuration file. Copied to <DataRoot>\settings.json only if absent
    (unless -OverwriteConfig is specified).
.PARAMETER InstallRoot
    Target installation directory. Defaults to "$env:ProgramFiles\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER DataRoot
    Target data/config/logs directory. Defaults to "$env:ProgramData\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER ServiceName
    SCM service name. Defaults to SqlTunnelGateway or SqlTunnelClient (or with -<InstanceId>).
.PARAMETER StartupType
    Windows service startup mode: DelayedAuto (default) or Automatic.
.PARAMETER ConfigureFirewall
    Opt-in switch to create/update an explicit Gateway inbound firewall rule (never wildcard, never port 3389).
.PARAMETER GatewayListenIp
    Explicit private IP for Gateway firewall rule (falls back to config listener.bindAddress).
.PARAMETER GatewayListenPort
    Explicit TCP port for Gateway firewall rule (falls back to config listener.port).
.PARAMETER AllowedSourceCidrs
    Explicit approved source CIDRs for Gateway firewall rule (falls back to config listener.allowedSourceCidrs).
.PARAMETER OverwriteConfig
    Overwrites an existing <DataRoot>\settings.json with -ConfigPath.
.PARAMETER StartService
    Starts the installed service and waits up to 30s for readiness.
.PARAMETER SkipCertCheck
    Skips checking the configured certificate store (LocalMachine\My or CurrentUser\My) for the configured certificate fingerprint (useful for lab staging).
.PARAMETER DryRun
    Prints the full installation plan and performs non-mutating validation without requiring elevation.
.EXAMPLE
    pwsh -File scripts/install/Install-SqlTunnel.ps1 -Role Gateway -DryRun -ConfigPath config/gateway.example.json
.EXAMPLE
    pwsh -File scripts/install/Install-SqlTunnel.ps1 -Role Client -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Gateway', 'Client')]
    [string]$Role,

    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$InstanceId = 'default',

    [string]$SourceDir,
    [string]$ConfigPath,
    [string]$InstallRoot,
    [string]$DataRoot,
    [string]$ServiceName,

    [ValidateSet('Automatic', 'DelayedAuto')]
    [string]$StartupType = 'DelayedAuto',

    [switch]$ConfigureFirewall,
    [string]$GatewayListenIp,
    [int]$GatewayListenPort = 0,
    [string[]]$AllowedSourceCidrs,
    [switch]$OverwriteConfig,
    [switch]$StartService,
    [switch]$SkipCertCheck,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsElevated {
    if (-not $IsWindows) { return $false }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-WildcardOrUnsafeAddress {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $true }
    $v = $Value.Trim()
    return ($v -in @('*', '0.0.0.0', '::', '0.0.0.0/0', '::/0', 'Any', 'any'))
}

function Resolve-DefaultSourceDir {
    param([string]$TargetRole)
    # Case 1: script is inside <release>/scripts/install/Install-SqlTunnel.ps1
    $bundleCandidate = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) $TargetRole
    if (Test-Path -LiteralPath (Join-Path $bundleCandidate "SqlTunnel.$TargetRole.exe")) {
        return (Resolve-Path -LiteralPath $bundleCandidate).Path
    }
    # Case 2: script is inside repo scripts/install/Install-SqlTunnel.ps1 -> artifacts/release/<latest>/<Role>
    $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    $releaseRoot = Join-Path $repoRoot 'artifacts\release'
    if (Test-Path -LiteralPath $releaseRoot) {
        $latest = Get-ChildItem -LiteralPath $releaseRoot -Directory | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($latest) {
            $artCandidate = Join-Path $latest.FullName $TargetRole
            if (Test-Path -LiteralPath (Join-Path $artCandidate "SqlTunnel.$TargetRole.exe")) {
                return (Resolve-Path -LiteralPath $artCandidate).Path
            }
        }
    }
    return $null
}

function Set-RestrictedDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ServiceAccountName,
        [Parameter(Mandatory = $true)][System.Security.AccessControl.FileSystemRights]$ServiceRights,
        [switch]$IncludeServiceAccount
    )

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    # Disable inheritance and remove all inherited rules
    $acl.SetAccessRuleProtection($true, $false)

    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))

    if ($IncludeServiceAccount) {
        $svcAccount = New-Object System.Security.Principal.NTAccount($ServiceAccountName)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svcAccount, $ServiceRights, $inherit, $prop, $allow)))
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Invoke-Sc {
    param([string[]]$ScArgs)
    $out = & sc.exe @ScArgs 2>&1
    $code = $LASTEXITCODE
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = ($out -join [Environment]::NewLine)
    }
}

$IsSimulation = $DryRun.IsPresent -or $WhatIfPreference

# 1. OS & Architecture validation (WIN-02)
if (-not $IsWindows) {
    throw 'Install-SqlTunnel.ps1 targets Windows hosts only.'
}
$osVersion = [System.Environment]::OSVersion.Version
if ($osVersion.Build -lt 14393) {
    throw "Unsupported Windows build $($osVersion.Build). Minimum qualified baseline is Windows 10 / Windows Server 2016 (build 14393+)."
}
$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "Unsupported OS architecture $arch. Only win-x64 is supported."
}

# 2. Elevation validation (WIN-02-T02) — fail BEFORE any partial changes
$elevated = Test-IsElevated
if (-not $elevated -and -not $IsSimulation) {
    [Console]::Error.WriteLine('Administrator privileges are required to install the Windows service and configure restricted Program Files / ProgramData ACLs. No changes were made.')
    exit 3
}

# 3. Resolve defaults
$suffix = if ($InstanceId -eq 'default') { '' } else { "-$InstanceId" }
if (-not $ServiceName) {
    $ServiceName = "SqlTunnel$Role$suffix"
}
if (-not $InstallRoot) {
    $InstallRoot = Join-Path $env:ProgramFiles "SqlTunnel\$Role$suffix"
}
if (-not $DataRoot) {
    $DataRoot = Join-Path $env:ProgramData "SqlTunnel\$Role$suffix"
}
$ServiceAccount = "NT SERVICE\$ServiceName"

if (-not $SourceDir) {
    $SourceDir = Resolve-DefaultSourceDir -TargetRole $Role
}
$ExeName = "SqlTunnel.$Role.exe"
if (-not $SourceDir) {
    if ($IsSimulation) {
        Write-Warning "No published binary directory found automatically for $Role. Pass -SourceDir <path> for actual installation."
        $SourceDir = "<published-$Role-dir>"
    }
    else {
        throw "SourceDir not specified and no published $ExeName found in bundle or artifacts/release/."
    }
}
elseif (-not (Test-Path -LiteralPath (Join-Path $SourceDir $ExeName))) {
    if (-not $IsSimulation) {
        throw "Published executable '$ExeName' not found in SourceDir '$SourceDir'."
    }
    Write-Warning "Executable '$ExeName' not found in SourceDir '$SourceDir' (continuing simulation)."
}

# 4. Configuration & port/firewall prerequisite validation (WIN-02)
$TargetConfigJsonPath = Join-Path $DataRoot 'config.json'
$TargetSettingsPath = Join-Path $DataRoot 'settings.json'
$EffectiveConfigSource = if ($ConfigPath) {
    $ConfigPath
}
elseif (Test-Path -LiteralPath $TargetConfigJsonPath) {
    $TargetConfigJsonPath
}
elseif (Test-Path -LiteralPath $TargetSettingsPath) {
    $TargetSettingsPath
}
else {
    $null
}
$ParsedConfig = $null

if ($ConfigPath -and -not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Specified ConfigPath not found: $ConfigPath"
}

if ($EffectiveConfigSource) {
    $ParsedConfig = Get-Content -LiteralPath $EffectiveConfigSource -Raw | ConvertFrom-Json
    if ($ParsedConfig.schemaVersion -ne 1) {
        throw "Unsupported config schemaVersion '$($ParsedConfig.schemaVersion)' in $EffectiveConfigSource (expected 1)."
    }
    $expectedRole = $Role.ToLowerInvariant()
    if ($ParsedConfig.role -ne $expectedRole) {
        throw "Config role '$($ParsedConfig.role)' does not match requested Role '$expectedRole'."
    }

    if ($Role -eq 'Gateway' -and $ParsedConfig.listener) {
        if (-not $GatewayListenIp) { $GatewayListenIp = [string]$ParsedConfig.listener.bindAddress }
        if ($GatewayListenPort -eq 0) { $GatewayListenPort = [int]$ParsedConfig.listener.port }
        if (-not $AllowedSourceCidrs -or $AllowedSourceCidrs.Count -eq 0) {
            $AllowedSourceCidrs = @($ParsedConfig.listener.allowedSourceCidrs)
        }
    }
}

# Check port safety and availability
$portsToCheck = @()
if ($Role -eq 'Gateway' -and $ParsedConfig -and $ParsedConfig.listener) {
    if (Test-WildcardOrUnsafeAddress -Value ([string]$ParsedConfig.listener.bindAddress)) {
        throw "Unsafe gateway bindAddress '$($ParsedConfig.listener.bindAddress)' rejected."
    }
    if ([int]$ParsedConfig.listener.port -eq 3389) {
        throw 'Port 3389 (RDP) is strictly prohibited for SQL Tunnel listeners.'
    }
    $portsToCheck += [PSCustomObject]@{ Address = [string]$ParsedConfig.listener.bindAddress; Port = [int]$ParsedConfig.listener.port }
}
elseif ($Role -eq 'Client' -and $ParsedConfig -and $ParsedConfig.mappings) {
    foreach ($m in $ParsedConfig.mappings) {
        if ($m.enabled) {
            if ([string]$m.bindAddress -notin @('127.0.0.1', '::1')) {
                throw "Unsafe client bindAddress '$($m.bindAddress)' in mapping '$($m.id)'. Client listeners must bind loopback only."
            }
            if ([int]$m.localPort -eq 3389) {
                throw 'Port 3389 (RDP) is strictly prohibited.'
            }
            $portsToCheck += [PSCustomObject]@{ Address = [string]$m.bindAddress; Port = [int]$m.localPort }
        }
    }
}

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$activeListeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
foreach ($ep in $portsToCheck) {
    $inUse = $activeListeners | Where-Object {
        $_.Port -eq $ep.Port -and ($_.Address.ToString() -eq $ep.Address -or $_.Address.ToString() -eq '0.0.0.0' -or $_.Address.ToString() -eq '::')
    }
    if ($inUse -and (-not $existingSvc -or $existingSvc.Status -ne 'Running')) {
        $msg = "TCP endpoint $($ep.Address):$($ep.Port) is already occupied by another process. Choose an approved free port; existing process will not be displaced."
        if ($IsSimulation) { Write-Warning $msg } else { throw $msg }
    }
}

# Validate firewall parameters if opt-in requested
$FirewallRuleName = "SqlTunnel-$Role-$InstanceId-Ingress"
if ($ConfigureFirewall) {
    if ($Role -eq 'Client') {
        Write-Host 'Client binds loopback (127.0.0.1 / ::1) only; no inbound firewall rule is needed or created.'
    }
    else {
        if (Test-WildcardOrUnsafeAddress -Value $GatewayListenIp) {
            throw "Firewall rule requires an explicit non-wildcard private -GatewayListenIp (got '$GatewayListenIp')."
        }
        if ($GatewayListenPort -lt 1 -or $GatewayListenPort -gt 65535 -or $GatewayListenPort -eq 3389) {
            throw "Firewall rule requires an explicit TCP port 1..65535 excluding 3389 (got $GatewayListenPort)."
        }
        if (-not $AllowedSourceCidrs -or $AllowedSourceCidrs.Count -eq 0) {
            throw 'Firewall rule requires explicit -AllowedSourceCidrs (no wildcard/Any).'
        }
        foreach ($cidr in $AllowedSourceCidrs) {
            if (Test-WildcardOrUnsafeAddress -Value $cidr) {
                throw "Wildcard/unrestricted CIDR '$cidr' is prohibited in SqlTunnel firewall rules."
            }
        }
    }
}

# Check certificate availability across all configured certificates (unless -SkipCertCheck)
if (-not $SkipCertCheck -and $ParsedConfig) {
    $certSpecs = @()
    if ($Role -eq 'Gateway' -and $ParsedConfig.listener -and $ParsedConfig.listener.certificate) {
        $certSpecs += $ParsedConfig.listener.certificate
    }
    elseif ($Role -eq 'Client' -and $ParsedConfig.profiles) {
        foreach ($prof in $ParsedConfig.profiles) {
            if ($prof.certificate) {
                $certSpecs += $prof.certificate
            }
        }
    }
    foreach ($certSpec in $certSpecs) {
        $fpProp = $certSpec.PSObject.Properties['fingerprintSha256']
        $certFp = if ($fpProp -and $null -ne $fpProp.Value) { [string]$fpProp.Value } else { '' }

        if ($certSpec.PSObject.Properties['storeLocation']) {
            throw "Certificate configuration uses unsupported legacy property 'storeLocation'; use canonical 'store' ('LocalMachine' or 'CurrentUser')."
        }

        $storeProp = $certSpec.PSObject.Properties['store']
        $storeLoc = if ($storeProp -and $null -ne $storeProp.Value -and -not [string]::IsNullOrWhiteSpace([string]$storeProp.Value)) {
            [string]$storeProp.Value
        }
        else {
            'LocalMachine'
        }

        if ($storeLoc -notin @('LocalMachine', 'CurrentUser')) {
            throw "Unsupported certificate store '$storeLoc' (expected 'LocalMachine' or 'CurrentUser')."
        }

        if ($certFp -and ($certFp -notmatch '^(A{64}|B{64}|C{64})$')) {
            $storePath = "Cert:\$storeLoc\My"
            $foundCert = Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue |
                Where-Object {
                    $sha256 = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($_.RawData))).Replace('-', '')
                    $sha256 -ieq $certFp -or $_.Thumbprint -ieq $certFp
                }
            if (-not $foundCert) {
                $aclHint = if ($storeLoc -eq 'CurrentUser') {
                    "Provision certificate in $storePath (or use LocalMachine\My with private key Read access for '$ServiceAccount' if running as a Windows service)."
                }
                else {
                    "Provision certificate and grant private key Read access to '$ServiceAccount' before starting the service."
                }
                Write-Warning "Certificate matching '$certFp' was not found in $storePath. $aclHint"
            }
        }
    }
}

$EventSourceName = "SqlTunnel$Role"

# Print execution plan summary
$planSummary = [ordered]@{
    Role              = $Role
    InstanceId        = $InstanceId
    ServiceName       = $ServiceName
    ServiceAccount    = $ServiceAccount
    EventLogSource    = $EventSourceName
    StartupType       = $StartupType
    SourceDir         = $SourceDir
    InstallRoot       = $InstallRoot
    DataRoot          = $DataRoot
    ConfigSource      = if ($EffectiveConfigSource) { $EffectiveConfigSource } else { '(none supplied; existing or manual config required before start)' }
    ConfigureFirewall = [bool]($ConfigureFirewall -and $Role -eq 'Gateway')
    FirewallRuleName  = if ($ConfigureFirewall -and $Role -eq 'Gateway') { $FirewallRuleName } else { '(report only; no firewall change)' }
    Elevated          = $elevated
    Simulation        = $IsSimulation
}
Write-Host '=== SQL Tunnel Installation Plan ==='
$planSummary.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-18}: {1}" -f $_.Key, $_.Value) }

if ($Role -eq 'Gateway' -and -not $ConfigureFirewall -and $GatewayListenIp -and $GatewayListenPort -gt 0) {
    Write-Host "Firewall requirements (not applied; pass -ConfigureFirewall to apply): Inbound TCP $GatewayListenIp`:$GatewayListenPort from [$($AllowedSourceCidrs -join ', ')]"
}

if ($DryRun) {
    Write-Host '[DryRun] Validation succeeded. No system changes were made.'
    return
}

# 5. Stop existing service if reinstalling (idempotency WIN-02-T01)
$TargetExePath = Join-Path $InstallRoot $ExeName
$TargetStateDir = Join-Path $DataRoot 'state'
$TargetLogsDir = Join-Path $DataRoot 'logs'
$TargetAuditDir = Join-Path $DataRoot 'audit'
$TargetRollbackDir = Join-Path $DataRoot 'rollback'

if ($existingSvc -and $existingSvc.Status -ne 'Stopped') {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop existing service prior to idempotent reinstall')) {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
}

# 6. Create directories with initial SYSTEM/Administrators-only ACLs (no Users/Everyone ever)
foreach ($dir in @($InstallRoot, $DataRoot, $TargetStateDir, $TargetLogsDir, $TargetAuditDir, $TargetRollbackDir)) {
    if ($PSCmdlet.ShouldProcess($dir, 'Ensure directory exists with restricted initial ACL')) {
        if (-not (Test-Path -LiteralPath $dir)) {
            $null = New-Item -ItemType Directory -Path $dir -Force
        }
        Set-RestrictedDirectoryAcl -Path $dir -ServiceAccountName $ServiceAccount -ServiceRights ([System.Security.AccessControl.FileSystemRights]::FullControl)
    }
}

# 7. Copy binaries and initial config (only if absent unless -OverwriteConfig)
if ($PSCmdlet.ShouldProcess($InstallRoot, "Copy binaries from $SourceDir")) {
    Copy-Item -Path (Join-Path $SourceDir '*') -Destination $InstallRoot -Recurse -Force
}

if ($ConfigPath) {
    $shouldCopyConfig = (-not (Test-Path -LiteralPath $TargetSettingsPath)) -or $OverwriteConfig
    if ($shouldCopyConfig) {
        if ($PSCmdlet.ShouldProcess($TargetSettingsPath, "Install initial configuration from $ConfigPath")) {
            Copy-Item -LiteralPath $ConfigPath -Destination $TargetSettingsPath -Force
        }
    }
    else {
        Write-Host "Preserving existing configuration at $TargetSettingsPath (use -OverwriteConfig to replace)."
    }
}

# 8. Register or update SCM Windows service idempotently (WIN-02, WIN-04)
$binPathCmd = "`"$TargetExePath`" --config `"$TargetSettingsPath`" --data-root `"$DataRoot`""
$scStart = if ($StartupType -eq 'DelayedAuto') { 'delayed-auto' } else { 'auto' }

if ($PSCmdlet.ShouldProcess($ServiceName, "Register/update Windows service ($ServiceAccount, $StartupType)")) {
    if (-not $existingSvc) {
        $res = Invoke-Sc -ScArgs @('create', $ServiceName, 'binPath=', $binPathCmd, 'start=', $scStart, 'obj=', $ServiceAccount, 'DisplayName=', "SQL Tunnel $Role ($InstanceId)")
        if ($res.ExitCode -ne 0) {
            throw "sc.exe create failed ($($res.ExitCode)): $($res.Output)"
        }
    }
    else {
        $res = Invoke-Sc -ScArgs @('config', $ServiceName, 'binPath=', $binPathCmd, 'start=', $scStart, 'obj=', $ServiceAccount, 'DisplayName=', "SQL Tunnel $Role ($InstanceId)")
        if ($res.ExitCode -ne 0) {
            throw "sc.exe config failed ($($res.ExitCode)): $($res.Output)"
        }
    }

    $null = Invoke-Sc -ScArgs @('sidtype', $ServiceName, 'unrestricted')
    $null = Invoke-Sc -ScArgs @('description', $ServiceName, "SQL Tunnel Gateway v2 $Role service (instance '$InstanceId').")
    # Bounded failure recovery: 5s, 15s, 60s, reset after 24h (86400s)
    $failRes = Invoke-Sc -ScArgs @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
    if ($failRes.ExitCode -ne 0) {
        throw "sc.exe failure failed ($($failRes.ExitCode)): $($failRes.Output)"
    }
    $null = Invoke-Sc -ScArgs @('failureflag', $ServiceName, '1')
}

# 8b. Register Windows Event Log source during elevated install (OBS-04)
if ($PSCmdlet.ShouldProcess($EventSourceName, "Register Windows Event Log source in 'Application' log")) {
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($EventSourceName)) {
            [System.Diagnostics.EventLog]::CreateEventSource($EventSourceName, 'Application')
        }
    }
    catch {
        Write-Warning "Unable to register Windows Event Log source '$EventSourceName': $($_.Exception.Message)"
    }
}

# 9. Apply final NTFS ACLs including NT SERVICE\<ServiceName> (now resolvable in SCM)
$rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
$modify = [System.Security.AccessControl.FileSystemRights]::Modify

if ($PSCmdlet.ShouldProcess($InstallRoot, "Apply strict NTFS ACLs for SYSTEM, Administrators, and $ServiceAccount")) {
    Set-RestrictedDirectoryAcl -Path $InstallRoot -ServiceAccountName $ServiceAccount -ServiceRights $rx -IncludeServiceAccount
    Set-RestrictedDirectoryAcl -Path $DataRoot -ServiceAccountName $ServiceAccount -ServiceRights $modify -IncludeServiceAccount
    Set-RestrictedDirectoryAcl -Path $TargetStateDir -ServiceAccountName $ServiceAccount -ServiceRights $modify -IncludeServiceAccount
    Set-RestrictedDirectoryAcl -Path $TargetLogsDir -ServiceAccountName $ServiceAccount -ServiceRights $modify -IncludeServiceAccount
    Set-RestrictedDirectoryAcl -Path $TargetAuditDir -ServiceAccountName $ServiceAccount -ServiceRights $modify -IncludeServiceAccount
    Set-RestrictedDirectoryAcl -Path $TargetRollbackDir -ServiceAccountName $ServiceAccount -ServiceRights $rx -IncludeServiceAccount
}

# 10. Optional explicit Gateway firewall rule (WIN-02)
$appliedFwRule = $null
if ($ConfigureFirewall -and $Role -eq 'Gateway') {
    if ($PSCmdlet.ShouldProcess($FirewallRuleName, "Configure inbound TCP firewall rule ($GatewayListenIp`:$GatewayListenPort from $($AllowedSourceCidrs -join ','))")) {
        $existingRule = Get-NetFirewallRule -Name $FirewallRuleName -ErrorAction SilentlyContinue
        if ($existingRule) {
            Remove-NetFirewallRule -Name $FirewallRuleName -ErrorAction Stop
        }
        $null = New-NetFirewallRule `
            -Name $FirewallRuleName `
            -DisplayName "SQL Tunnel Gateway ($InstanceId) Inbound" `
            -Description 'Installer-managed explicit inbound rule for SQL Tunnel Gateway TLS listener.' `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalAddress $GatewayListenIp `
            -LocalPort $GatewayListenPort `
            -RemoteAddress $AllowedSourceCidrs `
            -Profile Domain, Private `
            -Group 'SqlTunnel' `
            -Enabled True
        $appliedFwRule = $FirewallRuleName
    }
}

# 11. Write install-manifest.json
$InstallManifestPath = Join-Path $DataRoot 'install-manifest.json'
if ($PSCmdlet.ShouldProcess($InstallManifestPath, 'Write install-manifest.json')) {
    $fileHashes = @{}
    Get-ChildItem -LiteralPath $InstallRoot -Recurse -File | ForEach-Object {
        $rel = [System.IO.Path]::GetRelativePath($InstallRoot, $_.FullName).Replace('\', '/')
        $fileHashes[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($TargetExePath)
    $installManifest = [ordered]@{
        schemaVersion    = 1
        role             = $Role
        instanceId       = $InstanceId
        version          = $versionInfo.ProductVersion
        serviceName      = $ServiceName
        serviceAccount   = $ServiceAccount
        startupType      = $StartupType
        installRoot      = $InstallRoot
        dataRoot         = $DataRoot
        firewallRuleName = $appliedFwRule
        installedAtUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        files            = $fileHashes
    }
    $installManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $InstallManifestPath -Encoding UTF8
}

# 12. Optional start and readiness verification
if ($StartService) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Start Windows service and verify readiness')) {
        Start-Service -Name $ServiceName -ErrorAction Stop
        $svc = Get-Service -Name $ServiceName
        $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-Host "Service '$ServiceName' is Running."
    }
}

Write-Host "Installation completed for $ServiceName."
