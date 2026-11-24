#Requires -Version 7.0
<#
.SYNOPSIS
    Restores SQL Tunnel Gateway or Client binaries and compatible configuration from a rollback snapshot (WIN-07 / QA-05).
.DESCRIPTION
    Locates the specified or latest rollback directory containing rollback-manifest.json,
    verifies backup binary and configuration SHA-256 hashes before mutating the live system,
    stops the SCM service, restores prior binaries and compatible settings.json (preserving
    logs and audit trails), validates configuration with the restored binary, re-applies strict
    NTFS ACLs, starts the service (unless -NoStart), and verifies readiness within
    -ReadinessTimeoutSeconds.
.PARAMETER Role
    Target role: Gateway or Client.
.PARAMETER InstanceId
    Lowercase ASCII instance identifier (defaults to 'default').
.PARAMETER RollbackDir
    Path to a specific versioned rollback snapshot directory containing rollback-manifest.json.
    Defaults to the newest rollback snapshot under <DataRoot>\rollback\.
.PARAMETER InstallRoot
    Installed binary directory. Defaults to "$env:ProgramFiles\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER DataRoot
    Data/config/rollback directory. Defaults to "$env:ProgramData\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER ServiceName
    SCM service name. Defaults to SqlTunnelGateway or SqlTunnelClient (or with -<InstanceId>).
.PARAMETER KeepCurrentConfig
    Restores binaries only and keeps the current <DataRoot>\settings.json.
.PARAMETER ReadinessTimeoutSeconds
    Maximum seconds to wait for service readiness after rollback. Defaults to 30.
.PARAMETER NoStart
    Leaves service stopped after restoring files and validating configuration.
.PARAMETER DryRun
    Validates rollback snapshot integrity and prints the rollback plan without mutating the system.
.EXAMPLE
    pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway -DryRun
.EXAMPLE
    pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway -RollbackDir "C:\ProgramData\SqlTunnel\Gateway\rollback\20261124T100000Z-2.0.0-to-2.1.0"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Gateway', 'Client')]
    [string]$Role,

    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$InstanceId = 'default',

    [string]$RollbackDir,
    [string]$InstallRoot,
    [string]$DataRoot,
    [string]$ServiceName,
    [switch]$KeepCurrentConfig,
    [ValidateRange(5, 300)]
    [int]$ReadinessTimeoutSeconds = 30,
    [switch]$NoStart,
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

function Set-RestrictedDirectoryAcl {
    param(
        [string]$Path,
        [string]$ServiceAccountName,
        [System.Security.AccessControl.FileSystemRights]$ServiceRights
    )
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $svcAccount = New-Object System.Security.Principal.NTAccount($ServiceAccountName)

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svcAccount, $ServiceRights, $inherit, $prop, $allow)))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

if (-not $IsWindows) {
    throw 'Rollback-SqlTunnel.ps1 targets Windows hosts only.'
}

$IsSimulation = $DryRun.IsPresent -or $WhatIfPreference
$elevated = Test-IsElevated
if (-not $elevated -and -not $IsSimulation) {
    Write-Error 'Administrator privileges are required to roll back SQL Tunnel. No changes were made.'
    exit 3
}

$suffix = if ($InstanceId -eq 'default') { '' } else { "-$InstanceId" }
if (-not $ServiceName) { $ServiceName = "SqlTunnel$Role$suffix" }
if (-not $InstallRoot) { $InstallRoot = Join-Path $env:ProgramFiles "SqlTunnel\$Role$suffix" }
if (-not $DataRoot) { $DataRoot = Join-Path $env:ProgramData "SqlTunnel\$Role$suffix" }
$ServiceAccount = "NT SERVICE\$ServiceName"
$ExeName = "SqlTunnel.$Role.exe"

if (-not $RollbackDir) {
    $rbRoot = Join-Path $DataRoot 'rollback'
    if (-not (Test-Path -LiteralPath $rbRoot)) {
        if ($IsSimulation) {
            Write-Warning "Rollback directory '$rbRoot' does not exist on this host (simulation complete)."
            return
        }
        throw "No rollback directory found at '$rbRoot'."
    }
    $latest = Get-ChildItem -LiteralPath $rbRoot -Directory |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'rollback-manifest.json') } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if (-not $latest) {
        if ($IsSimulation) {
            Write-Warning "No rollback-manifest.json snapshots found under '$rbRoot' (simulation complete)."
            return
        }
        throw "No rollback snapshots with rollback-manifest.json found under '$rbRoot'."
    }
    $RollbackDir = $latest.FullName
}

$ManifestPath = Join-Path $RollbackDir 'rollback-manifest.json'
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "rollback-manifest.json not found in '$RollbackDir'."
}

$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if ($Manifest.role -ne $Role) {
    throw "Rollback manifest role '$($Manifest.role)' does not match requested Role '$Role'."
}

$BackupBinDir = Join-Path $RollbackDir 'binaries'
$BackupCfgFile = Join-Path $RollbackDir 'config\settings.json'

# Verify backup binary integrity
foreach ($prop in $Manifest.binaryHashes.PSObject.Properties) {
    $file = Join-Path $BackupBinDir ($prop.Name -replace '/', '\')
    if (-not (Test-Path -LiteralPath $file)) {
        throw "Backed-up binary file missing: $file"
    }
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne [string]$prop.Value) {
        throw "Backed-up binary SHA-256 mismatch for '$($prop.Name)': expected $($prop.Value), got $actual"
    }
}

if (-not $KeepCurrentConfig) {
    if (-not (Test-Path -LiteralPath $BackupCfgFile)) {
        throw "Backed-up settings.json missing at '$BackupCfgFile'."
    }
    $cfgActual = (Get-FileHash -LiteralPath $BackupCfgFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($cfgActual -ne [string]$Manifest.configSha256) {
        throw "Backed-up settings.json SHA-256 mismatch: expected $($Manifest.configSha256), got $cfgActual"
    }
}

Write-Host '=== SQL Tunnel Rollback Plan ==='
Write-Host "  Role            : $Role"
Write-Host "  ServiceName     : $ServiceName"
Write-Host "  RollbackDir     : $RollbackDir"
Write-Host "  RestoreVersion  : $($Manifest.previousVersion) (from $($Manifest.targetVersion))"
Write-Host "  RestoreConfig   : $(-not $KeepCurrentConfig)"
Write-Host "  InstallRoot     : $InstallRoot"
Write-Host "  DataRoot        : $DataRoot"

if ($DryRun) {
    Write-Host '[DryRun] Rollback snapshot integrity verified. No system changes were made.'
    return
}

# 1. Stop service if running
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop service prior to rollback')) {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
}

# 2. Restore binaries
if ($PSCmdlet.ShouldProcess($InstallRoot, "Restore binaries from $BackupBinDir")) {
    if (Test-Path -LiteralPath $InstallRoot) {
        Get-ChildItem -LiteralPath $InstallRoot -Force | Remove-Item -Recurse -Force
    }
    else {
        $null = New-Item -ItemType Directory -Path $InstallRoot -Force
    }
    Copy-Item -Path (Join-Path $BackupBinDir '*') -Destination $InstallRoot -Recurse -Force
}

# 3. Restore compatible configuration (preserving logs and audit trail)
$SettingsPath = Join-Path $DataRoot 'settings.json'
if (-not $KeepCurrentConfig) {
    if ($PSCmdlet.ShouldProcess($SettingsPath, "Restore compatible settings.json from $BackupCfgFile")) {
        Copy-Item -LiteralPath $BackupCfgFile -Destination $SettingsPath -Force
    }
}

# 4. Validate restored configuration with restored binary
$TargetExe = Join-Path $InstallRoot $ExeName
if ($PSCmdlet.ShouldProcess($SettingsPath, 'Validate restored configuration')) {
    & $TargetExe --validate-config --config $SettingsPath --data-root $DataRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Restored configuration failed validation (exit $LASTEXITCODE). Leave service stopped and follow manual recovery runbook."
    }
}

# 5. Re-apply strict NTFS ACLs and update install-manifest.json
$rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
$InstallManifestPath = Join-Path $DataRoot 'install-manifest.json'
if ($PSCmdlet.ShouldProcess($InstallRoot, 'Re-apply strict NTFS ACLs and update install-manifest.json')) {
    Set-RestrictedDirectoryAcl -Path $InstallRoot -ServiceAccountName $ServiceAccount -ServiceRights $rx
    $backupInstallManifest = Join-Path $RollbackDir 'config\install-manifest.json'
    if (Test-Path -LiteralPath $backupInstallManifest) {
        Copy-Item -LiteralPath $backupInstallManifest -Destination $InstallManifestPath -Force
    }

    $Manifest | Add-Member -NotePropertyName 'rolledBackAtUtc' -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) -Force
    $Manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
}

# 6. Start service and verify readiness
if (-not $NoStart -and $svc) {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Start rolled-back service and verify readiness within ${ReadinessTimeoutSeconds}s")) {
        Start-Service -Name $ServiceName -ErrorAction Stop
        $deadline = (Get-Date).AddSeconds($ReadinessTimeoutSeconds)
        $ready = $false
        while ((Get-Date) -lt $deadline) {
            $svc.Refresh()
            if ($svc.Status -eq 'Running') {
                & $TargetExe --status --config $SettingsPath --data-root $DataRoot *> $null
                if ($LASTEXITCODE -eq 0) {
                    $ready = $true
                    break
                }
            }
            elseif ($svc.Status -eq 'Stopped') {
                break
            }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) {
            Write-Error "ROLLBACK_FAILED: Service '$ServiceName' did not reach ready state within ${ReadinessTimeoutSeconds}s after rollback. Follow docs/deployment-guide.md manual recovery."
            exit 7
        }
    }
}

Write-Host "Rollback to v$($Manifest.previousVersion) completed for $ServiceName."
