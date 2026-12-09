#Requires -Version 7.0
<#
.SYNOPSIS
    Performs signed offline upgrade or repair of SQL Tunnel Gateway or Client (WIN-07).
.DESCRIPTION
    Verifies target release bundle SHA256SUMS.txt integrity and Authenticode signatures
    (requiring valid signatures unless -AllowUnsignedLab is explicitly supplied).
    In normal upgrade mode: backs up current binaries and configuration into a versioned
    rollback directory with rollback-manifest.json, stops the service, atomically swaps
    binaries, validates configuration with the new executable, re-applies strict NTFS ACLs,
    starts the service, and monitors readiness up to -ReadinessTimeoutSeconds. If config
    validation or readiness fails, automatically invokes Rollback-SqlTunnel.ps1.

    In -Repair mode: re-applies strict NTFS ACLs, verifies binary SHA-256 hashes, restores
    missing or corrupted binaries from -ReleaseDir (when provided) without overwriting
    live configuration (`config.json`, `config.lkg.json`, `intent-journal.json`, `settings.json`),
    and verifies SCM recovery configuration.
.PARAMETER Role
    Target role: Gateway or Client.
.PARAMETER InstanceId
    Lowercase ASCII instance identifier (defaults to 'default').
.PARAMETER ReleaseDir
    Path to staged release bundle directory (artifacts/release/<version>). Required for upgrade;
    optional for -Repair if only ACL/service repair is needed.
.PARAMETER InstallRoot
    Installed binary directory. Defaults to "$env:ProgramFiles\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER DataRoot
    Data/config/rollback directory. Defaults to "$env:ProgramData\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER ServiceName
    SCM service name. Defaults to SqlTunnelGateway or SqlTunnelClient (or with -<InstanceId>).
.PARAMETER AllowUnsignedLab
    Explicitly permits upgrading from an unsigned-lab bundle (blocked in production per QA-03).
.PARAMETER ForceOfflineUpgrade
    Explicitly permits non-repair signed production upgrades when persisted features.offlineUpgrade is false.
.PARAMETER Repair
    Repairs ACLs, service recovery config, and missing/corrupt binaries without overwriting config.
.PARAMETER ReadinessTimeoutSeconds
    Maximum seconds to wait for post-upgrade service readiness. Defaults to 30.
.PARAMETER NoStart
    Leaves service stopped after binary swap and config validation.
.PARAMETER DryRun
    Validates bundle integrity, signatures, and prints upgrade/repair plan without mutating system.
.EXAMPLE
    pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 -Role Gateway -ReleaseDir artifacts/release/2.0.0 -DryRun -AllowUnsignedLab
.EXAMPLE
    pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 -Role Client -Repair -DryRun
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Gateway', 'Client')]
    [string]$Role,

    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$InstanceId = 'default',

    [string]$ReleaseDir,
    [string]$InstallRoot,
    [string]$DataRoot,
    [string]$ServiceName,
    [switch]$AllowUnsignedLab,
    [switch]$ForceOfflineUpgrade,
    [switch]$Repair,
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

function Test-ReleaseBundleIntegrity {
    param(
        [string]$BundleDir,
        [string]$TargetRole,
        [switch]$AllowUnsigned
    )
    if (-not (Test-Path -LiteralPath $BundleDir)) {
        throw "ReleaseDir not found: $BundleDir"
    }
    $manifestPath = Join-Path $BundleDir 'release-manifest.json'
    $sumsPath = Join-Path $BundleDir 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifestPath)) {
        throw "release-manifest.json missing in '$BundleDir'."
    }
    if (-not (Test-Path -LiteralPath $sumsPath)) {
        throw "SHA256SUMS.txt missing in '$BundleDir'."
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $roleDir = Join-Path $BundleDir $TargetRole
    $exePath = Join-Path $roleDir "SqlTunnel.$TargetRole.exe"
    if (-not (Test-Path -LiteralPath $exePath)) {
        throw "Target role executable missing in release bundle: $exePath"
    }

    # Verify SHA256SUMS.txt entries
    $sumLines = Get-Content -LiteralPath $sumsPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $verifiedCount = 0
    foreach ($line in $sumLines) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}(.+)$') {
            throw "Malformed line in SHA256SUMS.txt: '$line'"
        }
        $expectedHash = $Matches[1].ToLowerInvariant()
        $relPath = $Matches[2].Trim()
        $fullPath = Join-Path $BundleDir ($relPath -replace '/', '\')
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw "File listed in SHA256SUMS.txt is missing: $relPath"
        }
        $actualHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for '$relPath': expected $expectedHash, got $actualHash"
        }
        $verifiedCount++
    }
    if ($verifiedCount -eq 0) {
        throw 'SHA256SUMS.txt contained zero entries.'
    }

    # Verify Authenticode signatures
    $signTargets = @()
    $signTargets += Get-ChildItem -LiteralPath $roleDir -Filter 'SqlTunnel.*.exe' -File
    $signTargets += Get-ChildItem -LiteralPath $roleDir -Filter 'SqlTunnel.*.dll' -File
    $scriptsDir = Join-Path $BundleDir 'scripts'
    if (Test-Path -LiteralPath $scriptsDir) {
        $signTargets += Get-ChildItem -LiteralPath $scriptsDir -Filter '*.ps1' -Recurse -File
    }

    $invalidSigs = @()
    foreach ($item in $signTargets) {
        $sig = Get-AuthenticodeSignature -FilePath $item.FullName
        if ($sig.Status -ne 'Valid') {
            $invalidSigs += "$($item.Name): $($sig.Status)"
        }
    }

    if ($invalidSigs.Count -gt 0) {
        if (-not $AllowUnsigned) {
            throw "Release bundle signature check failed (pass -AllowUnsignedLab for non-production lab only): $($invalidSigs -join '; ')"
        }
        Write-Warning "Unsigned/untrusted artifacts allowed via -AllowUnsignedLab ($($invalidSigs.Count) files). NOT permitted for production."
    }

    return $manifest
}

if (-not $IsWindows) {
    throw 'Upgrade-SqlTunnel.ps1 targets Windows hosts only.'
}

$IsSimulation = $DryRun.IsPresent -or $WhatIfPreference
$elevated = Test-IsElevated
if (-not $elevated -and -not $IsSimulation) {
    [Console]::Error.WriteLine('Administrator privileges are required to upgrade or repair SQL Tunnel. No changes were made.')
    exit 3
}

$suffix = if ($InstanceId -eq 'default') { '' } else { "-$InstanceId" }
if (-not $ServiceName) { $ServiceName = "SqlTunnel$Role$suffix" }
if (-not $InstallRoot) { $InstallRoot = Join-Path $env:ProgramFiles "SqlTunnel\$Role$suffix" }
if (-not $DataRoot) { $DataRoot = Join-Path $env:ProgramData "SqlTunnel\$Role$suffix" }
$ServiceAccount = "NT SERVICE\$ServiceName"
$ExeName = "SqlTunnel.$Role.exe"
$TargetExe = Join-Path $InstallRoot $ExeName
$ConfigJsonPath = Join-Path $DataRoot 'config.json'
$LkgJsonPath = Join-Path $DataRoot 'config.lkg.json'
$IntentJournalPath = Join-Path $DataRoot 'intent-journal.json'
$SettingsPath = Join-Path $DataRoot 'settings.json'
$InstallManifestPath = Join-Path $DataRoot 'install-manifest.json'

function Resolve-ActiveValidationConfigPath {
    if (Test-Path -LiteralPath $ConfigJsonPath) { return $ConfigJsonPath }
    if (Test-Path -LiteralPath $LkgJsonPath) { return $LkgJsonPath }
    if (Test-Path -LiteralPath $SettingsPath) { return $SettingsPath }
    return $null
}

function Set-RestrictedDataAndInstallAcls {
    $rx = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $modify = [System.Security.AccessControl.FileSystemRights]::Modify
    Set-RestrictedDirectoryAcl -Path $InstallRoot -ServiceAccountName $ServiceAccount -ServiceRights $rx
    if (Test-Path -LiteralPath $DataRoot) {
        Set-RestrictedDirectoryAcl -Path $DataRoot -ServiceAccountName $ServiceAccount -ServiceRights $modify
    }
    foreach ($sub in @('state', 'logs', 'audit')) {
        $subPath = Join-Path $DataRoot $sub
        if (Test-Path -LiteralPath $subPath) {
            Set-RestrictedDirectoryAcl -Path $subPath -ServiceAccountName $ServiceAccount -ServiceRights $modify
        }
    }
    $rbDir = Join-Path $DataRoot 'rollback'
    if (Test-Path -LiteralPath $rbDir) {
        Set-RestrictedDirectoryAcl -Path $rbDir -ServiceAccountName $ServiceAccount -ServiceRights $rx
    }
}

function Test-OfflineUpgradePolicy {
    param(
        [string]$ConfigFilePath,
        [switch]$IsRepair,
        [switch]$AllowUnsigned,
        [switch]$ForceOffline
    )

    if ($IsRepair) {
        return
    }
    if (-not $ConfigFilePath -or -not (Test-Path -LiteralPath $ConfigFilePath)) {
        return
    }

    $cfg = Get-Content -LiteralPath $ConfigFilePath -Raw | ConvertFrom-Json
    $featuresProp = $cfg.PSObject.Properties['features']
    if (-not $featuresProp -or $null -eq $featuresProp.Value) {
        return
    }
    $offlineProp = $featuresProp.Value.PSObject.Properties['offlineUpgrade']
    if (-not $offlineProp -or $null -eq $offlineProp.Value) {
        return
    }

    if ([bool]$offlineProp.Value) {
        return
    }

    if ($ForceOffline) {
        Write-Warning "Persisted config '$ConfigFilePath' has features.offlineUpgrade=false; proceeding due to explicit -ForceOfflineUpgrade."
        return
    }

    if ($AllowUnsigned) {
        Write-Warning "Persisted config '$ConfigFilePath' has features.offlineUpgrade=false; policy gate bypassed ONLY because -AllowUnsignedLab was supplied (blocked in signed production mode)."
        return
    }

    [Console]::Error.WriteLine("FEATURE_DISABLED: Persisted configuration '$ConfigFilePath' has features.offlineUpgrade=false. Signed production offline upgrades require features.offlineUpgrade=true or explicit -ForceOfflineUpgrade.")
    exit 6
}

function Invoke-AtomicDirectorySwap {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$TargetDir,
        [Parameter(Mandatory = $true)][string]$RequiredFileName,
        [Parameter(Mandatory = $true)][string]$Stamp,
        [scriptblock]$PreCommitHook
    )

    $targetNormalized = $TargetDir.TrimEnd('\', '/')
    $parentDir = [System.IO.Path]::GetDirectoryName($targetNormalized)
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        $null = New-Item -ItemType Directory -Path $parentDir -Force
    }

    $uniqueSuffix = "$Stamp.$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $stagingDir = "$targetNormalized.staging.$uniqueSuffix"
    $oldDir = "$targetNormalized.old.$uniqueSuffix"

    $swappedOld = $false
    $swappedNew = $false

    try {
        $null = New-Item -ItemType Directory -Path $stagingDir -Force
        Copy-Item -Path (Join-Path $SourceDir '*') -Destination $stagingDir -Recurse -Force
        if (-not (Test-Path -LiteralPath (Join-Path $stagingDir $RequiredFileName))) {
            throw "Staged executable missing: $RequiredFileName"
        }

        if (Test-Path -LiteralPath $targetNormalized) {
            [System.IO.Directory]::Move($targetNormalized, $oldDir)
            $swappedOld = $true
        }

        if ($PreCommitHook) {
            & $PreCommitHook $stagingDir $targetNormalized $oldDir
        }

        [System.IO.Directory]::Move($stagingDir, $targetNormalized)
        $swappedNew = $true

        if (-not (Test-Path -LiteralPath (Join-Path $targetNormalized $RequiredFileName))) {
            throw "Swapped target executable missing: $RequiredFileName"
        }
    }
    catch {
        $swapErr = $_.Exception.Message
        if ($swappedOld -and (Test-Path -LiteralPath $oldDir)) {
            try {
                if ($swappedNew -and (Test-Path -LiteralPath $targetNormalized)) {
                    $failedDir = "$targetNormalized.failed.$uniqueSuffix"
                    [System.IO.Directory]::Move($targetNormalized, $failedDir)
                    Remove-Item -LiteralPath $failedDir -Recurse -Force -ErrorAction SilentlyContinue
                }
                if (-not (Test-Path -LiteralPath $targetNormalized)) {
                    [System.IO.Directory]::Move($oldDir, $targetNormalized)
                }
            }
            catch {
                throw "CRITICAL: Binary swap failed ($swapErr) and failed to restore '$oldDir' back to '$targetNormalized': $($_.Exception.Message)"
            }
        }
        throw "Binary swap error: $swapErr"
    }
    finally {
        if (Test-Path -LiteralPath $stagingDir) {
            Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if ($swappedOld -and (Test-Path -LiteralPath $oldDir)) {
        try {
            Remove-Item -LiteralPath $oldDir -Recurse -Force -ErrorAction Stop
        }
        catch {
            Write-Warning "Upgraded directory is live, but could not remove superseded backup '$oldDir': $($_.Exception.Message)"
        }
    }
}

if (-not $Repair -and -not $ReleaseDir) {
    throw '-ReleaseDir is required unless -Repair is specified.'
}

$PreviewConfigPath = Resolve-ActiveValidationConfigPath
Test-OfflineUpgradePolicy -ConfigFilePath $PreviewConfigPath -IsRepair:$Repair -AllowUnsigned:$AllowUnsignedLab -ForceOffline:$ForceOfflineUpgrade

$ReleaseManifest = $null
if ($ReleaseDir) {
    $ReleaseManifest = Test-ReleaseBundleIntegrity -BundleDir $ReleaseDir -TargetRole $Role -AllowUnsigned:$AllowUnsignedLab
}

Write-Host "=== SQL Tunnel $(if ($Repair) { 'Repair' } else { 'Upgrade' }) Plan ==="
Write-Host "  Role           : $Role"
Write-Host "  InstanceId     : $InstanceId"
Write-Host "  ServiceName    : $ServiceName"
Write-Host "  InstallRoot    : $InstallRoot"
Write-Host "  DataRoot       : $DataRoot"
Write-Host "  ConfigSource   : $(if ($PreviewConfigPath) { $PreviewConfigPath } else { '(not present in DataRoot)' })"
if ($ReleaseManifest) {
    Write-Host "  TargetVersion  : $($ReleaseManifest.version) (signing: $($ReleaseManifest.signing.mode))"
}

if ($DryRun) {
    Write-Host '[DryRun] Verification and plan checks succeeded. No system changes were made.'
    return
}

# Repair Mode (WIN-07)
if ($Repair) {
    if (-not (Test-Path -LiteralPath $InstallRoot)) {
        throw "InstallRoot '$InstallRoot' does not exist. Run Install-SqlTunnel.ps1 first."
    }

    # Check/restore missing or mismatched binaries when ReleaseDir is provided (never overwrite settings.json)
    if ($ReleaseDir) {
        $bundleRoleDir = Join-Path $ReleaseDir $Role
        $bundleFiles = Get-ChildItem -LiteralPath $bundleRoleDir -Recurse -File
        foreach ($bf in $bundleFiles) {
            $rel = [System.IO.Path]::GetRelativePath($bundleRoleDir, $bf.FullName)
            $dest = Join-Path $InstallRoot $rel
            $expectedHash = (Get-FileHash -LiteralPath $bf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $needsRestore = $true
            if (Test-Path -LiteralPath $dest) {
                $actualHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
                $needsRestore = ($actualHash -ne $expectedHash)
            }
            if ($needsRestore -and $PSCmdlet.ShouldProcess($dest, "Restore missing or mismatched file '$rel'")) {
                $destParent = Split-Path $dest -Parent
                if (-not (Test-Path -LiteralPath $destParent)) {
                    $null = New-Item -ItemType Directory -Path $destParent -Force
                }
                Copy-Item -LiteralPath $bf.FullName -Destination $dest -Force
            }
        }
    }
    elseif (Test-Path -LiteralPath $InstallManifestPath) {
        $im = Get-Content -LiteralPath $InstallManifestPath -Raw | ConvertFrom-Json
        foreach ($prop in $im.files.PSObject.Properties) {
            $dest = Join-Path $InstallRoot ($prop.Name -replace '/', '\')
            if (-not (Test-Path -LiteralPath $dest)) {
                throw "Missing installed file '$($prop.Name)'. Supply -ReleaseDir to restore missing binaries."
            }
            $actualHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne [string]$prop.Value) {
                throw "Hash mismatch for '$($prop.Name)'. Supply -ReleaseDir to restore corrupted binaries."
            }
        }
    }

    # Re-apply strict NTFS ACLs without overwriting live configuration
    if ($PSCmdlet.ShouldProcess($InstallRoot, 'Re-apply strict NTFS ACLs on InstallRoot and DataRoot')) {
        Set-RestrictedDataAndInstallAcls
    }

    # Verify SCM failure recovery actions
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $PSCmdlet.ShouldProcess($ServiceName, 'Re-apply SCM failure recovery schedule')) {
        $null = & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 2>&1
        $null = & sc.exe failureflag $ServiceName 1 2>&1
    }

    Write-Host "Repair completed for $ServiceName (existing configuration preserved)."
    return
}

# Normal Upgrade Mode (WIN-07)
if (-not (Test-Path -LiteralPath $TargetExe)) {
    throw "Existing installation not found at '$TargetExe'. Run Install-SqlTunnel.ps1 for initial install."
}
$ValidationConfigPath = Resolve-ActiveValidationConfigPath
if (-not $ValidationConfigPath) {
    throw "No existing configuration found in '$DataRoot' (checked config.json, config.lkg.json, and settings.json)."
}

$prevVersion = 'unknown'
if (Test-Path -LiteralPath $InstallManifestPath) {
    $prevManifest = Get-Content -LiteralPath $InstallManifestPath -Raw | ConvertFrom-Json
    if ($prevManifest.version) { $prevVersion = [string]$prevManifest.version }
}
else {
    $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($TargetExe)
    if ($fvi.ProductVersion) { $prevVersion = $fvi.ProductVersion }
}

$targetVersion = [string]$ReleaseManifest.version
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$RollbackBase = Join-Path $DataRoot 'rollback'
$BackupDir = Join-Path $RollbackBase "$stamp-$prevVersion-to-$targetVersion"
$BackupBinDir = Join-Path $BackupDir 'binaries'
$BackupCfgDir = Join-Path $BackupDir 'config'

$svc = Get-Service -Name $ServiceName -ErrorAction Stop
$wasRunning = ($svc.Status -eq 'Running')

# 1. Create versioned rollback backup + rollback-manifest.json
if ($PSCmdlet.ShouldProcess($BackupDir, "Back up current binaries ($prevVersion) and config")) {
    $null = New-Item -ItemType Directory -Path $BackupBinDir -Force
    $null = New-Item -ItemType Directory -Path $BackupCfgDir -Force
    Copy-Item -Path (Join-Path $InstallRoot '*') -Destination $BackupBinDir -Recurse -Force

    $configHashes = [ordered]@{}
    foreach ($cfgName in @('config.json', 'config.lkg.json', 'intent-journal.json', 'settings.json')) {
        $srcFile = Join-Path $DataRoot $cfgName
        if (Test-Path -LiteralPath $srcFile) {
            $dstFile = Join-Path $BackupCfgDir $cfgName
            Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
            $configHashes[$cfgName] = (Get-FileHash -LiteralPath $dstFile -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }

    if (Test-Path -LiteralPath $InstallManifestPath) {
        Copy-Item -LiteralPath $InstallManifestPath -Destination (Join-Path $BackupCfgDir 'install-manifest.json') -Force
    }
    $stateDir = Join-Path $DataRoot 'state'
    if (Test-Path -LiteralPath $stateDir) {
        Copy-Item -LiteralPath $stateDir -Destination (Join-Path $BackupCfgDir 'state') -Recurse -Force
    }

    $backupHashes = @{}
    Get-ChildItem -LiteralPath $BackupBinDir -Recurse -File | ForEach-Object {
        $rel = [System.IO.Path]::GetRelativePath($BackupBinDir, $_.FullName).Replace('\', '/')
        $backupHashes[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $cfgHash = if ($configHashes.Contains('config.json')) {
        $configHashes['config.json']
    }
    elseif ($configHashes.Contains('config.lkg.json')) {
        $configHashes['config.lkg.json']
    }
    elseif ($configHashes.Contains('settings.json')) {
        $configHashes['settings.json']
    }
    else {
        $null
    }

    $rollbackManifest = [ordered]@{
        schemaVersion      = 1
        role               = $Role
        instanceId         = $InstanceId
        serviceName        = $ServiceName
        serviceAccount     = $ServiceAccount
        installRoot        = $InstallRoot
        dataRoot           = $DataRoot
        previousVersion    = $prevVersion
        targetVersion      = $targetVersion
        previousWasRunning = $wasRunning
        createdAtUtc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        configSha256       = $cfgHash
        configHashes       = $configHashes
        binaryHashes       = $backupHashes
    }
    $rollbackManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BackupDir 'rollback-manifest.json') -Encoding UTF8
}

$RollbackScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'rollback\Rollback-SqlTunnel.ps1'

function Invoke-AutoRollback {
    param([string]$Reason)
    Write-Warning "Upgrade failed ($Reason). Initiating automatic rollback from '$BackupDir'..."
    if (-not (Test-Path -LiteralPath $RollbackScript)) {
        throw "Automatic rollback aborted: Rollback-SqlTunnel.ps1 not found at $RollbackScript. Manual recovery required from '$BackupDir'."
    }
    $rbArgs = @(
        '-Role', $Role,
        '-InstanceId', $InstanceId,
        '-RollbackDir', $BackupDir,
        '-InstallRoot', $InstallRoot,
        '-DataRoot', $DataRoot,
        '-ServiceName', $ServiceName,
        '-ReadinessTimeoutSeconds', $ReadinessTimeoutSeconds
    )
    if (-not $wasRunning -or $NoStart) {
        $rbArgs += '-NoStart'
    }
    & $RollbackScript @rbArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Automatic rollback exited with code $LASTEXITCODE. Manual intervention required."
    }
    [Console]::Error.WriteLine("Upgrade to $targetVersion failed ($Reason); rolled back to $prevVersion.")
    exit 7
}

# 2. Stop service cleanly before binary swap
if ($wasRunning) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop service prior to binary swap')) {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
}

# 3. Stage new binaries and swap atomically (non-destructive sibling rename)
$SourceRoleDir = Join-Path $ReleaseDir $Role
if ($PSCmdlet.ShouldProcess($InstallRoot, "Stage and atomically swap binaries from $SourceRoleDir")) {
    try {
        Invoke-AtomicDirectorySwap -SourceDir $SourceRoleDir -TargetDir $InstallRoot -RequiredFileName $ExeName -Stamp $stamp
    }
    catch {
        Invoke-AutoRollback -Reason $_.Exception.Message
    }
}

# 4. Validate config schema & semantics with new binary
if ($PSCmdlet.ShouldProcess($ValidationConfigPath, 'Validate configuration with upgraded binary')) {
    & $TargetExe --validate-config --config $ValidationConfigPath --data-root $DataRoot
    if ($LASTEXITCODE -ne 0) {
        Invoke-AutoRollback -Reason "Config validation failed with exit code $LASTEXITCODE"
    }
}

# 5. Re-apply strict NTFS ACLs and update install-manifest.json
if ($PSCmdlet.ShouldProcess($InstallRoot, 'Apply strict NTFS ACLs and update install-manifest.json')) {
    Set-RestrictedDataAndInstallAcls
    $newHashes = @{}
    Get-ChildItem -LiteralPath $InstallRoot -Recurse -File | ForEach-Object {
        $rel = [System.IO.Path]::GetRelativePath($InstallRoot, $_.FullName).Replace('\', '/')
        $newHashes[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $newManifest = [ordered]@{
        schemaVersion  = 1
        role           = $Role
        instanceId     = $InstanceId
        version        = $targetVersion
        serviceName    = $ServiceName
        serviceAccount = $ServiceAccount
        installRoot    = $InstallRoot
        dataRoot       = $DataRoot
        upgradedAtUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        rollbackBackup = $BackupDir
        files          = $newHashes
    }
    $newManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $InstallManifestPath -Encoding UTF8
}

# 6. Start service and run readiness check (auto-rollback on failure)
if (-not $NoStart) {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Start upgraded service and verify readiness within ${ReadinessTimeoutSeconds}s")) {
        try {
            Start-Service -Name $ServiceName -ErrorAction Stop
            $deadline = (Get-Date).AddSeconds($ReadinessTimeoutSeconds)
            $ready = $false
            while ((Get-Date) -lt $deadline) {
                $svc.Refresh()
                if ($svc.Status -eq 'Running') {
                    & $TargetExe --status --config $ValidationConfigPath --data-root $DataRoot *> $null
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
                Invoke-AutoRollback -Reason "Service '$ServiceName' failed readiness check within ${ReadinessTimeoutSeconds}s (SCM status: $($svc.Status))"
            }
        }
        catch {
            Invoke-AutoRollback -Reason "Service startup error: $($_.Exception.Message)"
        }
    }
}

Write-Host "Upgrade to v$targetVersion succeeded for $ServiceName. Rollback snapshot retained at '$BackupDir'."
