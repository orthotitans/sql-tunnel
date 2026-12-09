#Requires -Version 7.0
<#
.SYNOPSIS
    Publishes self-contained win-x64 release artifacts, SBOM, checksums, and manifest for SQL Tunnel Gateway v2.
.DESCRIPTION
    Builds the SqlTunnel.Web production bundle first (so static web assets are embedded and copied),
    restores .NET dependencies with --locked-mode, publishes self-contained win-x64 artifacts for
    SqlTunnel.Gateway, SqlTunnel.Client, and SqlTunnel.Tray into artifacts/release/<version>/,
    generates a CycloneDX 1.5 JSON SBOM (sbom.cdx.json), optionally signs binaries and scripts via
    Windows Kits signtool.exe, writes release-manifest.json, and generates SHA256SUMS.txt.

    If neither -CertThumbprint nor -PfxPath is supplied, signing is explicitly recorded as
    "signed": false, "mode": "unsigned-lab" (never faked), blocking production use per QA-03.
.PARAMETER Version
    Semantic release version. Defaults to <Version> from Directory.Build.props.
.PARAMETER OutputRoot
    Root directory under which <Version>/ is created. Defaults to <repo>/artifacts/release.
.PARAMETER Configuration
    MSBuild configuration (Release or Debug). Defaults to Release.
.PARAMETER Runtime
    Target RID. Defaults to win-x64.
.PARAMETER CertThumbprint
    Certificate thumbprint in CurrentUser\My or LocalMachine\My used by signtool.exe.
.PARAMETER PfxPath
    Path to PFX signing certificate used by signtool.exe.
.PARAMETER PfxPassword
    SecureString password for -PfxPath.
.PARAMETER PfxPasswordEnvVar
    Environment variable name holding the PFX password (avoids exposing password on CLI).
.PARAMETER TimestampUrl
    RFC 3161 timestamp server URL. Defaults to http://timestamp.digicert.com.
.PARAMETER SkipTimestamp
    Skips RFC 3161 timestamping during signtool.exe signing (for offline lab CAs).
.PARAMETER SignToolPath
    Explicit path to signtool.exe. Auto-discovered under Windows Kits 10 x64 if omitted.
.PARAMETER SkipWebBuild
    Skips building src/SqlTunnel.Web (requires dist/ to already exist unless intentional).
.PARAMETER SkipNpmInstall
    Skips running npm ci even if node_modules is missing.
.PARAMETER SingleFile
    Publishes .NET hosts with PublishSingleFile=true.
.PARAMETER Clean
    Removes existing target artifacts/release/<version>/ before publishing.
.PARAMETER Unsigned
    Explicitly builds an unsigned-lab bundle (mutually exclusive with -CertThumbprint and -PfxPath).
.PARAMETER DryRun
    Validates parameters and signing inputs without building, modifying certificate stores, or writing artifacts.
.EXAMPLE
    pwsh -File scripts/publish.ps1 -Version 2.0.0 -Clean
.EXAMPLE
    pwsh -File scripts/publish.ps1 -Version 2.0.0 -CertThumbprint AB12... -Clean
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Version,
    [string]$OutputRoot,
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$CertThumbprint,
    [string]$PfxPath,
    [securestring]$PfxPassword,
    [string]$PfxPasswordEnvVar,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$SkipTimestamp,
    [string]$SignToolPath,
    [switch]$SkipWebBuild,
    [switch]$SkipNpmInstall,
    [switch]$SingleFile,
    [switch]$Clean,
    [switch]$Unsigned,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RepoDefaultVersion {
    param([string]$PropsPath)
    if (Test-Path -LiteralPath $PropsPath) {
        [xml]$xml = Get-Content -LiteralPath $PropsPath -Raw
        $verNode = $xml.Project.PropertyGroup | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
        if ($verNode) {
            return ([string]$verNode).Trim()
        }
    }
    return '2.0.0'
}

function Resolve-SignTool {
    param([string]$ExplicitPath)
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "Specified SignToolPath not found: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $candidates = @()
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($base) {
            $pattern = Join-Path $base 'Windows Kits\10\bin\*\x64\signtool.exe'
            $found = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue
            if ($found) {
                $candidates += $found
            }
        }
    }

    if ($candidates.Count -eq 0) {
        $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
        throw 'Windows Kits signtool.exe (x64) was not found. Install Windows SDK or pass -SignToolPath.'
    }

    $selected = $candidates | Sort-Object {
        $parentVer = Split-Path (Split-Path $_.DirectoryName -Parent) -Leaf
        try { [version]$parentVer } catch { [version]'0.0.0.0' }
    } -Descending | Select-Object -First 1

    return $selected.FullName
}

function ConvertTo-HexFromBase64 {
    param([string]$Base64)
    $bytes = [System.Convert]::FromBase64String($Base64)
    return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function New-CycloneDxSbom {
    param(
        [string]$RepoRoot,
        [string]$ReleaseDir,
        [string]$ReleaseVersion
    )

    $componentMap = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)

    # 1. NuGet packages.lock.json files under src/
    $lockFiles = Get-ChildItem -Path (Join-Path $RepoRoot 'src') -Filter 'packages.lock.json' -Recurse -File
    foreach ($lockFile in $lockFiles) {
        $lockJson = Get-Content -LiteralPath $lockFile.FullName -Raw | ConvertFrom-Json -AsHashtable
        if (-not $lockJson.ContainsKey('dependencies')) { continue }
        foreach ($tfmEntry in $lockJson['dependencies'].GetEnumerator()) {
            foreach ($pkgEntry in $tfmEntry.Value.GetEnumerator()) {
                $pkgName = [string]$pkgEntry.Key
                $pkgInfo = $pkgEntry.Value
                if (-not $pkgInfo.ContainsKey('resolved')) { continue }
                $pkgVer = [string]$pkgInfo['resolved']
                $purl = "pkg:nuget/$pkgName@$pkgVer"
                if ($componentMap.ContainsKey($purl)) { continue }

                $hashes = @()
                if ($pkgInfo.ContainsKey('contentHash') -and $pkgInfo['contentHash']) {
                    try {
                        $hashes += [ordered]@{
                            alg     = 'SHA-512'
                            content = ConvertTo-HexFromBase64 -Base64 ([string]$pkgInfo['contentHash'])
                        }
                    }
                    catch {
                        Write-Warning "Skipping unparseable contentHash for NuGet package $pkgName@$pkgVer"
                    }
                }

                $comp = [ordered]@{
                    type    = 'library'
                    name    = $pkgName
                    version = $pkgVer
                    scope   = 'required'
                    purl    = $purl
                }
                if ($hashes.Count -gt 0) {
                    $comp['hashes'] = $hashes
                }
                $componentMap[$purl] = $comp
            }
        }
    }

    # 2. npm package-lock.json in src/SqlTunnel.Web
    $npmLockPath = Join-Path $RepoRoot 'src\SqlTunnel.Web\package-lock.json'
    if (Test-Path -LiteralPath $npmLockPath) {
        $npmJson = Get-Content -LiteralPath $npmLockPath -Raw | ConvertFrom-Json -AsHashtable
        if ($npmJson.ContainsKey('packages')) {
            foreach ($pkgEntry in $npmJson['packages'].GetEnumerator()) {
                $pkgPath = [string]$pkgEntry.Key
                if ([string]::IsNullOrEmpty($pkgPath)) { continue }
                $pkgInfo = $pkgEntry.Value
                if (-not $pkgInfo.ContainsKey('version')) { continue }

                $idx = $pkgPath.LastIndexOf('node_modules/')
                $pkgName = if ($idx -ge 0) { $pkgPath.Substring($idx + 'node_modules/'.Length) } else { $pkgPath }
                $pkgVer = [string]$pkgInfo['version']
                $purlName = $pkgName -replace '^@', '%40'
                $purl = "pkg:npm/$purlName@$pkgVer"
                if ($componentMap.ContainsKey($purl)) { continue }

                $hashes = @()
                if ($pkgInfo.ContainsKey('integrity') -and $pkgInfo['integrity']) {
                    $integrity = [string]$pkgInfo['integrity']
                    $dashIdx = $integrity.IndexOf('-')
                    if ($dashIdx -gt 0) {
                        $algRaw = $integrity.Substring(0, $dashIdx).ToUpperInvariant()
                        $b64 = $integrity.Substring($dashIdx + 1)
                        $alg = switch ($algRaw) {
                            'SHA512' { 'SHA-512' }
                            'SHA256' { 'SHA-256' }
                            'SHA384' { 'SHA-384' }
                            'SHA1'   { 'SHA-1' }
                            default  { $null }
                        }
                        if ($alg) {
                            try {
                                $hashes += [ordered]@{
                                    alg     = $alg
                                    content = ConvertTo-HexFromBase64 -Base64 $b64
                                }
                            }
                            catch {
                                Write-Warning "Skipping unparseable integrity hash for npm package $pkgName@$pkgVer"
                            }
                        }
                    }
                }

                $isDev = ($pkgInfo.ContainsKey('dev') -and [bool]$pkgInfo['dev'])
                $comp = [ordered]@{
                    type    = 'library'
                    name    = $pkgName
                    version = $pkgVer
                    scope   = if ($isDev) { 'optional' } else { 'required' }
                    purl    = $purl
                }
                if ($pkgInfo.ContainsKey('license') -and $pkgInfo['license']) {
                    $lic = ([string]$pkgInfo['license']).Trim()
                    if ($lic -match '\s(OR|AND|WITH)\s' -or $lic.StartsWith('(')) {
                        $comp['licenses'] = @(
                            [ordered]@{ expression = $lic }
                        )
                    }
                    else {
                        $comp['licenses'] = @(
                            [ordered]@{ license = [ordered]@{ id = $lic } }
                        )
                    }
                }
                if ($hashes.Count -gt 0) {
                    $comp['hashes'] = $hashes
                }
                $componentMap[$purl] = $comp
            }
        }
    }

    # 3. Shipped self-contained .NET runtime packs and RID-specific runtime targets from published *.deps.json
    $depsFiles = if ($ReleaseDir -and (Test-Path -LiteralPath $ReleaseDir)) {
        Get-ChildItem -Path $ReleaseDir -Filter '*.deps.json' -Recurse -File
    }
    else {
        @()
    }

    foreach ($depsFile in $depsFiles) {
        $depsJson = Get-Content -LiteralPath $depsFile.FullName -Raw | ConvertFrom-Json -AsHashtable
        $libraries = if ($depsJson.ContainsKey('libraries') -and $depsJson['libraries']) { $depsJson['libraries'] } else { @{} }
        $targets = if ($depsJson.ContainsKey('targets') -and $depsJson['targets']) { $depsJson['targets'] } else { @{} }

        foreach ($tfmEntry in $targets.GetEnumerator()) {
            $tfmName = [string]$tfmEntry.Key
            $targetMap = $tfmEntry.Value
            if (-not $targetMap) { continue }

            foreach ($libTargetEntry in $targetMap.GetEnumerator()) {
                $libKey = [string]$libTargetEntry.Key
                $libTargetInfo = $libTargetEntry.Value
                if (-not $libTargetInfo) { continue }

                $runtimeCount = if ($libTargetInfo.ContainsKey('runtime') -and $libTargetInfo['runtime']) { $libTargetInfo['runtime'].Count } else { 0 }
                $nativeCount = if ($libTargetInfo.ContainsKey('native') -and $libTargetInfo['native']) { $libTargetInfo['native'].Count } else { 0 }
                if (($runtimeCount + $nativeCount) -eq 0) { continue }

                $slashIdx = $libKey.LastIndexOf('/')
                if ($slashIdx -le 0) { continue }
                $rawName = $libKey.Substring(0, $slashIdx)
                $libVer = $libKey.Substring($slashIdx + 1)
                $libMeta = if ($libraries.ContainsKey($libKey)) { $libraries[$libKey] } else { $null }
                $libType = if ($libMeta -and $libMeta.ContainsKey('type')) { [string]$libMeta['type'] } else { '' }

                if ($libType -eq 'runtimepack' -or $rawName.StartsWith('runtimepack.', [System.StringComparison]::OrdinalIgnoreCase)) {
                    $packName = $rawName -replace '^runtimepack\.', ''
                    $purl = "pkg:nuget/$packName@$libVer"
                    if (-not $componentMap.ContainsKey($purl)) {
                        $componentMap[$purl] = [ordered]@{
                            type       = 'framework'
                            name       = $packName
                            version    = $libVer
                            scope      = 'required'
                            purl       = $purl
                            properties = @(
                                [ordered]@{ name = 'sqltunnel:componentKind'; value = 'dotnet-runtime-pack' },
                                [ordered]@{ name = 'sqltunnel:runtimeTarget'; value = $tfmName },
                                [ordered]@{ name = 'sqltunnel:shippedAssembliesCount'; value = [string]($runtimeCount + $nativeCount) }
                            )
                        }
                    }
                }
                elseif ($libType -eq 'package') {
                    $purl = "pkg:nuget/$rawName@$libVer"
                    if (-not $componentMap.ContainsKey($purl)) {
                        $hashes = @()
                        if ($libMeta -and $libMeta.ContainsKey('sha512') -and $libMeta['sha512']) {
                            $rawSha = [string]$libMeta['sha512']
                            if ($rawSha.StartsWith('sha512-', [System.StringComparison]::OrdinalIgnoreCase)) {
                                try {
                                    $hashes += [ordered]@{
                                        alg     = 'SHA-512'
                                        content = ConvertTo-HexFromBase64 -Base64 $rawSha.Substring(7)
                                    }
                                }
                                catch {
                                    Write-Warning "Skipping unparseable sha512 for runtime target package $rawName@$libVer"
                                }
                            }
                        }
                        $comp = [ordered]@{
                            type    = 'library'
                            name    = $rawName
                            version = $libVer
                            scope   = 'required'
                            purl    = $purl
                        }
                        if ($hashes.Count -gt 0) {
                            $comp['hashes'] = $hashes
                        }
                        $componentMap[$purl] = $comp
                    }
                }
            }
        }
    }

    $sortedComponents = @(
        $componentMap.GetEnumerator() |
        Sort-Object -Property Key |
        ForEach-Object { $_.Value }
    )

    return [ordered]@{
        bomFormat    = 'CycloneDX'
        specVersion  = '1.5'
        serialNumber = "urn:uuid:$([guid]::NewGuid().ToString())"
        version      = 1
        metadata     = [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            tools     = @(
                [ordered]@{
                    vendor  = 'SqlTunnel'
                    name    = 'publish.ps1'
                    version = $ReleaseVersion
                }
            )
            component = [ordered]@{
                type    = 'application'
                name    = 'SqlTunnel'
                version = $ReleaseVersion
            }
        }
        components   = $sortedComponents
    }
}

function Resolve-PfxSecurePassword {
    param(
        [securestring]$SecurePwd,
        [string]$EnvVarName
    )

    if ($SecurePwd) {
        return $SecurePwd
    }

    if ($EnvVarName) {
        $raw = [System.Environment]::GetEnvironmentVariable($EnvVarName)
        if ($null -eq $raw) {
            throw "Environment variable '$EnvVarName' specified by -PfxPasswordEnvVar is not set."
        }
        if ($raw.Length -eq 0) {
            return $null
        }
        $sec = [securestring]::new()
        foreach ($ch in $raw.ToCharArray()) {
            $sec.AppendChar($ch)
        }
        $sec.MakeReadOnly()
        return $sec
    }

    return $null
}

function Import-EphemeralSigningCertificate {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [securestring]$Password,
        [switch]$ValidateOnly
    )

    $flags = if ($ValidateOnly) {
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    }
    else {
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet -bor
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
    }

    $cert = if ($Password) {
        [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($FilePath, $Password, $flags)
    }
    else {
        [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($FilePath, [string]$null, $flags)
    }

    if (-not $cert.HasPrivateKey) {
        $cert.Dispose()
        throw "PFX file '$FilePath' does not contain a private key suitable for code signing."
    }

    if ($ValidateOnly) {
        $thumb = $cert.Thumbprint
        $cert.Dispose()
        return [PSCustomObject]@{
            Thumbprint   = $thumb
            Certificate  = $null
            Store        = $null
            AddedToStore = $false
        }
    }

    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
        [System.Security.Cryptography.X509Certificates.StoreName]::My,
        [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)

    $existing = $store.Certificates.Find(
        [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
        $cert.Thumbprint,
        $false)

    $added = $false
    if ($existing.Count -eq 0) {
        $store.Add($cert)
        $added = $true
    }

    return [PSCustomObject]@{
        Thumbprint   = $cert.Thumbprint
        Certificate  = $cert
        Store        = $store
        AddedToStore = $added
    }
}

function Remove-EphemeralSigningCertificate {
    param($Context)

    if (-not $Context) { return }

    try {
        if ($Context.AddedToStore -and $Context.Certificate) {
            try {
                $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Context.Certificate)
                if ($rsa -is [System.Security.Cryptography.RSACng]) {
                    $rsa.Key.Delete()
                }
                elseif ($rsa -is [System.Security.Cryptography.ICspAsymmetricAlgorithm]) {
                    $rsa.PersistKeyInCsp = $false
                    $rsa.Dispose()
                }
            }
            catch {
                Write-Warning "Failed to purge RSA private key container for ephemeral cert '$($Context.Thumbprint)': $($_.Exception.Message)"
            }

            try {
                $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Context.Certificate)
                if ($ecdsa -is [System.Security.Cryptography.ECDsaCng]) {
                    $ecdsa.Key.Delete()
                }
            }
            catch {
                Write-Warning "Failed to purge ECDSA private key container for ephemeral cert '$($Context.Thumbprint)': $($_.Exception.Message)"
            }

            if ($Context.Store) {
                try {
                    $Context.Store.Remove($Context.Certificate)
                }
                catch {
                    Write-Warning "Failed to remove ephemeral signing cert '$($Context.Thumbprint)' from CurrentUser\My: $($_.Exception.Message)"
                }
            }
        }
    }
    finally {
        if ($Context.Store) {
            $Context.Store.Close()
            $Context.Store.Dispose()
        }
        if ($Context.Certificate) {
            $Context.Certificate.Dispose()
        }
    }
}

function Invoke-SignFile {
    param(
        [Parameter(Mandatory = $true)][string]$SignTool,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$Thumbprint,
        [string]$TsUrl,
        [switch]$NoTimestamp
    )

    # Never pass PFX paths or plaintext passwords (/p) on CLI; sign strictly by store thumbprint (/sha1).
    $argsList = @('sign', '/fd', 'SHA256', '/sha1', $Thumbprint)
    if (-not $NoTimestamp -and $TsUrl) {
        $argsList += @('/tr', $TsUrl, '/td', 'SHA256')
    }
    $argsList += $FilePath

    $output = & $SignTool @argsList 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed for '$FilePath' (exit $LASTEXITCODE): $($output -join [Environment]::NewLine)"
    }
}

function Get-GitMetadata {
    param([string]$RepoRoot)
    Push-Location $RepoRoot
    try {
        $commit = (& git rev-parse HEAD 2>$null | Out-String).Trim()
        $branch = (& git rev-parse --abbrev-ref HEAD 2>$null | Out-String).Trim()
        $tag = (& git describe --tags --exact-match 2>$null | Out-String).Trim()
        $porcelain = & git status --porcelain 2>$null
        return [ordered]@{
            commit = if ($commit) { $commit } else { 'unknown' }
            branch = if ($branch) { $branch } else { 'unknown' }
            tag    = if ($tag) { $tag } else { $null }
            dirty  = ($null -ne $porcelain -and @($porcelain).Count -gt 0)
        }
    }
    finally {
        Pop-Location
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $Version) {
    $Version = Get-RepoDefaultVersion -PropsPath (Join-Path $RepoRoot 'Directory.Build.props')
}
if (-not $OutputRoot) {
    $OutputRoot = Join-Path $RepoRoot 'artifacts\release'
}

if ($Unsigned -and ($CertThumbprint -or $PfxPath)) {
    throw 'Specify either -Unsigned or signing credentials (-CertThumbprint / -PfxPath), not both.'
}
if ($CertThumbprint -and $PfxPath) {
    throw 'Specify either -CertThumbprint or -PfxPath, not both.'
}
if ($PfxPassword -and $PfxPasswordEnvVar) {
    throw 'Specify either -PfxPassword or -PfxPasswordEnvVar, not both.'
}
if ($PfxPath -and -not (Test-Path -LiteralPath $PfxPath)) {
    throw "PFX file not found: $PfxPath"
}

$ReleaseDir = Join-Path $OutputRoot $Version
$IsSimulation = $DryRun.IsPresent -or $WhatIfPreference

if ($IsSimulation) {
    $resolvedDryThumbprint = $CertThumbprint
    if ($PfxPath) {
        $dryPwd = Resolve-PfxSecurePassword -SecurePwd $PfxPassword -EnvVarName $PfxPasswordEnvVar
        $dryCtx = Import-EphemeralSigningCertificate -FilePath $PfxPath -Password $dryPwd -ValidateOnly
        $resolvedDryThumbprint = $dryCtx.Thumbprint
        if (-not $PfxPassword -and $dryPwd) {
            $dryPwd.Dispose()
        }
    }

    Write-Host '=== SQL Tunnel Publish Plan ==='
    Write-Host "  Version       : $Version"
    Write-Host "  Configuration : $Configuration"
    Write-Host "  Runtime       : $Runtime"
    Write-Host "  ReleaseDir    : $ReleaseDir"
    Write-Host "  SigningMode   : $(if ($resolvedDryThumbprint) { "authenticode-signed (thumbprint $resolvedDryThumbprint)" } else { 'unsigned-lab (QA-03 production blocked)' })"
    Write-Host "  SingleFile    : $($SingleFile.IsPresent)"
    Write-Host "  Clean         : $($Clean.IsPresent)"

    if ($DryRun) {
        Write-Host '[DryRun] Validation succeeded. No build, signing, or publish artifacts were written.'
        return
    }
}

Write-Host "Publishing SQL Tunnel Gateway v$Version ($Configuration, $Runtime) -> $ReleaseDir"

if ($Clean -and (Test-Path -LiteralPath $ReleaseDir)) {
    if ($PSCmdlet.ShouldProcess($ReleaseDir, 'Remove existing release directory')) {
        Remove-Item -LiteralPath $ReleaseDir -Recurse -Force
    }
}

if ($PSCmdlet.ShouldProcess($ReleaseDir, 'Create release directory structure')) {
    $null = New-Item -ItemType Directory -Path $ReleaseDir -Force
}

# 1. Build SqlTunnel.Web production bundle first so static assets are embedded/copied
$WebDir = Join-Path $RepoRoot 'src\SqlTunnel.Web'
if (-not $SkipWebBuild) {
    if ($PSCmdlet.ShouldProcess($WebDir, 'Build SqlTunnel.Web production bundle')) {
        Push-Location $WebDir
        try {
            if (-not $SkipNpmInstall -and -not (Test-Path -LiteralPath (Join-Path $WebDir 'node_modules'))) {
                Write-Host '=== Installing SqlTunnel.Web dependencies (npm ci) ==='
                & npm ci
                if ($LASTEXITCODE -ne 0) {
                    throw "npm ci failed with exit code $LASTEXITCODE"
                }
            }
            Write-Host '=== Building SqlTunnel.Web production bundle ==='
            & npm run check:api
            if ($LASTEXITCODE -ne 0) {
                throw "SqlTunnel.Web check:api failed with exit code $LASTEXITCODE"
            }
            & npm run typecheck
            if ($LASTEXITCODE -ne 0) {
                throw "SqlTunnel.Web typecheck failed with exit code $LASTEXITCODE"
            }
            & npx vite build
            if ($LASTEXITCODE -ne 0) {
                throw "SqlTunnel.Web vite build failed with exit code $LASTEXITCODE"
            }
            $webIndex = Join-Path $WebDir 'dist\index.html'
            if (-not (Test-Path -LiteralPath $webIndex)) {
                throw "SqlTunnel.Web build did not produce $webIndex"
            }
        }
        finally {
            Pop-Location
        }
    }
}

# 2. Restore .NET solution with locked-mode first
$SlnPath = Join-Path $RepoRoot 'SqlTunnel.sln'
if ($PSCmdlet.ShouldProcess($SlnPath, 'Restore .NET dependencies with --locked-mode')) {
    Write-Host '=== Restoring .NET solution (--locked-mode) ==='
    & dotnet restore $SlnPath --locked-mode
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet restore --locked-mode failed with exit code $LASTEXITCODE"
    }
}

# 3. Publish self-contained win-x64 executables
# Preserve committed packages.lock.json files while publishing RID-specific self-contained targets
$lockFileSnapshots = @{}
if ($PSCmdlet.ShouldProcess($RepoRoot, 'Snapshot packages.lock.json files prior to RID-specific publish')) {
    Get-ChildItem -Path (Join-Path $RepoRoot 'src') -Filter 'packages.lock.json' -Recurse -File | ForEach-Object {
        $lockFileSnapshots[$_.FullName] = [System.IO.File]::ReadAllBytes($_.FullName)
    }
}

$Targets = @(
    @{ Name = 'SqlTunnel.Gateway'; Project = 'src\SqlTunnel.Gateway\SqlTunnel.Gateway.csproj'; OutSubDir = 'Gateway'; ExpectWeb = $true },
    @{ Name = 'SqlTunnel.Client';  Project = 'src\SqlTunnel.Client\SqlTunnel.Client.csproj';   OutSubDir = 'Client';  ExpectWeb = $true },
    @{ Name = 'SqlTunnel.Tray';    Project = 'src\SqlTunnel.Tray\SqlTunnel.Tray.csproj';       OutSubDir = 'Tray';    ExpectWeb = $false }
)

try {
    foreach ($target in $Targets) {
        $projPath = Join-Path $RepoRoot $target.Project
        $outDir = Join-Path $ReleaseDir $target.OutSubDir
        if ($PSCmdlet.ShouldProcess($outDir, "Publish $($target.Name) ($Runtime, self-contained)")) {
            Write-Host "=== Publishing $($target.Name) -> $outDir ==="
            $pubArgs = @(
                'publish', $projPath,
                '-c', $Configuration,
                '-r', $Runtime,
                '--self-contained', 'true',
                "-p:Version=$Version",
                '-p:RestoreLockedMode=false',
                '-p:DebugType=none',
                '-p:DebugSymbols=false',
                '-o', $outDir
            )
            if ($SingleFile) {
                $pubArgs += @('-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true')
            }
            & dotnet @pubArgs
            if ($LASTEXITCODE -ne 0) {
                throw "dotnet publish failed for $($target.Name) with exit code $LASTEXITCODE"
            }
            $leakedPdbs = @(Get-ChildItem -LiteralPath $outDir -Filter '*.pdb' -Recurse -File)
            if ($leakedPdbs.Count -gt 0) {
                throw "Unexpected .pdb files found in '$outDir': $($leakedPdbs.Name -join ', ')"
            }
            $exePath = Join-Path $outDir "$($target.Name).exe"
            if (-not (Test-Path -LiteralPath $exePath)) {
                throw "Expected published executable not found: $exePath"
            }
            if ($target.ExpectWeb -and -not $SkipWebBuild) {
                $wwwrootIndex = Join-Path $outDir 'wwwroot\index.html'
                if (-not (Test-Path -LiteralPath $wwwrootIndex)) {
                    throw "Expected SqlTunnel.Web static assets at $wwwrootIndex"
                }
            }
        }
    }
}
finally {
    foreach ($entry in $lockFileSnapshots.GetEnumerator()) {
        [System.IO.File]::WriteAllBytes($entry.Key, $entry.Value)
    }
}

# 4. Copy example configs and packaging/lifecycle scripts into release bundle
if ($PSCmdlet.ShouldProcess($ReleaseDir, 'Stage config examples and operational scripts')) {
    $cfgDest = Join-Path $ReleaseDir 'config'
    $null = New-Item -ItemType Directory -Path $cfgDest -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'config\gateway.example.json') -Destination $cfgDest -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'config\client.example.json') -Destination $cfgDest -Force

    $scriptsDest = Join-Path $ReleaseDir 'scripts'
    foreach ($sub in @('install', 'uninstall', 'upgrade', 'rollback', 'verify')) {
        $srcSub = Join-Path $RepoRoot "scripts\$sub"
        if (Test-Path -LiteralPath $srcSub) {
            $dstSub = Join-Path $scriptsDest $sub
            $null = New-Item -ItemType Directory -Path $dstSub -Force
            Copy-Item -Path (Join-Path $srcSub '*.ps1') -Destination $dstSub -Force
        }
    }
}

# 5. Generate CycloneDX 1.5 SBOM
$SbomPath = Join-Path $ReleaseDir 'sbom.cdx.json'
if ($PSCmdlet.ShouldProcess($SbomPath, 'Generate CycloneDX 1.5 JSON SBOM')) {
    Write-Host '=== Generating CycloneDX 1.5 SBOM (sbom.cdx.json) ==='
    $sbom = New-CycloneDxSbom -RepoRoot $RepoRoot -ReleaseDir $ReleaseDir -ReleaseVersion $Version
    $sbom | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $SbomPath -Encoding UTF8
}

# 6. Authenticode signing (explicitly unsigned-lab when no cert supplied; never faked)
$signingRecord = $null
if (($CertThumbprint -or $PfxPath) -and -not $Unsigned) {
    $resolvedSignTool = Resolve-SignTool -ExplicitPath $SignToolPath
    $ephemeralCertContext = $null
    $resolvedSecurePwd = $null
    $effectiveThumbprint = $CertThumbprint

    if ($PSCmdlet.ShouldProcess($ReleaseDir, "Authenticode-sign executables, SqlTunnel DLLs, and scripts using $resolvedSignTool")) {
        try {
            if ($PfxPath) {
                $resolvedSecurePwd = Resolve-PfxSecurePassword -SecurePwd $PfxPassword -EnvVarName $PfxPasswordEnvVar
                $ephemeralCertContext = Import-EphemeralSigningCertificate -FilePath $PfxPath -Password $resolvedSecurePwd
                $effectiveThumbprint = $ephemeralCertContext.Thumbprint
            }

            Write-Host "=== Authenticode signing via $resolvedSignTool (/sha1 $effectiveThumbprint) ==="
            $signTargets = @()
            $signTargets += Get-ChildItem -Path $ReleaseDir -Filter 'SqlTunnel.*.exe' -Recurse -File
            $signTargets += Get-ChildItem -Path $ReleaseDir -Filter 'SqlTunnel.*.dll' -Recurse -File
            $signTargets += Get-ChildItem -Path (Join-Path $ReleaseDir 'scripts') -Filter '*.ps1' -Recurse -File

            foreach ($f in $signTargets) {
                Invoke-SignFile -SignTool $resolvedSignTool -FilePath $f.FullName -Thumbprint $effectiveThumbprint -TsUrl $TimestampUrl -NoTimestamp:$SkipTimestamp
                $sig = Get-AuthenticodeSignature -FilePath $f.FullName
                if ($sig.Status -ne 'Valid') {
                    throw "Signature verification failed after signing '$($f.FullName)': Status=$($sig.Status) ($($sig.StatusMessage))"
                }
            }

            $sampleSig = Get-AuthenticodeSignature -FilePath (Join-Path $ReleaseDir 'Gateway\SqlTunnel.Gateway.exe')
            $signingRecord = [ordered]@{
                signed            = $true
                mode              = 'authenticode-signed'
                productionAllowed = $true
                tool              = $resolvedSignTool
                timestamped       = (-not $SkipTimestamp -and -not [string]::IsNullOrWhiteSpace($TimestampUrl))
                signerSubject     = $sampleSig.SignerCertificate.Subject
                signerThumbprint  = $sampleSig.SignerCertificate.Thumbprint
                signedFileCount   = $signTargets.Count
            }
        }
        finally {
            Remove-EphemeralSigningCertificate -Context $ephemeralCertContext
            if (-not $PfxPassword -and $resolvedSecurePwd) {
                $resolvedSecurePwd.Dispose()
            }
        }
    }
}
else {
    Write-Warning 'No -CertThumbprint or -PfxPath supplied. Recording signed=false, mode=unsigned-lab. Production deployment is BLOCKED (QA-03).'
    $signingRecord = [ordered]@{
        signed            = $false
        mode              = 'unsigned-lab'
        productionAllowed = $false
        reason            = 'No signing certificate (-CertThumbprint or -PfxPath) supplied; production deployment blocked per QA-03.'
    }
}

# 7. Write release-manifest.json
$ManifestPath = Join-Path $ReleaseDir 'release-manifest.json'
if ($PSCmdlet.ShouldProcess($ManifestPath, 'Write release-manifest.json')) {
    $gitMeta = Get-GitMetadata -RepoRoot $RepoRoot
    $componentRecords = @()
    foreach ($t in $Targets) {
        $relExe = "$($t.OutSubDir)/$($t.Name).exe"
        $fullExe = Join-Path $ReleaseDir ($relExe -replace '/', '\')
        $hash = (Get-FileHash -LiteralPath $fullExe -Algorithm SHA256).Hash.ToLowerInvariant()
        $componentRecords += [ordered]@{
            name         = $t.Name
            relativePath = $relExe
            sha256       = $hash
        }
    }

    $knownLimitations = [System.Collections.Generic.List[string]]::new()
    if (-not $signingRecord.signed) {
        $knownLimitations.Add('Unsigned lab build (mode: unsigned-lab); production deployment blocked per QA-03 until Authenticode-signed.')
    }
    $knownLimitations.Add('P2 features (secondaryGateway, rdpVirtualChannel, agListenerRedirection) are excluded from this release.')
    $knownLimitations.Add('P1 features default to disabled and require explicit opt-in configuration.')
    $knownLimitations.Add('Elevated Windows SCM install/reboot/stop-drain and multi-host 72h endurance qualification require dedicated lab hosts per docs/acceptance.md.')

    $manifest = [ordered]@{
        schemaVersion    = 1
        product          = 'SQL Tunnel Gateway'
        version          = $Version
        configuration    = $Configuration
        runtime          = $Runtime
        framework        = 'net10.0-windows'
        builtAtUtc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        source           = $gitMeta
        signing          = $signingRecord
        releaseTier      = 'P0+P1-lab-gated'
        features         = [ordered]@{
            p0Enabled    = $true
            p1DefaultOff = $true
            p2Excluded   = $true
        }
        knownLimitations = @($knownLimitations)
        evidence         = [ordered]@{
            traceabilityMatrix = 'docs/traceability.csv'
            acceptanceGates    = 'docs/acceptance.md'
            networkFeasibility = 'docs/network-feasibility.md'
            deploymentGuide    = 'docs/deployment-guide.md'
            sbom               = 'sbom.cdx.json'
            checksums          = 'SHA256SUMS.txt'
        }
        components       = $componentRecords
        sbom             = 'sbom.cdx.json'
        checksumsFile    = 'SHA256SUMS.txt'
    }
    $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
}

# 8. Generate SHA256SUMS.txt (after signing and manifest generation)
$ChecksumsPath = Join-Path $ReleaseDir 'SHA256SUMS.txt'
if ($PSCmdlet.ShouldProcess($ChecksumsPath, 'Generate SHA256SUMS.txt')) {
    Write-Host '=== Generating SHA256SUMS.txt ==='
    $allFiles = Get-ChildItem -Path $ReleaseDir -Recurse -File |
        Where-Object { $_.FullName -ne $ChecksumsPath } |
        ForEach-Object {
            $rel = [System.IO.Path]::GetRelativePath($ReleaseDir, $_.FullName).Replace('\', '/')
            [PSCustomObject]@{
                RelPath  = $rel
                FullName = $_.FullName
            }
        } |
        Sort-Object -Property RelPath -CaseSensitive

    $lines = foreach ($entry in $allFiles) {
        $sha = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$sha  $($entry.RelPath)"
    }
    $lines | Set-Content -LiteralPath $ChecksumsPath -Encoding UTF8
}

Write-Host "Publish complete: $ReleaseDir"
