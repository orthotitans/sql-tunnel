#Requires -Version 7.0
<#
.SYNOPSIS
    Verifies SQL Tunnel release bundle integrity, SBOM, Authenticode signatures, configs, and executable smoke tests.
.DESCRIPTION
    Validates a published release directory produced by scripts/publish.ps1:
      1. Confirms release-manifest.json, SHA256SUMS.txt, sbom.cdx.json, binaries, web assets, and scripts exist.
      2. Verifies every entry in SHA256SUMS.txt against actual file SHA-256 hashes.
      3. Validates CycloneDX 1.5 JSON SBOM structure and component entries.
      4. Checks Authenticode signatures across executables, SqlTunnel DLLs, and PowerShell scripts,
         explicitly distinguishing signed vs unsigned-lab and failing when -RequireSigned is set (QA-03).
      5. Validates bundled example configurations (no unsafe wildcards, no port 3389, P1 flags default-off).
      6. Parses all bundled PowerShell scripts using System.Management.Automation.Language.Parser.
      7. Executes --version and --validate-config smoke tests on built Gateway and Client executables.
.PARAMETER ReleaseDir
    Path to the release bundle directory (e.g., artifacts/release/2.0.0).
.PARAMETER RequireSigned
    Enforces valid Authenticode signatures on all binaries and scripts (production release gate QA-03).
.PARAMETER SkipSmokeTests
    Skips running --version and --validate-config on the built executables.
.PARAMETER ReportOutPath
    Optional path to write a JSON verification report.
.EXAMPLE
    pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0
.EXAMPLE
    pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0 -RequireSigned
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDir,

    [switch]$RequireSigned,
    [switch]$SkipSmokeTests,
    [string]$ReportOutPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$results = [System.Collections.Generic.List[object]]::new()
$failures = 0

function Add-CheckResult {
    param(
        [string]$Check,
        [bool]$Passed,
        [string]$Detail
    )
    $results.Add([ordered]@{
        check  = $Check
        passed = $Passed
        detail = $Detail
    })
    if (-not $Passed) {
        $script:failures++
    }
    $badge = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1,-28} {2}" -f $badge, $Check, $Detail)
}

if (-not (Test-Path -LiteralPath $ReleaseDir)) {
    throw "ReleaseDir not found: $ReleaseDir"
}
$ReleaseDir = (Resolve-Path -LiteralPath $ReleaseDir).Path

# 1. Required release layout & manifest
$manifestPath = Join-Path $ReleaseDir 'release-manifest.json'
$sumsPath = Join-Path $ReleaseDir 'SHA256SUMS.txt'
$sbomPath = Join-Path $ReleaseDir 'sbom.cdx.json'

$requiredFiles = @(
    'release-manifest.json',
    'SHA256SUMS.txt',
    'sbom.cdx.json',
    'Gateway\SqlTunnel.Gateway.exe',
    'Gateway\wwwroot\index.html',
    'Client\SqlTunnel.Client.exe',
    'Client\wwwroot\index.html',
    'Tray\SqlTunnel.Tray.exe',
    'config\gateway.example.json',
    'config\client.example.json',
    'scripts\install\Install-SqlTunnel.ps1',
    'scripts\uninstall\Uninstall-SqlTunnel.ps1',
    'scripts\upgrade\Upgrade-SqlTunnel.ps1',
    'scripts\rollback\Rollback-SqlTunnel.ps1',
    'scripts\verify\Verify-SqlTunnelRelease.ps1'
)

$missing = @($requiredFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ReleaseDir $_)) })
Add-CheckResult -Check 'ReleaseLayout' -Passed ($missing.Count -eq 0) -Detail $(if ($missing.Count -eq 0) { "All $($requiredFiles.Count) required files present" } else { "Missing: $($missing -join ', ')" })

$manifest = $null
if (Test-Path -LiteralPath $manifestPath) {
    try {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        $ok = ($manifest.schemaVersion -eq 1 -and -not [string]::IsNullOrWhiteSpace($manifest.version) -and $null -ne $manifest.signing)
        Add-CheckResult -Check 'ReleaseManifest' -Passed $ok -Detail "version=$($manifest.version), mode=$($manifest.signing.mode), commit=$($manifest.source.commit)"
    }
    catch {
        Add-CheckResult -Check 'ReleaseManifest' -Passed $false -Detail $_.Exception.Message
    }
}

# 2. SHA256SUMS.txt verification
if (Test-Path -LiteralPath $sumsPath) {
    $sumErrors = @()
    $sumCount = 0
    $lines = Get-Content -LiteralPath $sumsPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}(.+)$') {
            $sumErrors += "Malformed line: $line"
            continue
        }
        $expected = $Matches[1].ToLowerInvariant()
        $rel = $Matches[2].Trim()
        $full = Join-Path $ReleaseDir ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $full)) {
            $sumErrors += "Missing file: $rel"
            continue
        }
        $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            $sumErrors += "Mismatch: $rel"
        }
        $sumCount++
    }
    Add-CheckResult -Check 'Sha256Checksums' -Passed ($sumCount -gt 0 -and $sumErrors.Count -eq 0) -Detail $(if ($sumErrors.Count -eq 0) { "Verified $sumCount files" } else { "$($sumErrors.Count) errors: $($sumErrors -join '; ')" })
}

# 3. CycloneDX 1.5 SBOM structure
if (Test-Path -LiteralPath $sbomPath) {
    try {
        $sbom = Get-Content -LiteralPath $sbomPath -Raw | ConvertFrom-Json
        $sbomOk = (
            $sbom.bomFormat -eq 'CycloneDX' -and
            $sbom.specVersion -eq '1.5' -and
            $sbom.serialNumber -like 'urn:uuid:*' -and
            $null -ne $sbom.metadata.component -and
            @($sbom.components).Count -gt 0
        )
        $badComps = @($sbom.components | Where-Object { -not $_.type -or -not $_.name -or -not $_.version -or -not $_.purl })
        if ($badComps.Count -gt 0) { $sbomOk = $false }
        Add-CheckResult -Check 'CycloneDxSbom' -Passed $sbomOk -Detail "format=$($sbom.bomFormat) $($sbom.specVersion), components=$(@($sbom.components).Count), invalid=$($badComps.Count)"
    }
    catch {
        Add-CheckResult -Check 'CycloneDxSbom' -Passed $false -Detail $_.Exception.Message
    }
}

# 4. Authenticode signatures
$sigTargets = @()
$sigTargets += Get-ChildItem -LiteralPath $ReleaseDir -Filter 'SqlTunnel.*.exe' -Recurse -File
$sigTargets += Get-ChildItem -LiteralPath $ReleaseDir -Filter 'SqlTunnel.*.dll' -Recurse -File
$scriptsRoot = Join-Path $ReleaseDir 'scripts'
if (Test-Path -LiteralPath $scriptsRoot) {
    $sigTargets += Get-ChildItem -LiteralPath $scriptsRoot -Filter '*.ps1' -Recurse -File
}

$validCount = 0
$unsignedCount = 0
$invalidItems = @()
foreach ($f in $sigTargets) {
    $sig = Get-AuthenticodeSignature -FilePath $f.FullName
    if ($sig.Status -eq 'Valid') {
        $validCount++
    }
    elseif ($sig.Status -eq 'NotSigned') {
        $unsignedCount++
    }
    else {
        $invalidItems += "$($f.Name):$($sig.Status)"
    }
}

$claimedSigned = ($null -ne $manifest -and $manifest.signing.signed -eq $true)
if ($invalidItems.Count -gt 0) {
    Add-CheckResult -Check 'AuthenticodeSignatures' -Passed $false -Detail "Invalid/tampered signatures: $($invalidItems -join ', ')"
}
elseif ($claimedSigned -and $unsignedCount -gt 0) {
    Add-CheckResult -Check 'AuthenticodeSignatures' -Passed $false -Detail "Manifest claims signed=true, but $unsignedCount artifacts are unsigned"
}
elseif ($RequireSigned -and $unsignedCount -gt 0) {
    Add-CheckResult -Check 'AuthenticodeSignatures' -Passed $false -Detail "BLOCKED (QA-03): -RequireSigned set, but $unsignedCount artifacts are unsigned-lab ($validCount valid)"
}
else {
    $modeText = if ($unsignedCount -eq 0 -and $validCount -gt 0) { "signed ($validCount valid)" } else { "unsigned-lab ($unsignedCount unsigned, production blocked per QA-03)" }
    Add-CheckResult -Check 'AuthenticodeSignatures' -Passed $true -Detail $modeText
}

# 5. Example configs validation
foreach ($cfgRel in @('config\gateway.example.json', 'config\client.example.json')) {
    $cfgPath = Join-Path $ReleaseDir $cfgRel
    if (Test-Path -LiteralPath $cfgPath) {
        try {
            $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
            $allFeaturesOff = $true
            foreach ($p in $cfg.features.PSObject.Properties) {
                if ([bool]$p.Value) { $allFeaturesOff = $false }
            }
            $portSafe = $true
            if ($cfg.role -eq 'gateway') {
                if ([int]$cfg.listener.port -eq 3389 -or $cfg.listener.bindAddress -in @('0.0.0.0', '::', '*')) { $portSafe = $false }
            }
            elseif ($cfg.role -eq 'client') {
                foreach ($m in $cfg.mappings) {
                    if ([int]$m.localPort -eq 3389 -or $m.bindAddress -notin @('127.0.0.1', '::1')) { $portSafe = $false }
                }
            }
            $cfgOk = ($cfg.schemaVersion -eq 1 -and $allFeaturesOff -and $portSafe)
            Add-CheckResult -Check "Config_$($cfg.role)" -Passed $cfgOk -Detail "schemaVersion=$($cfg.schemaVersion), allP1FlagsOff=$allFeaturesOff, safeEndpoints=$portSafe"
        }
        catch {
            Add-CheckResult -Check "Config_$cfgRel" -Passed $false -Detail $_.Exception.Message
        }
    }
}

# 6. PowerShell script AST syntax verification
if (Test-Path -LiteralPath $scriptsRoot) {
    $psFiles = Get-ChildItem -LiteralPath $scriptsRoot -Filter '*.ps1' -Recurse -File
    $parseErrors = @()
    foreach ($ps in $psFiles) {
        $tokens = $null
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($ps.FullName, [ref]$tokens, [ref]$errs)
        if ($errs -and $errs.Count -gt 0) {
            $parseErrors += "$($ps.Name): $($errs.Count) error(s)"
        }
    }
    Add-CheckResult -Check 'PowerShellSyntax' -Passed ($parseErrors.Count -eq 0) -Detail $(if ($parseErrors.Count -eq 0) { "Parsed $($psFiles.Count) scripts with 0 errors" } else { $parseErrors -join '; ' })
}

# 7. Executable smoke checks (--version and --validate-config)
if (-not $SkipSmokeTests) {
    $gwExe = Join-Path $ReleaseDir 'Gateway\SqlTunnel.Gateway.exe'
    $gwCfg = Join-Path $ReleaseDir 'config\gateway.example.json'
    $clExe = Join-Path $ReleaseDir 'Client\SqlTunnel.Client.exe'
    $clCfg = Join-Path $ReleaseDir 'config\client.example.json'

    foreach ($smoke in @(
        @{ Name = 'Gateway_Version'; Exe = $gwExe; Args = @('--version') },
        @{ Name = 'Gateway_ValidateConfig'; Exe = $gwExe; Args = @('--validate-config', '--config', $gwCfg) },
        @{ Name = 'Client_Version'; Exe = $clExe; Args = @('--version') },
        @{ Name = 'Client_ValidateConfig'; Exe = $clExe; Args = @('--validate-config', '--config', $clCfg) }
    )) {
        if (Test-Path -LiteralPath $smoke.Exe) {
            try {
                $out = & $smoke.Exe @($smoke.Args) 2>&1
                $exitCode = $LASTEXITCODE
                $outText = ($out | Out-String).Trim()
                $detail = if ($outText) { "exit=$exitCode, output='$outText'" } else { "exit=$exitCode" }
                Add-CheckResult -Check "Smoke_$($smoke.Name)" -Passed ($exitCode -eq 0) -Detail $detail
            }
            catch {
                Add-CheckResult -Check "Smoke_$($smoke.Name)" -Passed $false -Detail $_.Exception.Message
            }
        }
    }
}

if ($ReportOutPath) {
    $reportDir = Split-Path $ReportOutPath -Parent
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        $null = New-Item -ItemType Directory -Path $reportDir -Force
    }
    [ordered]@{
        verifiedAtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        releaseDir    = $ReleaseDir
        passed        = ($failures -eq 0)
        failureCount  = $failures
        checks        = $results
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportOutPath -Encoding UTF8
}

if ($failures -gt 0) {
    throw "Release verification failed with $failures failed check(s)."
}

Write-Host "Release verification passed ($($results.Count) checks)."
