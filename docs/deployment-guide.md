# SQL Tunnel Gateway v2 — Deployment & Lifecycle Runbook

This runbook documents the repeatable packaging, verification, installation, upgrade, repair, rollback, and uninstall procedures for SQL Tunnel Gateway v2 (`QA-03`, `QA-05`, `WIN-02`, `WIN-03`, `WIN-04`, `WIN-07`).

> [!IMPORTANT]
> Production deployments MUST use Authenticode-signed artifacts verified with `-RequireSigned` and a completed deployment feasibility record ([network-feasibility.md](network-feasibility.md)). Unsigned builds (`mode: "unsigned-lab"`) are strictly restricted to isolated lab environments.

---

## 1. Release Packaging (`scripts/publish.ps1`)

`scripts/publish.ps1` builds the React management bundle (`src/SqlTunnel.Web`) first so static assets are embedded and copied into `wwwroot/`, restores `.NET` dependencies with `--locked-mode`, publishes self-contained `win-x64` executables for `SqlTunnel.Gateway`, `SqlTunnel.Client`, and `SqlTunnel.Tray`, generates a CycloneDX 1.5 SBOM (`sbom.cdx.json`) from `packages.lock.json` and `package-lock.json`, optionally signs artifacts with Windows Kits `signtool.exe`, writes `release-manifest.json`, and generates `SHA256SUMS.txt`.

### Lab Build (Explicitly Marked Unsigned)
```powershell
pwsh -File scripts/publish.ps1 -Version 2.0.0 -Clean
```
- Records `"signed": false, "mode": "unsigned-lab", "productionAllowed": false` in `artifacts/release/2.0.0/release-manifest.json`.
- Never fakes a signature.

### Production / Signed Build (`QA-03`)
```powershell
# Using certificate in LocalMachine\My or CurrentUser\My store:
pwsh -File scripts/publish.ps1 -Version 2.0.0 -CertThumbprint <40-HEX-THUMBPRINT> -Clean

# Or using a PFX file with password supplied via environment variable (no CLI secret exposure):
$env:SQLTUNNEL_PFX_PWD = '<password>'
pwsh -File scripts/publish.ps1 -Version 2.0.0 -PfxPath C:\secure\codesign.pfx -PfxPasswordEnvVar SQLTUNNEL_PFX_PWD -Clean
```
- Auto-discovers `signtool.exe` under `C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe` (or pass `-SignToolPath`).
- Signs `SqlTunnel.*.exe`, `SqlTunnel.*.dll`, and bundled `scripts\**\*.ps1`, then generates `SHA256SUMS.txt` after signing.

### Output Layout (`artifacts/release/<version>/`)
- `Gateway/` — self-contained `SqlTunnel.Gateway.exe` + `wwwroot/`
- `Client/` — self-contained `SqlTunnel.Client.exe` + `wwwroot/`
- `Tray/` — self-contained `SqlTunnel.Tray.exe`
- `config/` — `gateway.example.json`, `client.example.json`
- `scripts/` — `install/`, `uninstall/`, `upgrade/`, `rollback/`, `verify/`
- `sbom.cdx.json` — CycloneDX 1.5 JSON dependency inventory
- `release-manifest.json` — git commit/tag, build timestamp, signing status, component SHA-256 hashes
- `SHA256SUMS.txt` — SHA-256 checksums for every file in the bundle

---

## 2. Release Verification (`scripts/verify/Verify-SqlTunnelRelease.ps1`)

Run verification before staging or installing any bundle:

```powershell
# Lab verification (reports unsigned-lab clearly):
pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0

# Production gate (fails if any binary or script lacks a valid Authenticode signature):
pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0 -RequireSigned -ReportOutPath artifacts/verify-report.json
```

Verification checks:
1. Required layout, `release-manifest.json`, `sbom.cdx.json`, `SHA256SUMS.txt`, and `wwwroot/index.html` presence.
2. Full `SHA256SUMS.txt` integrity check across all files.
3. CycloneDX 1.5 schema and PURL component validation.
4. `Get-AuthenticodeSignature` check on executables, `SqlTunnel.*.dll`, and `.ps1` scripts.
5. Example config safety checks (schema v1, P1 flags default-off, no wildcard bindings, no port `3389`).
6. PowerShell AST syntax parse across all bundled scripts.
7. Executable `--version` and `--validate-config` smoke checks.

---

## 3. Prerequisites Before Installation

1. Provision CA root certificates (`LocalMachine\Root`) and leaf mTLS certificates (`LocalMachine\My`) out of band.
2. Verify certificate SAN, EKU (`Server Authentication` for Gateway, `Client Authentication` for Client), and CRL/OCSP reachability.
3. Grant the virtual service account (`NT SERVICE\SqlTunnelGateway` or `NT SERVICE\SqlTunnelClient`) **Read** access to the leaf certificate's private key after service registration (or pre-stage key ACLs once the service exists).
4. Prepare a validated JSON configuration file based on `config/gateway.example.json` or `config/client.example.json`.

---

## 4. Installation (`scripts/install/Install-SqlTunnel.ps1`)

`Install-SqlTunnel.ps1` validates Windows 10/Server 2016+ (`x64`), administrator elevation (`WIN-02-T02`), configuration schema/role, TCP port availability, and firewall parameters before mutating the host. Re-running on an existing installation is idempotent (`WIN-02-T01`).

### Dry-Run / WhatIf Preview (Non-Elevated Safe)
```powershell
pwsh -File scripts/install/Install-SqlTunnel.ps1 -Role Gateway -ConfigPath config/gateway.example.json -DryRun
pwsh -File scripts/install/Install-SqlTunnel.ps1 -Role Client -ConfigPath config/client.example.json -WhatIf
```

### Elevated Gateway Installation
```powershell
# Default (reports required firewall rule without modifying Windows Firewall):
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Gateway `
  -SourceDir artifacts/release/2.0.0/Gateway `
  -ConfigPath C:\staging\gateway.settings.json

# With opt-in explicit firewall rule (NEVER wildcard, NEVER port 3389):
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Gateway `
  -SourceDir artifacts/release/2.0.0/Gateway `
  -ConfigPath C:\staging\gateway.settings.json `
  -ConfigureFirewall `
  -StartService
```

### Elevated Client Installation
```powershell
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Client `
  -SourceDir artifacts/release/2.0.0/Client `
  -ConfigPath C:\staging\client.settings.json `
  -StartService
```

### Directories, Service Identity & ACLs Applied
- **Binaries (`-InstallRoot`)**: `%ProgramFiles%\SqlTunnel\{Gateway|Client}` — inheritance disabled; `SYSTEM` (`FullControl`), `Administrators` (`FullControl`), `NT SERVICE\SqlTunnel{Gateway|Client}` (`ReadAndExecute`). `Users` and `Everyone` have zero access.
- **Data (`-DataRoot`)**: `%ProgramData%\SqlTunnel\{Gateway|Client}` (`settings.json`, `state/`, `logs/`, `audit/`, `rollback/`) — inheritance disabled; `SYSTEM` (`FullControl`), `Administrators` (`FullControl`), `NT SERVICE\SqlTunnel{Gateway|Client}` (`Modify` on data/state/logs/audit, `ReadAndExecute` on `rollback/`).
- **SCM Service (`WIN-04`)**: Virtual service account `NT SERVICE\SqlTunnel{Gateway|Client}`, `delayed-auto` startup (or `-StartupType Automatic`), failure recovery `5s -> 15s -> 60s` with `24h` reset (`failureflag 1`).
- **Config Preservation**: Existing `settings.json` is never overwritten unless `-OverwriteConfig` is explicitly supplied.

---

## 5. Upgrade & Repair (`scripts/upgrade/Upgrade-SqlTunnel.ps1`)

### Signed Offline Upgrade (`WIN-07`, `QA-05`)
```powershell
# Production signed upgrade:
pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 `
  -Role Gateway `
  -ReleaseDir C:\staging\release\2.1.0

# Lab upgrade with unsigned bundle (explicit opt-in required):
pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 `
  -Role Gateway `
  -ReleaseDir artifacts/release/2.1.0 `
  -AllowUnsignedLab
```

Atomic upgrade sequence:
1. Verifies every file in `$ReleaseDir\SHA256SUMS.txt` and enforces `Valid` Authenticode signatures (unless `-AllowUnsignedLab`).
2. Backs up current binaries and `settings.json` / `state/` to `%ProgramData%\SqlTunnel\<Role>\rollback\<timestamp>-<old>-to-<new>\` with `rollback-manifest.json`.
3. Stops the SCM service cleanly (15s drain wait).
4. Stages and swaps new binaries into `$InstallRoot`.
5. Executes `SqlTunnel.<Role>.exe --validate-config` against `$DataRoot\settings.json`.
6. Re-applies strict NTFS ACLs and updates `install-manifest.json`.
7. Starts the service and checks readiness (`--status`) up to `-ReadinessTimeoutSeconds` (default `30s`).
8. **Automatic Rollback (`WIN-07-T01`)**: If config validation or readiness fails, `Upgrade-SqlTunnel.ps1` automatically invokes `Rollback-SqlTunnel.ps1` to restore prior binaries and compatible configuration and exits with code `7`.

### Repair Mode (`WIN-07`)
Re-applies strict NTFS ACLs, verifies binary SHA-256 hashes, restores missing or corrupted binaries from `-ReleaseDir` without overwriting `settings.json`, and re-applies SCM failure recovery:
```powershell
pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 -Role Gateway -ReleaseDir C:\staging\release\2.0.0 -Repair
```

---

## 6. Manual Rollback (`scripts/rollback/Rollback-SqlTunnel.ps1`)

To roll back manually to the most recent (or a specific) snapshot:
```powershell
# Preview latest rollback snapshot integrity:
pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway -DryRun

# Execute rollback to latest snapshot:
pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway

# Roll back binaries only while keeping current settings.json:
pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway -KeepCurrentConfig
```
`Rollback-SqlTunnel.ps1` verifies backup SHA-256 hashes in `rollback-manifest.json` before stopping the service, restores binaries and compatible `settings.json` (preserving `logs/` and `audit/`), runs `--validate-config`, re-applies NTFS ACLs, starts the service, and verifies readiness within 30s.

---

## 7. Uninstall & Purge (`scripts/uninstall/Uninstall-SqlTunnel.ps1`)

```powershell
# Remove SCM service, owned SqlTunnel-* firewall rules, and Program Files binaries; preserve ProgramData:
pwsh -File scripts/uninstall/Uninstall-SqlTunnel.ps1 -Role Gateway

# Also purge ProgramData (settings, state, logs, audit, rollback snapshots):
pwsh -File scripts/uninstall/Uninstall-SqlTunnel.ps1 -Role Gateway -Purge
```
- Removes **only** the named service (`SqlTunnelGateway` / `SqlTunnelClient`) and **only** installer-owned firewall rules matching `SqlTunnel-<Role>-<InstanceId>-*`.
- Never removes certificates or shared trust roots from Windows certificate stores.
- Preserves `%ProgramData%\SqlTunnel\<Role>` by default unless `-Purge` is explicitly specified (`WIN-07-T02`).
