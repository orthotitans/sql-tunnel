# SQL Tunnel Gateway v2

SQL Tunnel Gateway v2 is a Windows-native mutual-TLS SQL Server tunneling solution comprising `SqlTunnel.Gateway`, `SqlTunnel.Client`, `SqlTunnel.Tray`, shared libraries (`Core`, `Transport`, `Management`), an embedded React management web UI (`src/SqlTunnel.Web`), operational PowerShell lifecycle/packaging scripts, and full specification contracts (`openspec/` and `contracts/`).

> [!IMPORTANT]
> Production deployment requires Authenticode-signed release bundles (`scripts/verify/Verify-SqlTunnelRelease.ps1 -RequireSigned`), completed infrastructure approvals (`docs/network-feasibility.md`), and external environment qualification recorded in `docs/release-review.md`.

## Build, Verification & Testing

### 1. Restore, Format & Build (.NET 10)
```powershell
dotnet restore SqlTunnel.sln --locked-mode
dotnet format SqlTunnel.sln --verify-no-changes --no-restore
dotnet build SqlTunnel.sln --no-restore -c Release
```

### 2. Specification & Contract Validation
```powershell
pwsh -File scripts/validate-contracts.ps1
```
Validates `openspec` (`npx --yes @fission-ai/openspec@2.1.1 validate build-sql-tunnel-v2 --strict`), TypeScript API client freshness, Draft 2020-12 JSON schemas, OpenAPI 3.1.0 references/operations/error codes, and `ContractValidationTests`.

### 3. Running .NET Test Suites

On clean Windows hosts / CI runners without local loopback TLS interception:
```powershell
dotnet test SqlTunnel.sln --no-build -c Release
```

**Hosts with Loopback TLS Inspection (Avast Web/Mail Shield, corporate TLS/HTTPS proxies, etc.)**:
Five unit tests in `SqlTunnel.Unit.Tests` (`TlsTransportTests` [1] and `WssTransportTests` [4]) are tagged `[Trait("Category", "CleanLoopbackTls")]` and establish live loopback `SslStream` mTLS handshakes over TCP sockets. On workstations where local security software intercepts loopback TLS traffic (MITM), exclude that category locally:
```powershell
dotnet test SqlTunnel.sln --no-build -c Release --filter "Category!=CleanLoopbackTls"
```
Equivalent real `SslStream` mTLS and WSS binary framing/upgrade tests (`InMemorySslAndWssTests`) still execute under this filter, and the 5 `CleanLoopbackTls` tests execute unfiltered on clean Windows CI runners (`.github/workflows/ci.yml`).

### 4. Web UI (`src/SqlTunnel.Web`)
```powershell
Push-Location src/SqlTunnel.Web
npm ci
npm run typecheck
npm test
npm run build
npm run test:e2e
Pop-Location
```

### 5. Packaging, Lifecycle Scripts & Performance Gates
```powershell
# Build & verify unsigned-lab release bundle (or supply -CertThumbprint / -PfxPath + -PfxPasswordEnvVar for signed release)
pwsh -File scripts/publish.ps1 -Version 2.0.0 -Clean
pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0
```
- Full-scale performance/endurance environment flags (`tests/SqlTunnel.Performance.Tests/README.md`): `SQLTUNNEL_FULL_1GIB=1`, `SQLTUNNEL_FULL_CHURN=1`, `SQLTUNNEL_SOAK_HOURS=72`.
- Signed production upgrades (`scripts/upgrade/Upgrade-SqlTunnel.ps1`) require persisted `features.offlineUpgrade: true` (or explicit `-ForceOfflineUpgrade`) and never pass PFX passwords on CLI arguments (`scripts/publish.ps1` imports PFX certificates into an ephemeral `CurrentUser\My` store for `/sha1` signing and cleans up on exit).

## Specification & Architecture Baseline
1. Read `AGENTS.md`, `docs/BRD.md`, `docs/network-feasibility.md`, and the change proposal.
2. Read `openspec/changes/build-sql-tunnel-v2/design.md`, the ten capability specs, and `contracts/`.
3. Execute P0 and approved P1 scope cleanly per `openspec/changes/build-sql-tunnel-v2/tasks.md` and `docs/implementation-plan.md`. No P2 transport (`secondaryGateway`, `rdpVirtualChannel`, `agListenerRedirection`) may be enabled without separate approval and qualification.
4. Validate changes with the official OpenSpec CLI (`npx --yes @fission-ai/openspec@2.1.1 validate build-sql-tunnel-v2 --strict`) and `./scripts/validate-contracts.ps1`.

## Navigation
- `docs/BRD.md`: business goals, actors, scope and decision gates.
- `docs/network-feasibility.md`: deployment approval record and options.
- `docs/threat-model.md`: trust boundaries, mitigations and residual risk.
- `docs/ui-specification.md`: screens, roles, flows, UX states.
- `docs/operations.md`: certificate, install, update, rollback and recovery runbooks.
- `docs/compatibility-matrix.md`: target and conditional SQL/Windows qualification.
- `docs/acceptance.md`: test environments, workloads and release gates.
- `docs/traceability.csv`: requirement-to-scenario test IDs; all initially NOT RUN.
- `docs/implementation-plan.md`: dependencies, sizing, ownership and work packages.
- `docs/architecture-decisions.md`: decisions and rejected alternatives.
- `docs/transport-extensions.md`: optional WSS, secondary gateway and gated RDP.
- `contracts/`: wire protocol, error catalog, API, JSON schemas and cross-field configuration semantics.
- `config/`: valid illustrative configurations; example names, CIDRs and fingerprints must be replaced with approved values before deployment.

Normative precedence: capability requirements define external behavior; protocol/API/schema contracts define interfaces; design and runbooks define implementation. If these conflict, stop the affected work and amend the baseline with a reviewed decision. No undocumented behavior changes.
