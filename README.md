# SQL Tunnel Gateway v2

A Windows-native, zero-trust **mutual-TLS (`mTLS 1.2/1.3`) SQL Server tunneling platform** with binary `STG1` multiplexing (`TcpTls` ALPN `sqltunnel/1` & `WebSocket` `/tunnel/v1`), strict identity + CIDR allowlists, loopback-only React 19 management UIs (`127.0.0.1`), 7-stage diagnostics, tamper-evident hash-chained JSONL audit logs, Windows System Tray companion, and full OpenSpec + OpenAPI 3.1 + Draft 2020-12 JSON Schema contracts.

> [!IMPORTANT]
> Production deployment requires Authenticode-signed bundles verified via `scripts/verify/Verify-SqlTunnelRelease.ps1 -RequireSigned` and infrastructure signoff in [docs/network-feasibility.md](docs/network-feasibility.md). P2 capabilities (`secondaryGateway`, `NET-06` RDP Virtual-Channel, `SQL-07` AG Listener Redirection) are **not authorized** and remain schema-blocked (`false`).

---

## Architecture & Security Model

![Zero-Trust SQL Tunnel Topology](docs/images/diagrams/architecture-topology.png)

*Formats: [Low-Bandwidth Vector SVG (18 KB)](docs/images/diagrams/architecture-topology.svg) · [Interactive HTML Diagram](docs/diagrams/architecture-topology.html)*

### Core Invariants (Default-Deny)

- **End-to-End mTLS + Online Revocation:** Every tunnel session requires TLS 1.2/1.3 mutual authentication (`serverAuth` + `clientAuth` EKUs), SAN verification, and `revocationMode: "Online"` CRL/OCSP checks.
- **No Credential Capture / No SQL Replay:** Tunnel hosts never store SQL credentials (`User ID`, `Password`, `SqlCredential`). Generated client strings enforce `Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=...`.
- **Loopback-Only Management + RBAC + CSRF:** Admin UIs bind strictly to `127.0.0.1` / `::1` (`8787` Gateway, `8788` Client) with `Origin` allowlisting, Windows Integrated auth (`SqlTunnelAdmins` / `SqlTunnelOperators`), `X-CSRF-Token`, and optimistic concurrency (`If-Match` ETags).
- **Hard Boundary Enforcement:** No automatic fallback to port `3389`, no port masquerading, and 7-stage diagnostics intentionally halt after TCP connect (Stage 6) without sending SQL login bytes (Stage 7 skipped).

<details>
<summary><strong>View mTLS + STG1 Handshake &amp; 7-Stage Boundary Sequence Diagram</strong></summary>

![mTLS and STG1 Handshake Sequence](docs/images/diagrams/mtls-handshake-sequence.png)

*Formats: [Low-Bandwidth Vector SVG (13 KB)](docs/images/diagrams/mtls-handshake-sequence.svg) · [Interactive HTML Diagram](docs/diagrams/mtls-handshake-sequence.html)*

</details>

---

## Easy Low-Bandwidth SSMS Connection Guide (Picture Card)

You do **not** need heavy screenshots or special SSMS plugins to connect through SQL Tunnel. Follow this two-screen picture card (12 KB vector SVG also available for low-bandwidth terminal/jumpbox viewing):

![Connect SSMS Through SQL Tunnel in Two Screens](docs/images/diagrams/ssms-connection-card.png)

*Formats: [Low-Bandwidth Vector SVG (12 KB)](docs/images/diagrams/ssms-connection-card.svg) · [Interactive HTML Card](docs/diagrams/ssms-connection-card.html)*

| SSMS Screen | Field / Setting | Mock Lab Value | Why It Matters |
|---|---|---|---|
| **1. Login** | **Server type** | `Database Engine` | Standard relational SQL connection. |
| **1. Login** | **Server name** | `tcp:127.0.0.1,14331` | Dials local Client loopback listener (**comma**, not colon; `[::1],14331` for IPv6). |
| **1. Login** | **Authentication** | `SQL Server Authentication` | User supplies credentials only inside SSMS (Windows Auth requires qualified Kerberos SPN). |
| **2. Options >> -> Connection Properties** | **Encrypt connection** | **Checked (`Mandatory`)** | Keeps inner TDS traffic encrypted end-to-end inside the mTLS tunnel. |
| **2. Options >> -> Connection Properties** | **Trust server certificate** | **UNCHECKED** | Never disable SQL Server certificate validation (`TrustServerCertificate=False`). |
| **2. Options >> -> Connection Properties** | **Host name in certificate** | `sql-prod-01.corp.internal` | Matches remote SQL Server SAN (`sqlExpectedServerName`) even though SSMS dialed `127.0.0.1:14331`. |

**Quick passwordless launch command:** `ssms.exe -S 127.0.0.1,14331`

---

## Mock Configuration Walkthrough (`config/gateway.mock.json` & `config/client.mock.json`)

While [config/gateway.example.json](config/gateway.example.json) and [config/client.example.json](config/client.example.json) provide clean minimal P0 starter templates (`features.*: false`), the repository includes validated P0+P1 showcase files—[config/gateway.mock.json](config/gateway.mock.json) and [config/client.mock.json](config/client.mock.json)—that match every UI screenshot in this guide:

![Mock Configuration Wiring and Feature Scope](docs/images/diagrams/mock-config-wiring.png)

*Formats: [Low-Bandwidth Vector SVG (14 KB)](docs/images/diagrams/mock-config-wiring.svg) · [Interactive HTML Diagram](docs/diagrams/mock-config-wiring.html)*

### Validate Both Mock Configurations Live Against Host Binaries

```powershell
dotnet run --project src/SqlTunnel.Gateway -c Release -- --validate-config --config config/gateway.mock.json --json
# -> { "valid": true, "instanceId": "gw-east-01", "revision": 7, "routes": 3 }

dotnet run --project src/SqlTunnel.Client -c Release -- --validate-config --config config/client.mock.json --json
# -> { "valid": true, "instanceId": "dba-workstation-04", "revision": 4, "profiles": 2, "mappings": 3 }
```

### Every Configuration Block Explained

| Section | Gateway (`gw-east-01`) | Client (`dba-workstation-04`) | Contract & Security Constraints |
|---|---|---|---|
| **Identity & Locking** | `schemaVersion: 1`, `revision: 7`, `instanceId: "gw-east-01"` | `schemaVersion: 1`, `revision: 4`, `instanceId: "dba-workstation-04"` | Lowercase slug `[a-z0-9][a-z0-9_-]{0,63}`; optimistic concurrency via HTTP `If-Match`. |
| **`management`** | `127.0.0.1:8787`, `SqlTunnelAdmins`, `SqlTunnelOperators` | `127.0.0.1:8788`, `SqlTunnelAdmins`, `SqlTunnelOperators` | Must bind strictly to `127.0.0.1` or `::1` (IPv6 requires `features.ipv6: true`). |
| **`limits`** | `maxSessions: 100`, `maxPending: 20`, `maxPerIdentity: 20`, `acceptBacklog: 128`, timeouts `5s/3s/10s/20s/18s`, drain `5s/10s`, keepalive `60s/15s x4` | Identical bounded contract | Bounds every accept backlog, TLS/STG1 handshake, target dial, drain, and idle keepalive. |
| **`logging`** | `14d` diagnostic (`10 MiB x 10`), `90d` audit (`1024 MiB`) | Identical bounded contract | Automatic log rotation and secret redaction; tamper-evident JSONL hash chain on audit logs. |
| **`features` (P0/P1/P2)** | Host-supported P1 flags `true`; client-only (`multipleGateways`, `connectionStrings`, `marsQualified`, `tray`) `false`; `secondaryGateway: false` | Client P1 flags `true` (`marsQualified: false` without `--allow-mars-qualified`); `secondaryGateway: false` | Checked at load/commit by `ConfigValidator`; P2 flags (`secondaryGateway`, `NET-06`, `SQL-07`) rejected fail-closed. |
| **`listener` / `profiles`** | `10.20.0.10:7443`, `TcpTls`, `allowedSourceCidrs: ["10.30.0.0/24", "10.32.4.0/24"]`, cert `7A1D...1024`, root `4F9C...A5C7`, `Online` | `gw-east-01` (`TcpTls`) & `gw-west-dr` (`WebSocket` `/tunnel/v1`), client leaf `2C4E...1E04`, root `4F9C...A5C7`, `Online` | Mutual certificate & `expectedServerName` verification with mandatory online CRL/OCSP revocation. |
| **`routes` / `mappings`** | `sql-prod-01` (`protected: true`, `quota: 40`), `sql-analytics-02` (`quota: 25`), `sql-dev-sandbox` | `127.0.0.1:14331..14333`, `localTrustAccepted: true` (`SEC-08`), `sqlExpectedServerName`, `sqlServerSpn` | Per-route destination CIDR allowlists (`10.20.1.0/24` etc.) + client loopback risk acknowledgement. |
| **`identities`** | `dba-workstation-04` -> all 3 routes; `bi-etl-runner-02` -> `sql-analytics-02` only | Presented automatically via Workstation leaf cert | Default-deny identity mapping prevents unauthorized route access on shared gateways. |

See [docs/configuration-walkthrough.md](docs/configuration-walkthrough.md) for the complete 460+ line operator SOP, all CLI commands, troubleshooting playbook, and full 20-screenshot walkthrough.

---

## UI Walkthrough Showcase (Real Captured Screenshots)

All 20 screenshots below are generated deterministically by [capture-walkthrough-screenshots.mjs](src/SqlTunnel.Web/scripts/capture-walkthrough-screenshots.mjs) driving the compiled Vite production bundle (`src/SqlTunnel.Web/dist`) against the OpenAPI contract mock server at `@2x` DPI.

### 1. Gateway & Workstation Overviews (Light & Dark Themes)

| Gateway Overview (`127.0.0.1:8787`) | Client Overview (`127.0.0.1:8788`) |
|---|---|
| ![Gateway Overview](docs/images/walkthrough/01-gateway-overview.png) | ![Client Overview](docs/images/walkthrough/01b-client-overview.png) |

<details>
<summary><strong>Dark Mode Overview (WCAG 2.2 AA Contrast)</strong></summary>

![Dark Mode Gateway Overview](docs/images/walkthrough/15-dark-mode-overview.png)

</details>

### 2. Guided 6-Step Setup Wizard (`02`–`07`)

First-run configuration walks operators sequentially through Instance Basics, PKI Certificate Store discovery (no private-key export), Gateway/Listener endpoints, Routes/Mappings, `SEC-08` Local Loopback Trust acceptance, and server-side pre-flight validation before atomic `If-Match` apply:

| Step 1: Basics & RBAC | Step 2: Cert Store & Trust Roots | Step 3: Gateway Profile / Listener |
|---|---|---|
| ![Step 1](docs/images/walkthrough/02-setup-wizard-step1-basics.png) | ![Step 2](docs/images/walkthrough/03-setup-wizard-step2-certs.png) | ![Step 3](docs/images/walkthrough/04-setup-wizard-step3-listener.png) |

| Step 4: Route & Mapping | Step 5: `SEC-08` Trust Acceptance | Step 6: Validate & Atomic Apply |
|---|---|---|
| ![Step 4](docs/images/walkthrough/05-setup-wizard-step4-routes.png) | ![Step 5](docs/images/walkthrough/06-setup-wizard-step5-trust.png) | ![Step 6](docs/images/walkthrough/07-setup-wizard-step6-review.png) |

### 3. Routes, Mappings, Protected Confirmations & Safe Connection Strings

| Gateway Routes & Quotas (`CFG-08`) | Client Loopback Mappings (`MGT-11`) |
|---|---|
| ![Gateway Routes](docs/images/walkthrough/16-gateway-routes.png) | ![Client Mappings](docs/images/walkthrough/08-client-mappings-routes.png) |

| Safe Connection String Generator (`SQL-05`) | Protected Route Typed-ID Confirmation (`CFG-08`) |
|---|---|
| ![Connection Strings Modal](docs/images/walkthrough/09-connection-string-helper.png) | ![Protected Route Confirm](docs/images/walkthrough/10-protected-route-confirm.png) |

### 4. Diagnostics, Sessions & Logs / Compliance Exports

| 7-Stage Diagnostics (Stops Before SQL Auth) | Live Sessions & Admin Termination | Redacted Logs & Support/Audit ZIPs |
|---|---|---|
| ![7-Stage Diagnostics](docs/images/walkthrough/11-diagnostics-7stage.png) | ![Live Sessions](docs/images/walkthrough/12-sessions-live.png) | ![Logs and Exports](docs/images/walkthrough/13-logs-and-exports.png) |

### 5. Settings: Limits, Feature Flags (P1 vs Locked P2), Certificates & Diff Preview

| Management, Limits & Retention | P1 Feature Toggles vs Locked P2 |
|---|---|
| ![Settings Limits](docs/images/walkthrough/14c-settings-limits.png) | ![Settings Feature Flags](docs/images/walkthrough/14a-settings-config.png) |

| Certificate Expiry Alerts (`SEC-12`) | Sanitized Profile Import Diff Preview (`CFG-07`) |
|---|---|
| ![Settings Certificates](docs/images/walkthrough/14b-settings-certs.png) | ![Profile Import Diff](docs/images/walkthrough/14d-settings-profile-import.png) |

---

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
Equivalent real `SslStream` mTLS and WSS binary framing/upgrade tests (`InMemorySslAndWssTests`) still execute under this filter, and all 5 `CleanLoopbackTls` tests execute unfiltered on clean Windows CI runners (`.github/workflows/ci.yml`).

### 4. Web UI (`src/SqlTunnel.Web`)
```powershell
Push-Location src/SqlTunnel.Web
npm ci
npm run typecheck
npm test
npm run build
npm run test:e2e
# Optional: regenerate all 20 UI walkthrough PNGs:
node scripts/capture-walkthrough-screenshots.mjs
Pop-Location
```

### 5. Packaging, Lifecycle Scripts & Performance Gates
```powershell
# Build & verify unsigned-lab release bundle (or supply -CertThumbprint / -PfxPath + -PfxPasswordEnvVar for signed release)
pwsh -File scripts/publish.ps1 -Version 2.0.0 -Clean
pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 -ReleaseDir artifacts/release/2.0.0
```
- Full-scale performance/endurance environment flags ([tests/SqlTunnel.Performance.Tests/README.md](tests/SqlTunnel.Performance.Tests/README.md)): `SQLTUNNEL_FULL_1GIB=1`, `SQLTUNNEL_FULL_CHURN=1`, `SQLTUNNEL_SOAK_HOURS=72`.
- Signed production upgrades ([scripts/upgrade/Upgrade-SqlTunnel.ps1](scripts/upgrade/Upgrade-SqlTunnel.ps1)) require persisted `features.offlineUpgrade: true` (or explicit `-ForceOfflineUpgrade`) and never pass PFX passwords on CLI arguments.

---

## Navigation & Specifications

- [docs/configuration-walkthrough.md](docs/configuration-walkthrough.md): Full SOP, UI walkthrough, mock JSON breakdown, and troubleshooting playbook.
- [docs/deployment-guide.md](docs/deployment-guide.md): Signed Windows Service install, repair, upgrade, and rollback guide.
- [docs/BRD.md](docs/BRD.md): Business goals, actors, scope, and decision gates.
- [docs/network-feasibility.md](docs/network-feasibility.md): Deployment approval record and options.
- [docs/threat-model.md](docs/threat-model.md): Trust boundaries, mitigations, and residual risk.
- [docs/ui-specification.md](docs/ui-specification.md): Screens, roles, flows, and UX states.
- [docs/operations.md](docs/operations.md): Certificate, install, update, rollback, and recovery runbooks.
- [docs/compatibility-matrix.md](docs/compatibility-matrix.md): Target and conditional SQL/Windows qualification.
- [docs/acceptance.md](docs/acceptance.md): Test environments, workloads, and release gates.
- [docs/architecture-decisions.md](docs/architecture-decisions.md): Recorded ADRs and rejected alternatives.
- [docs/transport-extensions.md](docs/transport-extensions.md): Optional WSS, secondary gateway, and gated RDP specs.
- [docs/release-review.md](docs/release-review.md): Signed release readiness and verification log.
- [contracts/](contracts/): Wire protocol (`stg1.md`), error catalog, OpenAPI 3.1.0, Draft 2020-12 JSON schemas, and cross-field rules.
- [config/](config/): Validated minimal P0 (`*.example.json`) and P0+P1 UI showcase (`*.mock.json`) configurations.

Normative precedence: capability requirements define external behavior; protocol/API/schema contracts define interfaces; design and runbooks define implementation.
