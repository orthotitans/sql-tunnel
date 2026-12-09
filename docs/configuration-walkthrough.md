# SQL Tunnel Gateway v2 — Configuration Walkthrough, SOP, Help & Developer Guide

> [!IMPORTANT]
> **Audience Coverage:** This document serves as the unified **Standard Operating Procedure (SOP)**, **Operator & Administrator Help Reference**, **New Operator Onboarding Guide**, and **Developer Runbook** for SQL Tunnel Gateway v2 (`2.0.0`).
> All production deployments require Authenticode-signed packages verified with `Verify-SqlTunnelRelease.ps1 -RequireSigned` and a completed [Network Feasibility Record](network-feasibility.md).

---

## Table of Contents

1. [Architecture & Security Model Quick-Reference](#1-architecture--security-model-quick-reference)
2. [Prerequisites & PKI Checklist (SOP)](#2-prerequisites--pki-checklist-sop)
3. [Installation & First-Time Configuration Walkthrough (Onboarding + Help)](#3-installation--first-time-configuration-walkthrough-onboarding--help)
   - [3.1 Installing Gateway & Client Windows Services (`Install-SqlTunnel.ps1`)](#31-installing-gateway--client-windows-services-install-sqltunnelps1)
   - [3.2 Portable Workstation Mode (`--portable`) & Tray Companion](#32-portable-workstation-mode---portable--tray-companion)
   - [3.3 Complete 6-Step Setup Wizard Walkthrough](#33-complete-6-step-setup-wizard-walkthrough)
   - [3.4 Equivalent Declarative JSON & Named Pipe CLI Commands](#34-equivalent-declarative-json--named-pipe-cli-commands)
4. [Day-2 Operations & Help Reference (SOP)](#4-day-2-operations--help-reference-sop)
   - [4.1 Gateway Overview & Health Dashboard](#41-gateway-overview--health-dashboard)
   - [4.2 Routes & Local Mappings Management](#42-routes--local-mappings-management)
   - [4.3 Protected Routes (`CFG-08`) & Maintenance Drain (`MGT-11`)](#43-protected-routes-cfg-08--maintenance-drain-mgt-11)
   - [4.4 Connecting SSMS, ADO.NET, ODBC & JDBC Securely (`SQL-05`)](#44-connecting-ssms-adonet-odbc--jdbc-securely-sql-05)
   - [4.5 Live Sessions Monitoring & Forced Termination](#45-live-sessions-monitoring--forced-termination)
   - [4.6 7-Stage Interactive Connection Diagnostics](#46-7-stage-interactive-connection-diagnostics)
   - [4.7 Structured Paginated Logs & Support/Audit ZIP Exports](#47-structured-paginated-logs--supportaudit-zip-exports)
   - [4.8 Settings, Feature Flags (P1 vs Locked P2) & Limits](#48-settings-feature-flags-p1-vs-locked-p2--limits)
   - [4.9 Certificate Rotation & Expiry Alerts (`SEC-12`)](#49-certificate-rotation--expiry-alerts-sec-12)
   - [4.10 Sanitized Profile Import & Export (`CFG-07`)](#410-sanitized-profile-import--export-cfg-07)
   - [4.11 Dark Mode & WCAG 2.2 AA Accessibility](#411-dark-mode--wcag-22-aa-accessibility)
   - [4.12 Signed Offline Upgrade, Repair & Rollback (`WIN-07`)](#412-signed-offline-upgrade-repair--rollback-win-07)
5. [Troubleshooting Playbook](#5-troubleshooting-playbook)
6. [Developer Documentation & Local Lab Runbook](#6-developer-documentation--local-lab-runbook)

---

## 1. Architecture & Security Model Quick-Reference

SQL Tunnel Gateway v2 establishes an end-to-end mutually authenticated TLS (`mTLS`) TCP-forwarding channel (`STG1` binary framing) from an analyst/DBA workstation (`SqlTunnel.Client`) to a remote gateway host (`SqlTunnel.Gateway`) and onward to approved SQL Server destinations.

![Zero-Trust SQL Tunnel Topology](images/diagrams/architecture-topology.png)

> **Diagram Formats:** [Low-Bandwidth SVG (18 KB)](images/diagrams/architecture-topology.svg) · [Interactive HTML](diagrams/architecture-topology.html)

### End-to-End Handshake & 7-Stage Boundary

![mTLS and STG1 Handshake Sequence](images/diagrams/mtls-handshake-sequence.png)

> **Diagram Formats:** [Low-Bandwidth SVG (13 KB)](images/diagrams/mtls-handshake-sequence.svg) · [Interactive HTML](diagrams/mtls-handshake-sequence.html)

### Core Security Invariants (Default-Deny)

| Control | Behavior in SQL Tunnel Gateway v2 |
|---|---|
| **Transport & Framing** | Mutual TLS 1.2/1.3 over direct TCP (`TcpTls`, ALPN `sqltunnel/1`) or WebSocket (`WebSocket`, path `/tunnel/v1`, subprotocol `sqltunnel.v1`, P1). `STG1` binary protocol carries `routeId` + 16-byte `correlationId` only—never SQL passwords or queries in control frames. |
| **Loopback-Only Management** | Web UI and REST API bind strictly to `127.0.0.1` or `::1` (`8787` Gateway / `8788` Client by default). Remote management binds are rejected; `Origin` allowlisting, Windows Integrated auth, and `X-CSRF-Token` headers protect every mutation. |
| **Role Separation** | Local CLI (`admin ...` over protected Named Pipe) and Web UI enforce `management.adminGroup` (read/write, default `SqlTunnelAdmins`) and `management.operatorGroup` (read-only status/diagnostics/logs/support bundle, default `SqlTunnelOperators`). |
| **Local Loopback Trust (`SEC-08`)** | Client hosts require explicit `localTrustAccepted: true` disclosure because loopback ports (`127.0.0.1:14331`) do not provide OS-user isolation on shared workstations. |
| **No Credential Capture / No SQL Replay** | Tunnel configuration never stores SQL credentials (`User ID`, `Password`, `SqlCredential`). Diagnostics stop at TCP connect to the SQL port (Stage 6) and never transmit SQL login bytes (Stage 7 intentionally skipped). |
| **SQL TLS Verification** | Generated client strings enforce `Encrypt=True;TrustServerCertificate=False` and `HostNameInCertificate=<sqlExpectedServerName>`. Never disable certificate validation. |
| **P0 / P1 / P2 Scope Boundary** | P0 core forwarding + mTLS + management is always active. P1 capabilities (`webSocket`, `multipleGateways`, `drain`, `routeQuota`, `productionProtection`, `certificateAlerts`, `profileImportExport`, `circuitBreaker`, `periodicProbes`, `connectionStrings`, `marsQualified`, `tray`, `supportBundle`, `offlineUpgrade`, `auditExport`, `ipv6`, `networkChangeMonitoring`) are default-off in example configs and toggleable by admins. **P2 capabilities** (`secondaryGateway` / `FWD-10`, RDP Virtual-Channel `NET-06`, Availability Group Redirection `SQL-07`) are **explicitly blocked (`NOT AUTHORIZED`)** and rejected by schema/config validation. |

---

## 2. Prerequisites & PKI Checklist (SOP)

Complete all checks before running `Install-SqlTunnel.ps1` or launching the Setup Wizard:

1. **Supported OS & Architecture**
   - Gateway: Windows Server 2016+ (`x64`) or Windows 10/11 (`x64`) with approved private network connectivity to target SQL Server(s).
   - Client: Windows 10/11 (`x64`) or Windows Server 2016+ (`x64`), plus SSMS / `Microsoft.Data.SqlClient` / ODBC Driver 18 / `mssql-jdbc`.
2. **Enterprise PKI & Certificates (Out-of-Band Provisioning)**
   - **Trusted Root CA(s)**: Installed in `LocalMachine\Root` (or `CurrentUser\Root` for `--portable` client). Record exact **64-character uppercase SHA-256 fingerprints**.
   - **Gateway Leaf Certificate** (`LocalMachine\My`):
     - EKU includes **Server Authentication** (`1.3.6.1.5.5.7.3.1`).
     - SAN matches the DNS name/IP clients expect (`DNS:gw-east-01.corp.internal`, optional `IP:10.20.0.10`).
     - Private key ACL grants **Read** to `NT SERVICE\SqlTunnelGateway` (or the custom `-ServiceName` virtual account).
   - **Client Leaf Certificate** (`LocalMachine\My` for Windows Service, or `CurrentUser\My` for `--portable`):
     - EKU includes **Client Authentication** (`1.3.6.1.5.5.7.3.2`).
     - SAN identifies the workstation/service (`DNS:dba-workstation-04.corp.internal`).
     - Private key ACL grants **Read** to `NT SERVICE\SqlTunnelClient` (service mode) or the interactive user (`--portable` mode).
   - **Revocation Reachability**: Online CRL/OCSP endpoints must be reachable from both Gateway and Client hosts (`revocationMode: "Online"` is mandatory).
3. **Windows Security Groups**
   - Create/verify local or domain groups matching `management.adminGroup` (`SqlTunnelAdmins`) and `management.operatorGroup` (`SqlTunnelOperators`).
4. **Network & Firewall Approvals**
   - Gateway listener uses a dedicated private IP and approved port (default `7443`; **never** port `3389`, **never** `0.0.0.0` wildcard unless explicitly constrained, **never** automatic fallback).
   - Gateway egress permits only approved target SQL destination CIDRs (`routes[].allowedCidrs`) and fixed SQL port (`1433`).
   - Record approved source CIDRs (`listener.allowedSourceCidrs`) and destination CIDRs in [network-feasibility.md](network-feasibility.md).

---

## 3. Installation & First-Time Configuration Walkthrough (Onboarding + Help)

### 3.1 Installing Gateway & Client Windows Services (`Install-SqlTunnel.ps1`)

Verify the release bundle integrity first (`Verify-SqlTunnelRelease.ps1`):

```powershell
# Production gate (fails if any binary or PowerShell script lacks a valid Authenticode signature):
pwsh -File scripts/verify/Verify-SqlTunnelRelease.ps1 `
  -ReleaseDir C:\staging\release\2.0.0 `
  -RequireSigned `
  -ReportOutPath C:\staging\verify-report.json

# Preview installation plan safely without elevation:
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Gateway `
  -ConfigPath config/gateway.example.json `
  -DryRun
```

Run elevated PowerShell (`Run as Administrator`) to install the Gateway and Client services:

```powershell
# 1. Install Gateway service (opt-in explicit firewall rule, never wildcard/3389):
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Gateway `
  -SourceDir C:\staging\release\2.0.0\Gateway `
  -ConfigPath C:\staging\gateway.settings.json `
  -ConfigureFirewall `
  -StartService

# 2. Install Client service:
pwsh -File scripts/install/Install-SqlTunnel.ps1 `
  -Role Client `
  -SourceDir C:\staging\release\2.0.0\Client `
  -ConfigPath C:\staging\client.settings.json `
  -StartService
```

What `Install-SqlTunnel.ps1` provisions:
- **Program Files** (`%ProgramFiles%\SqlTunnel\{Gateway|Client}`): Strict NTFS ACLs (`SYSTEM` + `Administrators` FullControl; `NT SERVICE\SqlTunnel{Gateway|Client}` ReadAndExecute; `Users` and `Everyone` removed).
- **ProgramData** (`%ProgramData%\SqlTunnel\{Gateway|Client}`): Stores `config.json`, `config.lkg.json`, `intent-journal.json`, optional initial seed `settings.json`, `state/`, `logs/`, `audit/`, `rollback/`. Existing live `config.json` is never overwritten on re-run.
- **SCM & Event Log**: Registers `SqlTunnelGateway` / `SqlTunnelClient` (`DelayedAuto` startup, `5s -> 15s -> 60s` recovery) and Event Log source under `Application`.
- **Private Key ACL reminder**: After service creation, ensure `NT SERVICE\SqlTunnelGateway` / `NT SERVICE\SqlTunnelClient` has **Read** permission on the leaf certificate's private key in `certlm.msc`.

### 3.2 Portable Workstation Mode (`--portable`) & Tray Companion

For non-admin DBA workstations where a Windows Service is not installed:

```powershell
# Run Client in non-admin user-scoped portable mode (%LocalAppData%\SqlTunnel\Client, CurrentUser\My):
.\SqlTunnel.Client.exe --portable --config C:\Users\dba\sqltunnel\client.json

# Optional: Launch the interactive Windows Tray companion (when features.tray is enabled):
.\SqlTunnel.Tray.exe
```

Open the local management UI in a browser on the host itself:
- **Gateway UI**: `http://127.0.0.1:8787/`
- **Client UI**: `http://127.0.0.1:8788/`

### 3.3 Complete 6-Step Setup Wizard Walkthrough

When a newly installed host has no routes/mappings configured (or when reconfiguring via the **Setup Wizard** navigation tab), the UI guides administrators through 6 validated steps before committing anything to disk.

#### Step 1 of 6: Instance & Role Basics

![Setup Wizard Step 1 - Instance and Role Basics](images/walkthrough/02-setup-wizard-step1-basics.png)

- **Host Role**: Locked to the installed binary (`Gateway` or `Client (Workstation)`).
- **Instance ID**: Lowercase identifier matching `^[a-z0-9][a-z0-9_-]{0,63}$` (e.g., `dba-workstation-04` or `gw-east-01`).
- **Management Bind Address & Port**: Restricted strictly to loopback (`127.0.0.1` or `::1`; defaults `8787` Gateway, `8788` Client).
- **Windows Admin / Operator Groups**: Windows group names controlling read/write vs read-only access (`SqlTunnelAdmins` / `SqlTunnelOperators`).

#### Step 2 of 6: PKI Trust Roots & Certificates

![Setup Wizard Step 2 - Trust Roots and Certificates](images/walkthrough/03-setup-wizard-step2-certs.png)

- **Discovered Windows Certificate Store Entries**: Lists certificates from `LocalMachine` and `CurrentUser` with subject, SHA-256 thumbprint, and eligibility badge (`Eligible` vs `Ineligible`—no private key export ever occurs).
- Click **Use Certificate** on an eligible leaf cert to populate **Certificate Store** and **mTLS Certificate SHA-256 Fingerprint**.
- **Trusted Root SHA-256 Fingerprints**: Paste one or more 64-character hex root CA fingerprints (newline or comma separated).
- **Certificate Revocation Mode**: Fixed to `Online` (CRL/OCSP mandatory).

#### Step 3 of 6: Gateway Profile (Client) / Listener (Gateway)

![Setup Wizard Step 3 - Gateway Profile](images/walkthrough/04-setup-wizard-step3-listener.png)

- **Client role (shown above)**: Define **Gateway Profile ID** (`gw-east-01`), **Profile Label**, **Gateway Host** (`gw-east-01.corp.internal`), **Gateway Port** (`7443`), **Expected TLS Server Name** (`gw-east-01.corp.internal`), and **Transport Protocol** (`TcpTls` or `WebSocket` `/tunnel/v1` when `features.webSocket` is enabled).
- **Gateway role**: Configure **Listener Bind Address** (private IP, e.g., `10.20.0.10`), **Listener Port** (`7443`), **Transport Protocol**, **Allowed Source CIDRs** (e.g., `10.30.0.0/24`), and **Probe Interval** (`60–3600` seconds).

#### Step 4 of 6: Initial Local Mapping (Client) / Initial Route & Identity (Gateway)

![Setup Wizard Step 4 - Initial Local Mapping](images/walkthrough/05-setup-wizard-step4-routes.png)

- **Client role (shown above)**: Define **Local Mapping ID** (`sql-prod-01`), **Mapping Label**, **Environment** (`dev` | `test` | `staging` | `prod` | `other`), **Remote Gateway Route ID** (`sql-prod-01`), **Local Loopback Bind Address** (`127.0.0.1` or `::1`), **Local Port** (`14331`), **SQL Expected Server Name** (`sql-prod-01.corp.internal`—used for `HostNameInCertificate`), and **SQL Server SPN Hint** (`MSSQLSvc/sql-prod-01.corp.internal:1433`).
- **Gateway role**: Define the initial destination SQL host/port (`sql-prod-01.corp.internal:1433`), **Allowed Destination CIDRs** (`10.20.1.0/24`), and the first **Authorized Client Identity ID** + SHA-256 fingerprint allowlist.

#### Step 5 of 6: Local Trust Acceptance (`SEC-08`) / Security Review

![Setup Wizard Step 5 - Local Trust Acceptance](images/walkthrough/06-setup-wizard-step5-trust.png)

- On **Client** hosts, the wizard blocks progression until you read the `SEC-08 Local Trust Boundary` disclosure and explicitly check **I accept the local loopback trust boundary (SEC-08)** (`localTrustAccepted: true`).
- On **Gateway** hosts, Step 5 summarizes mTLS, online revocation, source CIDRs, destination CIDRs, and identity allowlists for explicit operator signoff.

#### Step 6 of 6: Pre-Flight Validate & Atomic Apply

![Setup Wizard Step 6 - Validate and Apply](images/walkthrough/07-setup-wizard-step6-review.png)

- Review the **Configuration Preview** and current optimistic-concurrency revision (`If-Match: "1"`).
- When `prod` or `protected` routes are present, check **Production Change Confirmation (`SEC-12`)**.
- Click **Validate Configuration** (`POST /api/v1/config/validate`) first. **Apply Configuration** (`PUT /api/v1/config` with `X-CSRF-Token`, `If-Match`, and `X-Confirm-Production: true` when required) stays disabled until server validation returns **Validation Passed**.

### 3.4 Complete Mock Configuration Reference (`config/*.mock.json`) & CLI Validation

For minimal P0 starter templates (all 17 P1 capabilities defaulted to `false`), inspect [config/gateway.example.json](../config/gateway.example.json) and [config/client.example.json](../config/client.example.json).

To inspect **every P0 and P1 setting** side-by-side—matching the mock lab data rendered in every screenshot across this guide—review the validated P0+P1 showcase files [config/gateway.mock.json](../config/gateway.mock.json) and [config/client.mock.json](../config/client.mock.json):

![Mock Configuration Wiring and Feature Scope](images/diagrams/mock-config-wiring.png)

> **Diagram Formats:** [Low-Bandwidth SVG (14 KB)](images/diagrams/mock-config-wiring.svg) · [Interactive HTML](diagrams/mock-config-wiring.html)

#### Complete Section-by-Section Configuration Breakdown

| JSON Block | Gateway Mock Value (`gateway.mock.json`) | Client Mock Value (`client.mock.json`) | Rules, Ranges & Cross-Host Wiring |
|---|---|---|---|
| **`schemaVersion`, `revision`, `instanceId`** | `1`, `7`, `"gw-east-01"` | `1`, `4`, `"dba-workstation-04"` | `schemaVersion` must be `1`. `revision` increments atomically on every `If-Match` save. `instanceId` matches `^[a-z0-9][a-z0-9_-]{0,63}$`. |
| **`management`** | `127.0.0.1:8787`, `SqlTunnelAdmins` / `SqlTunnelOperators` | `127.0.0.1:8788`, `SqlTunnelAdmins` / `SqlTunnelOperators` | Loopback-only (`127.0.0.1` or `::1` when `features.ipv6: true`). Separates admin mutations from read-only operators. |
| **`limits`** | `maxSessions: 100`, `maxPending: 20`, `maxPerIdentity: 20`, `acceptBacklog: 128`, timeouts `5s/3s/10s/20s/18s`, drains `5s/10s`, keepalive `60s/15s x4` | Same explicit bounded policy | Enforces server & client ceiling protection: `maxSessions` (`1–1000`), `maxPending` (`1–100`), `maxPerIdentity` (`1–1000`), `handshakeSeconds` (`1–30`), `requestSeconds` (`1–15`), `targetConnectSeconds` (`1–60`), `clientSetupSeconds`/`gatewaySetupSeconds` (`3–120`), `halfCloseDrainSeconds` (`1–30`), `stopDrainSeconds` (`1–60`). |
| **`logging`** | `diagnosticRetentionDays: 14`, `10 MiB x 10 files`, `auditRetentionDays: 90`, `auditMaxMiB: 1024` | Identical retention contract | Diagnostic retention (`1–90` days, `1–100` MiB, `1–100` files); tamper-evident JSONL hash-chained audit logs (`1–3650` days, `10–100000` MiB). |
| **`features` (P0/P1/P2)** | P1 server flags `true`; Client-only flags (`multipleGateways`, `connectionStrings`, `marsQualified`, `tray`) `false`; `secondaryGateway: false` | P1 client flags `true` (`marsQualified: false` unless host opts in with `--allow-mars-qualified`); `secondaryGateway: false` | `ConfigValidator` validates enabled P1 flags against each binary's supported host capabilities. **P2** (`secondaryGateway`, `NET-06` RDP channel, `SQL-07` AG redirection) stays locked (`false`). |
| **`listener` / `profiles[]`** | `10.20.0.10:7443`, `TcpTls`, `allowedSourceCidrs: ["10.30.0.0/24", "10.32.4.0/24"]`, leaf `7A1D...1024`, root `4F9C...A5C7`, `Online` CRL | `profiles[0]` (`gw-east-01`, `TcpTls`), `profiles[1]` (`gw-west-dr`, `WebSocket` `/tunnel/v1`), `expectedServerName` matching Gateway SAN | Client leaf `certificate.fingerprintSha256` (`2C4E...1E04`) must appear in Gateway `identities[].fingerprints`; both hosts share trusted Root CA `4F9C...A5C7` with `revocationMode: "Online"`. |
| **`routes[]` / `mappings[]`** | `sql-prod-01` (`protected: true`, `quota: 40`, CIDR `10.20.1.0/24`), `sql-analytics-02` (`staging`, `quota: 25`, CIDR `10.20.2.0/24`), `sql-dev-sandbox` (`dev`, CIDR `10.20.3.0/24`) | Local loopback bindings `127.0.0.1:14331..14333`, mapping `routeId` -> Gateway `routes[].id`, `sqlExpectedServerName` + optional `sqlServerSpn` | `quota` is an integer cap (`1–1000` concurrent sessions per route). Client requires `localTrustAccepted: true` (`SEC-08`) because loopback ports share workstation OS visibility. |
| **`identities[]` & `probeIntervalSeconds`** | `dba-workstation-04` -> all 3 routes; `bi-etl-runner-02` -> `sql-analytics-02` only; `probeIntervalSeconds: 60` | Authorized via Client mTLS certificate | Default-deny identity policy isolates ETL workstations from production databases even over the same gateway host. |

Verify the mock configurations directly against the compiled Gateway and Client host validators (zero mocks, real schema + host capability enforcement):

```powershell
# 1. Offline schema & host-capability validation using real host binaries:
dotnet run --project src/SqlTunnel.Gateway -c Release -- --validate-config --config config/gateway.mock.json --json
dotnet run --project src/SqlTunnel.Client  -c Release -- --validate-config --config config/client.mock.json --json

# 2. Validate production starter configs & live Named Pipe admin operations:
.\SqlTunnel.Gateway.exe --validate-config --config config/gateway.example.json --json
.\SqlTunnel.Client.exe  --validate-config --config config/client.example.json --json

# 3. Query live service status & config revision over the protected local Named Pipe:
.\SqlTunnel.Gateway.exe --status --json
.\SqlTunnel.Client.exe  admin status --json
.\SqlTunnel.Gateway.exe admin config get --json

# 4. Validate and apply an updated declarative config atomically with optimistic concurrency:
.\SqlTunnel.Gateway.exe admin config validate C:\staging\gateway.next.json --json
.\SqlTunnel.Gateway.exe admin config set C:\staging\gateway.next.json --revision 7 --confirm-production --json
```

> [!NOTE]
> All `admin` subcommands communicate over a Windows ACL-protected Named Pipe using your Windows token (`SqlTunnelAdmins` for mutations; `SqlTunnelOperators` for read-only inspection). Never pass passwords on any CLI argument.

---

## 4. Day-2 Operations & Help Reference (SOP)

### 4.1 Gateway & Client Overviews (`Overview`)

![Gateway Overview Dashboard](images/walkthrough/01-gateway-overview.png)

![Client Workstation Overview Dashboard](images/walkthrough/01b-client-overview.png)

The **Overview** view displays four live KPI cards (`Service Health`, `Active Sessions`, `Routes / Mappings Reachability`, `Certificates`), proactive **Certificate Alerts** (`<=30d` notice, `<=14d` warning, `<=7d` critical, expired, or ineligible), and the status summary table—including one-click **Copy `127.0.0.1:14331`** and **Probe** actions on Client workstations.
- Note: **Zero active sessions** indicates idle SQL traffic—it does **not** mean a route or mapping is disabled.

### 4.2 Gateway Routes & Client Local Mappings Management

![Gateway Routes Management View](images/walkthrough/16-gateway-routes.png)

![Client Local Mappings View](images/walkthrough/08-client-mappings-routes.png)

Navigate to **Routes** (Gateway) or **Mappings** (Client) to search by ID/label/endpoint/environment, filter by reachability (`Reachable`, `Unavailable`, `Denied`, `Circuit Open`, `Stale`, `Unknown`), group by **Environment** or **Gateway Profile**, or create/edit/disable/delete entries.
- Each card uses **non-color-only badges** (icon + text: `✓ Reachable`, `● Bound`, `◷ Stale`, `⧗ Draining until ...`) and displays quotas (`2 / quota 40`), allowed CIDRs (`10.20.1.0/24`), last probe source (`probe` vs `observed`), and `Last Error Code`.
- Clicking **Copy `tcp:127.0.0.1,14331`** copies the exact SSMS server address to your clipboard.

### 4.3 Protected Routes (`CFG-08`) & Maintenance Drain (`MGT-11`)

![Protected Route Typed-ID Confirmation Modal](images/walkthrough/10-protected-route-confirm.png)

- **Protected & Production Guard (`CFG-08`)**: Deleting or disabling any `protected: true` or `environment: "prod"` route opens the **Protected Route Confirmation** dialog showing **Active sessions affected**. The **Confirm delete route** button remains disabled until you type the exact route ID (`sql-prod-01`) and commit with `X-Confirm-Production: true`.
- **Maintenance Drain (`MGT-11`)**: When `features.drain` is enabled, click **Drain** on a route/mapping and enter a bounded drain window (`1–3600` seconds, default `60`). Existing active sessions continue until completion or deadline while new connections are rejected (`⧗ Draining until ...` pill appears).
- **Revision Conflict Safety (`412`)**: All saves send `If-Match: "<rev>"`. If another administrator updated the config concurrently, the modal preserves your unsaved edits and offers **Refresh Latest Revision** before retrying.

### 4.4 Connecting SSMS, ADO.NET, ODBC & JDBC Securely (`SQL-05`)

#### Easy, Low-Bandwidth Visual Guide: Connecting from SSMS

Follow this two-screen visual blueprint to connect **SQL Server Management Studio (SSMS 19 / 20 / 21)** to your tunneled database (`sql-prod-01` in the mock configuration) without disabling certificate checks:

![Connect SSMS Through SQL Tunnel in Two Screens](images/diagrams/ssms-connection-card.png)

> **Low-Bandwidth Format:** [Lightweight Vector Picture Guide SVG (12 KB)](images/diagrams/ssms-connection-card.svg) · [Interactive HTML](diagrams/ssms-connection-card.html)

**Step-by-Step SSMS Field Checklist:**

1. Confirm your workstation's **Client Overview** or **Mappings** screen (`http://127.0.0.1:8788`) shows `Running`, `Bound`, and `Reachable` for your target mapping (`127.0.0.1:14331`).
2. In SSMS **Connect to Server -> Login**:
   - **Server type:** `Database Engine`
   - **Server name:** `tcp:127.0.0.1,14331` *(Note the **comma** before the port number, not a colon. For IPv6 loopback use `tcp:[::1],14331` or `[::1],14331`.)*
   - **Authentication:** `SQL Server Authentication` *(default recommended; if using Windows Integrated Auth, also specify Kerberos SPN `ServerSPN` on connection options).*
   - **Login & Password:** Your normal SQL credentials *(typed only in SSMS—never stored inside SQL Tunnel config files).*
3. **Before clicking Connect**, click **`Options >>`** -> **`Connection Properties`** tab:
   - **Encrypt:** Check **Mandatory** / **Encrypt connection** (`Encrypt=True`).
   - **Trust server certificate:** **LEAVE UNCHECKED** (`TrustServerCertificate=False`). Checking this defeats TLS verification against impersonation (`SEC-01`).
   - **Host name in certificate:** Enter `sql-prod-01.corp.internal` *(exact value from `mappings[].sqlExpectedServerName` so SSMS validates the remote SQL Server TLS certificate even though it dialed `127.0.0.1:14331`).*
4. Click **Connect** (or launch via passwordless helper command: `ssms.exe -S 127.0.0.1,14331`).

#### Automated Connection Strings Modal (`SqlTunnel.Web`)

![Connection Strings and SSMS Helper Modal](images/walkthrough/09-connection-string-helper.png)

When `features.connectionStrings` is enabled, click **Connection Strings & SSMS** on any Client mapping to generate safe, password-free connection strings:

| Client / Driver | Generated Format & Mandatory TLS Options |
|---|---|
| **SSMS Server Address** | `tcp:127.0.0.1,14331` (or `[::1],14331` for IPv6). In SSMS **Options -> Connection Properties**, check **Encrypt connection**, leave **Trust server certificate** unchecked, and set **Host name in certificate** to `sql-prod-01.corp.internal`. |
| **ADO.NET (`Microsoft.Data.SqlClient`)** | `Server=127.0.0.1,14331;Database=CoreLedger;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-prod-01.corp.internal;` |
| **ODBC (Driver 18 for SQL Server)** | `Driver={ODBC Driver 18 for SQL Server};Server=tcp:127.0.0.1,14331;Database=CoreLedger;Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate=sql-prod-01.corp.internal;` |
| **JDBC (`mssql-jdbc`)** | `jdbc:sqlserver://127.0.0.1:14331;databaseName=CoreLedger;encrypt=true;trustServerCertificate=false;hostNameInCertificate=sql-prod-01.corp.internal;` |
| **SSMS Launch Helper** | `ssms.exe -S 127.0.0.1,14331` (never passes passwords on the command line). |

- **SQL Authentication Default**: By default, generated strings omit `Integrated Security=True` and assume user-managed SQL Authentication (`User ID` / `SqlCredential` supplied by your application).
- **Opt-In Windows Integrated Auth (Kerberos/SPN)**: Checking **Windows Integrated Auth** requires Kerberos SPN qualification (`sqlServerSpn`, e.g., `MSSQLSvc/sql-prod-01.corp.internal:1433` emitted as `ServerSPN=` / `serverSpn=`) so Windows auth does not silently fall back to NTLM.
- **MARS (`SQL-06`)**: Available only when `features.marsQualified` is explicitly enabled after workload verification.

### 4.5 Live Sessions Monitoring & Forced Termination

![Active Sessions Monitoring and Termination View](images/walkthrough/12-sessions-live.png)

The **Sessions** view displays global session utilization (`4 active / 100 max`), total bytes transferred, filter inputs (`Route ID`, `Identity`, `Correlation ID`, `State`, `Page size`), and live session rows with `Session ID`, `Route`, `Identity`, `State` (`Forwarding`, `Closing`, `Connecting`), `Duration`, `Bytes Out (Up)`, `Bytes In (Down)`, and `Correlation ID`.
- Administrators can click **Terminate Session** (or run `admin sessions terminate <id>`) to confirm and immediately close an active session. Read-only operators do not see the **Terminate Session** button.

### 4.6 7-Stage Interactive Connection Diagnostics

![7-Stage Connection Diagnostics View](images/walkthrough/11-diagnostics-7stage.png)

Open **Diagnostics**, select a route or mapping, and click **Run 7-Stage Diagnostic** (`POST /api/v1/routes/{id}/test` or `admin routes test <id>`). The diagnostic pipeline measures latency at every boundary:

1. **Stage 1: Local Listener Bind** *(Client only; skipped on Gateway)* — verifies `127.0.0.1:<port>` bind.
2. **Stage 2: Gateway TCP Reachability** *(Client only; skipped on Gateway)* — verifies TCP connect to `<gateway-host>:7443`.
3. **Stage 3: TLS 1.2/1.3 & mTLS Handshake** *(Client only; skipped on Gateway)* — verifies mutual TLS handshake, ALPN/subprotocol, SAN, EKU, and online CRL/OCSP revocation.
4. **Stage 4: Route & Identity Authorization** *(Client only; skipped on Gateway)* — verifies identity allowlist and route grant.
5. **Stage 5: Destination DNS & CIDR Policy** — resolves target SQL FQDN and verifies IP falls inside `routes[].allowedCidrs`.
6. **Stage 6: Destination SQL TCP Connect** — completes TCP handshake to SQL target port (`1433`) with **zero SQL bytes transmitted**.
7. **Stage 7: SQL Login / Auth (Not Tested)** — intentionally skipped (`— Skipped`) per `SEC-01` (SQL credentials are never stored or probed).

- Failed stages display exact `ErrorCode` + actionable remediation guidance + a **View Correlated Logs** link pre-filtered by `correlationId`. Rapid repeated clicks respect server `429 RATE_LIMITED` cooldowns automatically.

### 4.7 Structured Paginated Logs & Support/Audit ZIP Exports

![Diagnostic Logs and Audit Exports View](images/walkthrough/13-logs-and-exports.png)

The **Logs** view streams newest-first redacted events with opaque cursor pagination (`limit` `1–200`), filters (`Severity Level`, `Category`, `Route ID`, `Correlation ID`, `Search Text`), and inline **Inspect JSON** expansion.
- **Export Support Bundle (`OBS-05`)**: Available to Operators and Admins (`POST /api/v1/support/export`). Downloads `sqltunnel-<role>-support.zip` containing version, role, health status, sanitized config summary, bounded recent events, and certificate expiry metadata—never SQL payloads, passwords, private keys, or raw connection strings.
- **Export Audit Bundle (`SEC-10`)**: Admin-only (`POST /api/v1/audit/export` or `admin audit export <zip>`). Exports tamper-evident JSONL audit chain records for compliance review.

### 4.8 Settings, Limits, Feature Flags (P1 vs Locked P2) & Profile Diffs

![Settings - Management, Limits and Retention Controls](images/walkthrough/14c-settings-limits.png)

![Settings - Feature Flags P1 Toggles and Locked P2 Scope](images/walkthrough/14a-settings-config.png)

Under **Settings -> Configuration & Limits**, administrators can edit in **Structured Editor** or **Raw JSON** mode, run **Validate (Dry Run)**, and commit with optimistic concurrency (`If-Match`):
- **Management Endpoint & Roles**: Bind address (`127.0.0.1` / `::1`), port, `adminGroup`, `operatorGroup`.
- **Connection & Timeout Limits**: Bounded ranges for `maxSessions` (`1–1000`), `maxPending` (`1–100`), `maxPerIdentity` (`1–1000`), `acceptBacklog` (`1–1024`), handshake/request/target/setup timeouts, drain timers, and TCP keepalives.
- **Logging & Audit Retention**: Diagnostic retention (`1–90` days, file size/count) and audit retention (`1–3650` days, max storage `10–100000` MiB).
- **Feature Flags (P1 Toggles & Locked P2 Scope)**:
  - Host-supported **P1 flags** can be toggled when authorized for your environment (`Gateway` rejects client-only flags `multipleGateways`, `connectionStrings`, `marsQualified`, and `tray`; `Client` requires explicit host opt-in for `marsQualified`).
  - All **P2 capabilities** (`Secondary Gateway Failover`, `RDP Virtual-Channel Transport (NET-06)`, `Availability Group Listener Redirection (SQL-07)`) are permanently disabled (`P2 — NOT AUTHORIZED`) and cannot be enabled in the UI, API, or JSON config.

### 4.9 Certificate Rotation & Expiry Alerts (`SEC-12`)

![Settings - Certificate Metadata Inventory and Expiry Alerts](images/walkthrough/14b-settings-certs.png)

Under **Settings -> Certificates** (or `admin certs list`), SQL Tunnel inspects metadata only (`Thumbprint (SHA-256)`, `Store`, `Valid From`, `Expires (NotAfter)`, `EKU`, `SAN`, `Configured`, `Eligible`, `Key Accessible`). Alert thresholds trigger at **30 days** (`Notice`), **14 days** (`Warning`), **7 days** (`Critical`), and `Expired`.

**Zero-Downtime Client Certificate Rotation SOP:**
1. Enroll the new client certificate through your enterprise PKI and verify `Key Accessible` + `Eligible` in **Certificates**.
2. On the **Gateway**, add the new client SHA-256 fingerprint to `identities[].fingerprints` alongside the existing fingerprint (`If-Match` commit).
3. Update the **Client** profile's `certificate.fingerprintSha256` to the new certificate and validate with **Run 7-Stage Diagnostic**.
4. Once new connections succeed cleanly, remove the old fingerprint from the Gateway identity and revoke the old certificate in PKI (existing sessions using the old cert are terminated upon retirement/revocation while new sessions remain unaffected).

**Emergency Revocation SOP:** Remove the compromised fingerprint from `identities[]` immediately (or rotate Gateway leaf cert) and terminate active sessions (`admin sessions terminate <id>`).

### 4.10 Sanitized Profile Import & Export (`CFG-07`)

![Settings - Profile Import Export and Diff Preview](images/walkthrough/14d-settings-profile-import.png)

Under **Settings -> Profile Import / Export** (enabled via `features.profileImportExport`):
1. Click **Export Profile** (`GET /api/v1/profiles/export`) to copy sanitized JSON (no private keys or passwords).
2. Paste a candidate JSON into **Profile JSON Candidate** and click **Preview Import** (`POST /api/v1/profiles/import-preview`) to inspect field-by-field diffs and validation results before committing.
3. Review the diff summary, confirm production protection if prompted, and click **Apply Imported Configuration** (`PUT /api/v1/config` with `If-Match`).

### 4.11 Dark Mode & WCAG 2.2 AA Accessibility

![Dark Mode Gateway Overview](images/walkthrough/15-dark-mode-overview.png)

Click the **☀ Light / ☾ Dark** toggle in the top-right header to switch themes; preference persists in `localStorage` (`sqltunnel.theme`) and respects `prefers-color-scheme`. All 7 views use semantic landmarks, skip-to-content link, keyboard `Tab`/`Arrow`/`Home`/`End` navigation, `Escape`-dismissible focus-trapped modals, zero horizontal overflow down to `390px` / `200%` zoom, and non-color-only status badges.

### 4.12 Signed Offline Upgrade, Repair & Rollback (`WIN-07`)

```powershell
# Atomic signed offline upgrade (auto-verifies SHA256SUMS.txt + Authenticode signatures,
# snapshots binaries + live config + state, runs --validate-config, checks readiness <=30s,
# and automatically rolls back with exit code 7 on failure):
pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 `
  -Role Gateway `
  -ReleaseDir C:\staging\release\2.1.0

# Repair corrupted binaries or NTFS ACLs without touching live config:
pwsh -File scripts/upgrade/Upgrade-SqlTunnel.ps1 `
  -Role Gateway `
  -ReleaseDir C:\staging\release\2.0.0 `
  -Repair

# Manual rollback preview and execution:
pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway -DryRun
pwsh -File scripts/rollback/Rollback-SqlTunnel.ps1 -Role Gateway

# Clean uninstall (preserves %ProgramData% by default; add -Purge to delete data/logs/audit):
pwsh -File scripts/uninstall/Uninstall-SqlTunnel.ps1 -Role Gateway
```

---

## 5. Troubleshooting Playbook

### 5.1 STG1 Wire Status/Reason Codes & API `ErrorCode` Reference

| Code / Wire `(Status/Reason)` | HTTP / CLI Exit | Root Cause | Exact Operator Remediation |
|---|---|---|---|
| `ROUTE_DENIED` (`1/1`) | `403` / Exit `3` | Client identity fingerprint is missing/disabled on Gateway, or `routeId` is not in `identities[].allowedRouteIds`, or route is disabled/draining. | Verify client leaf SHA-256 fingerprint and `allowedRouteIds` on Gateway (`admin config get`); confirm route is `enabled: true` and not draining. |
| `DNS_FAILED` (`2/2`) | `503` / Exit `5` | Gateway could not resolve `routes[].host` via approved DNS. | Check Gateway DNS resolution for the SQL target FQDN (`Resolve-DnsName`); correct `routes[].host`. |
| `TARGET_REFUSED` (`2/3`) | `503` / Exit `5` | SQL Server host reachable, but target TCP port (`1433`) actively refused connection. | Confirm SQL Server service is running, TCP/IP protocol is enabled in SQL Server Configuration Manager, and `routes[].port` matches the fixed SQL port. |
| `TARGET_TIMEOUT` (`2/4`) | `503` / Exit `5` | TCP connect from Gateway to SQL target timed out (`limits.targetConnectSeconds`). | Verify VM/Gateway egress NSG/firewall rules, routing to SQL subnet, and SQL Server Windows Firewall port `1433`. |
| `TARGET_UNAVAILABLE` (`2/5`) | `503` / Exit `5` | Destination SQL target failed availability/reachability check. | Inspect SQL Server health, Maintenance Drain status, and Gateway network path. |
| `TARGET_POLICY_FAILED` (`2/10`) | `503` / Exit `5` | Resolved SQL Server IP falls outside `routes[].allowedCidrs` (or loopback/disallowed target policy). | Have Gateway admin update `routes[].allowedCidrs` to include the approved SQL Server subnet CIDR (`SEC-02`). |
| `CAPACITY_EXCEEDED` (`3/6`) | `503` / Exit `5` | Global `limits.maxSessions`, `maxPerIdentity`, or per-route `quota` cap reached. | Inspect **Sessions** view; wait for idle sessions to close, terminate leaked sessions, or raise `limits` / `quota` under change approval. |
| `CIRCUIT_OPEN` (`3/7`) | `503` / Exit `5` | Route circuit breaker (`features.circuitBreaker`) tripped after consecutive target failures. | Fix underlying SQL connectivity, then wait for half-open recovery or run an authorized **Run 7-Stage Diagnostic** probe. |
| `PROTOCOL_INVALID` (`4/8`) | `503` / Exit `5` | Malformed `STG1` frame, invalid `routeId`, or corrupt WebSocket payload frame. | Verify client/gateway versions match and no middlebox/proxy is corrupting TLS/WSS frames. |
| `PROTOCOL_UNSUPPORTED` (`4/9`) | `503` / Exit `5` | Client and Gateway negotiated incompatible `STG1` protocol or ALPN (`sqltunnel/1`). | Align Client and Gateway release versions (`--version`). |
| `CONFLICT` | `409` / Exit `6` | Duplicate ID, local port collision, or conflicting activation state; existing config preserved. | Resolve duplicate route/mapping ID or overlapping `bindAddress:localPort`. |
| `REVISION_MISMATCH` / `PRECONDITION_REQUIRED` | `412` / `428` / Exit `6` | Missing `If-Match: "<rev>"` or stale revision after concurrent edit. | Click **Refresh Latest Revision** in the UI (preserves draft) or re-read `--revision` via `admin config get`. |
| `ACCESS_DENIED` (`CSRF_INVALID` / Role) | `403` / Exit `3` | Missing/stale `X-CSRF-Token`, untrusted `Origin` (`ORIGIN_DENIED`), or caller lacks `SqlTunnelAdmins` group membership. | Refresh UI (`GET /api/v1/csrf` auto-retries once in web client); ensure access is via exact `http://127.0.0.1:<port>` origin by an admin user. |
| `FEATURE_DISABLED` | `409` / Exit `6` | Requested P1 capability (`drain`, `webSocket`, `profileImportExport`, `auditExport`, etc.) is disabled in `features`, or P2 capability attempted. | Enable the P1 flag in **Settings** (with approval) if needed; P2 flags (`secondaryGateway`) remain permanently blocked. |
| `TLS_VALIDATION_FAILED` | `503` / Exit `5` | Cert expired, wrong EKU/SAN, untrusted root, missing private key ACL, clock skew, or CRL/OCSP unreachable. | Check system clock, `trustedRootFingerprints`, EKU (`serverAuth`/`clientAuth`), SAN, key ACLs for `NT SERVICE\SqlTunnel*`, and online CRL/OCSP egress. |
| `GATEWAY_UNREACHABLE` | `503` / Exit `5` | Client cannot reach `profiles[].host:port` over TCP. | Verify VPN/private link, Gateway service state, DNS resolution, and Gateway `allowedSourceCidrs` + firewall rule. |
| `BIND_FAILED` | `409` / Exit `6` | Local loopback port (`14331`) or Gateway listener port (`7443`) already in use. | Identify owning process (`Get-NetTCPConnection -LocalPort 14331`); choose a free approved port—never kill unrelated services. |

---

## 6. Developer Documentation & Local Lab Runbook

### 6.1 Running Gateway & Client Locally (`--console`, `--portable`, `FakePkiFixture`, `MSSQLLocalDB`)

- **Console & Portable Modes**:
  ```powershell
  # Gateway in interactive console mode (uses caller identity & custom data root):
  dotnet run --project src/SqlTunnel.Gateway -- --console --config config/gateway.example.json --data-root .\.lab\gw-data

  # Client in non-admin portable mode:
  dotnet run --project src/SqlTunnel.Client -- --portable --config config/client.example.json --data-root .\.lab\client-data
  ```
- **Synthetic Test PKI (`FakePkiFixture`)**: Located at `tests/SqlTunnel.TestFixtures/FakePkiFixture.cs`. Generates isolated root CA + Gateway (`serverAuth` EKU) + Client (`clientAuth` EKU) ephemeral X.509 certificates and CRL responders for integration, security, and performance suites—never modifies machine trust stores and never uses production certificates.
- **Isolated SQL Fixtures (`IsolatedSqlFixture`)**: Located at `tests/SqlTunnel.TestFixtures/IsolatedSqlFixture.cs`. Uses `(localdb)\MSSQLLocalDB` with synthetic TLS server certificates and strict `Encrypt=True;TrustServerCertificate=False` verification (see `tests/SqlTunnel.Sql.Tests/`).

### 6.2 Contract Validation & OpenAPI TypeScript Codegen

Whenever OpenAPI or JSON Schemas change under `contracts/` (`contracts/openapi.json`, `contracts/gateway.schema.json`, `contracts/client.schema.json`):

```powershell
# 1. Regenerate TypeScript types & check drift:
Push-Location src/SqlTunnel.Web
npm run generate:api
npm run check:api
Pop-Location

# 2. Run full repository contract suite (OpenSpec strict, TS codegen check, JSON schema/OpenAPI checks, .NET ContractValidationTests):
pwsh -File scripts/validate-contracts.ps1
```

### 6.3 Frontend Build, Vitest, Playwright E2E & Screenshot Automation

```powershell
Push-Location src/SqlTunnel.Web

# Typecheck + OpenAPI sync + Vite production bundle (outputs dist/ and embeds into hosts on publish):
npm run build

# Unit & component tests (Vitest + Testing Library):
npm test

# Full Playwright E2E suite (serves dist/ via vite preview + in-process OpenAPI contract test server):
npm run test:e2e

# Regenerate all 20 walkthrough screenshots into docs/images/walkthrough/:
node scripts/capture-walkthrough-screenshots.mjs

Pop-Location
```

`scripts/capture-walkthrough-screenshots.mjs` bundles `tests/e2e/apiServer.ts` in memory via `esbuild`, launches `vite preview` on an ephemeral loopback port, drives Chromium at `deviceScaleFactor: 2` across Gateway, Client, Dark Mode, Diagnostics, Logs, Settings (Limits, Feature Flags, Certificates, Profile Diff Preview), Modals (tightly cropped via bounding box), and the 6-Step Setup Wizard, and writes deterministic PNGs to `docs/images/walkthrough/`.

### 6.4 Solution Build, .NET Tests & Release Packaging (`publish.ps1`)

```powershell
# Full .NET build and test suite:
dotnet build SqlTunnel.sln --no-restore
dotnet test SqlTunnel.sln --no-build

# Build unsigned lab release bundle (artifacts/release/2.0.0/):
pwsh -File scripts/publish.ps1 -Version 2.0.0 -Clean

# Build Authenticode-signed release bundle:
pwsh -File scripts/publish.ps1 -Version 2.0.0 -CertThumbprint <40-HEX-THUMBPRINT> -Clean
```

### 6.5 P2 Scope Boundary Rules for Contributors

Contributors must preserve the P0/P1/P2 scope boundary enforced across schemas, C#, PowerShell, and React:
- **Never** implement automatic unapproved transport fallback (e.g., falling back to port `3389` or non-mTLS plaintext), port masquerading, credential capture, SQL query replay, or `TrustServerCertificate=True`.
- **Never** enable or unlock `secondaryGateway` (`FWD-10`), `NET-06` (RDP Virtual-Channel Transport), or `SQL-07` (Availability Group Listener Redirection) without a separate signed feasibility/authorization ADR and schema/OpenSpec amendment.
