# Business requirements and product scope

## Problem and outcomes
A developer on an approved VPN needs to reach two or more private SQL Server endpoints accessible from a Windows VM, replacing a previous SSH forwarding workflow. SQL servers must not be made public or require a modified database driver. The local user needs stable SSMS connection addresses, unattended availability, diagnostics and minimal setup. The VM operator must retain control over destinations and identities.

| Business objective | Acceptance outcome | Requirements |
|---|---|---|
| Restore access | Two simultaneously usable local SQL endpoints | FWD-01, SQL-01, SQL-03 |
| Maintain existing controls | Approved ingress and egress; reject unauthorized identities and routes | NET-01, SEC-01–09 |
| Reduce repetitive work | Start after reboot; persistent local ports; setup wizard | WIN-01–06, CFG-01–04, MGT-06–07 |
| Diagnose failures | Explain the failing network/auth/route stage | MGT-05, REL-01, OBS-01 |
| Operate reliably | Bounded resources; failure isolation; no SQL replay | FWD-03–09, REL-01–07 |
| Maintain and deploy safely | Signed artifacts, audit and rollback | SEC-10, QA-01–06, WIN-07 |

## Personas and authorization
- Developer: uses SSMS/ADO.NET with existing SQL credentials; no gateway administration required to use a permitted local port. A local port grants network access, not DB permissions.
- Workstation admin: installs client, manages gateway profiles, certs, mappings and local lifecycle.
- VM/network administrator: approves ingress/egress, installs gateway, manages server identity, destinations and grants. No client can create arbitrary remote routes.
- Operator: observes health, sessions, sanitized logs and runs configured diagnostics. Cannot modify config or terminate sessions.
- Security/DBA reviewer: approves trust, identity and authentication matrix; reviews audit and release evidence.

## Release scope
P0: direct TLS transport, single gateway profile (schema supports list), many routes, certificate registration/rotation, secured local APIs and CLI, React setup and monitoring, service and portable mode, diagnostics, durable configuration and audit, production qualification. SQL auth required; integrated auth required for deployments that use it. P1: multiple gateways, WSS on approved infrastructure, network changes/IPv6, drain, quotas, protected production edits, certificate warnings, profile import/export, signed offline upgrade workflow, tray/theme/SSMS launch and support reports. P2: approved secondary gateways, RDP research and conditional implementation, AG redirection qualification. P1 features must not be enabled by accident; disabled features are absent or explicitly unavailable in UI and API.

Non-goals: unrestricted proxy, arbitrary destination selection by client, internet-facing ingress, replacement VPN, database identity provider, database password storage, query auditing, automatic SQL replay, port sharing with RDP, concealed transport, external database for configuration, centralized SaaS, cross-platform service support in v1.

## Decisions and dependencies
Actual OS builds, corporate policy, available ingress, PKI, SQL versions, auth requirements and network topology are not yet known. Use approved deployment record; examples are illustrative. If no authorized ingress is available, do not deploy. If Windows integrated auth is needed but cannot pass qualification, do not use SQL auth as an unapproved workaround. Define supported reference environments before final implementation signoff.

## Success metrics
Two independent routes usable with standard SQL tools; no custom driver; 100 aggregate concurrent sessions under reference load; reproducible <5 ms p95 incremental RTT and >=90% direct baseline throughput; recover new connections after VPN restore; zero critical/high defects; no unauthorized target access; 72-hour endurance evidence. These are release targets, not measured claims. See acceptance plan for exact fixtures and measurement.
