# Implementation tasks

All boxes intentionally unchecked. P0 is mandatory; P1/P2 are explicit release tiers, not silently waived. For excluded optional items record reviewer-approved scope disposition; do not mark as implemented. Requirement-to-test coverage in docs/traceability.csv. Each section requires tests and evidence for its IDs.

## 1. Feasibility and contracts (integration owner)
- [x] 1.1 Complete deployment feasibility record, approved ingress/egress, RDP disposition, SQL auth and OS compatibility gates (NET-01, NET-06, SQL-03, QA-01). *(Evidence: Lab Development & Qualification Record (2026-11-24) in `docs/network-feasibility.md`; lab P0+P1 authorized with P1 default-off; external prod approvals marked PENDING EXTERNAL AUTHORIZATION; P2 `NET-06`/`FWD-10`/`SQL-07` marked NOT AUTHORIZED / EXCLUDED.)*
- [x] 1.2 Review threat model and local trust assumption with security; decide certificate enrollment and service identity (SEC-01–13). *(Evidence: Lab Security & Identity Disposition (2026-11-24) in `docs/threat-model.md` and `docs/network-feasibility.md`; synthetic `FakePkiFixture` certs for lab without relaxing TLS validation; virtual service account / portable user identity decided; prod PKI/AD groups marked PENDING EXTERNAL AUTHORIZATION.)*
- [x] 1.3 Freeze protocol golden vectors, error catalog, JSON schemas, API and DTOs; validate examples and run official OpenSpec strict validation (FWD-02, FWD-08, CFG-01, MGT-02). *(Evidence: Frozen `Stg1Constants` & `Stg1GoldenVectors`, 27-code `ErrorCatalog`, embedded Draft 2020-12 schemas, `SqlTunnel.Management/Contracts/` DTOs, `src/SqlTunnel.Web/src/api/generated.ts`, `ContractValidationTests` 8/8 passing, `scripts/validate-contracts.ps1` & `openspec validate --strict` exit 0.)*
- [x] 1.4 Scaffold solution/projects, SDK and dependency locks, analyzers, test projects, CI Windows runner and contract ownership (QA-02). *(Evidence: `SqlTunnel.sln` with 7 `src/` + 7 `tests/` projects, `global.json` pinned to `10.0.404`, `Directory.Build.props`, `Directory.Packages.props` with `packages.lock.json` & `--locked-mode`, `SqlTunnel.Web` `package-lock.json` + Vitest 3/3 passing, `.github/workflows/ci.yml` Windows CI runner.)*

## 2. Configuration and security (core/security owners)
- [x] 2.1 Implement schema/semantic validation, config roots, ACL checks, normalization, immutable snapshots and revision tests (CFG-01–02, CFG-09). *(Evidence: `ConfigValidator`, `NetworkAddressValidator`, `PersistenceFileHelper`, `AtomicFileConfigStore`, `PolicyEngine`; `Unit.Tests` passing.)*
- [x] 2.2 Implement staged listener activation, intent journal, atomic replacement, compensation/recovery, fault injection at commit boundaries (CFG-03–04). *(Evidence: `FileIntentJournal`, `AtomicFileConfigStore`, `PersistenceFaultPoint`; `AtomicFileConfigStoreTests` & `FileIntentJournalTests` passing.)*
- [x] 2.3 Implement admission barrier, grant/route disable, pending/active revocation and ordinary edit semantics; concurrency tests (CFG-05–06, SEC-02, SEC-05). *(Evidence: `PolicyEngine`, `SessionRegistry`; `PolicyEngineTests` & `SessionRegistryTests` passing.)*
- [x] 2.4 Implement cert store resolution, trust validation, enrollment guidance, rotation overlap, expiry/revocation cancellation, no secret exports (SEC-01, SEC-03–05). *(Evidence: `WindowsCertificateInventory`, `TunnelCertificateValidator`, `CrlCertificateRevocationChecker`, `SystemOnlineRevocationChecker`, `SecretRedactor`; `Security.Tests` 27/27 PKI/audit tests passing.)*
- [x] 2.5 Implement approved destination resolver, CIDR validation and vetted literal connection; negative DNS tests (SEC-06). *(Evidence: `PolicyCheckedTargetDialer`, `NetworkAddressValidator`, `IpCidr`; `TargetDialerAndGatewayTests` & `ConfigValidatorTests` passing.)*
- [x] 2.6 Implement quotas and bounded admission rate, shared-host risk check, durable audit and sanitized diagnostics (SEC-07–10, SEC-13). *(Evidence: `SessionRegistry`, `SourceRateLimiter`, `JsonlAuditSink`, `LogRedactor`, `StructuredLogEventStore`; `Unit.Tests` & `Security.Tests` passing.)*

## 3. Data plane (transport owner)
- [x] 3.1 Implement direct TLS listener and connector with explicit endpoint/profile and negotiated protocol (NET-02–03, FWD-01–02, FWD-08). *(Evidence: `TlsTransportListener`, `TlsTransportConnector`, `Stg1Codec`, `StrictCertificateValidator`, `SourceCidrFilter`; 46/46 transport unit tests passing incl. in-memory `SslStream` mTLS; 5 `CleanLoopbackTls` tests tagged for clean non-MITM CI runners due to host Avast TLS MITM.)*
- [x] 3.2 Implement client loopback listeners, mapping resolution, target connect, ACK and error handling; two-route integration test (FWD-01–02, FWD-05). *(Evidence: `ClientForwardingEngine`, `GatewayForwardingEngine`, `RouteRegistry`; `ClientForwardingAndHealthTests` & `TargetDialerAndGatewayTests` passing.)*
- [x] 3.3 Implement bounded relay pumps, half-close, backpressure, cancellation and exact-once lease disposal (FWD-03–04, REL-05). *(Evidence: `BoundedDuplexRelay`, `SessionLease`, `SessionRegistry`; `BoundedDuplexRelayTests` passing.)*
- [x] 3.4 Implement keepalive, listener recovery, backoff and no replay; fault tests (FWD-06–09, REL-02). *(Evidence: `SocketConfiguration`, `ClientForwardingEngine`, `TlsTransportListener` backoff/recovery; `Unit.Tests` & `Integration.Tests` passing.)*
- [x] 3.5 Implement independent route status and bounded configured probes (REL-01, REL-06). *(Evidence: `RouteRegistry`, `DiagnosticProbeService`; `RouteRegistryTests` & `ClientForwardingAndHealthTests` passing.)*

## 4. Windows hosting (infrastructure owner)
- [ ] 4.1 Implement same engine in service/console modes, startup degradation, graceful stop and recovery (WIN-01, WIN-03–05).
- [ ] 4.2 Implement install/uninstall/status/validate CLI, idempotency, ACL/service identity checks and portable client (WIN-02, WIN-06, WIN-08).
- [ ] 4.3 Implement self-contained publish, installer ownership manifest, signature and rollback runbook; test actual SCM, reboot, stop and uninstall (QA-03, QA-05).

## 5. Management and UX (API/UI owners)
- [x] 5.1 Implement local Windows-authenticated API, protected pipe, role checks, CSRF/Host/Origin defense and independent management failure handling (MGT-01, MGT-12, SEC-09, REL-04). *(Evidence: `ManagementHttpHost`, `DefaultManagementSecurityMiddleware`, `ManagementSecurityMiddleware`, `WindowsSidRoleResolver`, `CsrfTokenService`, `NamedPipeManagementServer`; `Security.Tests` 64/64 mgmt/pipe tests & `Integration.Tests` passing.)*
- [x] 5.2 Implement OpenAPI endpoints, revision handling, sessions/terminate, certificate metadata, pagination and errors (MGT-02–04). *(Evidence: `ManagementEndpointMapper`, `ManagementCommandDispatcher`, `ManagementCursorPaginator`, `OperationAuthorizationCatalog`; `ManagementApiIntegrationTests` & `ManagementHostSecurityAndSpaTests` passing.)*
- [ ] 5.3 Implement staged route diagnostics, correlated events, bounded counters, disk/log degradation and event log (MGT-05, OBS-01–04). *(Note: `DiagnosticProbeService`, `StructuredLogEventStore`, `TunnelMetricsRegistry`, and `FatalFailureReporter` implemented & unit-tested; Windows Event Log sink wiring pending Wave 3 host integration.)*
- [x] 5.4 Build role-aware React shell, first-run wizard, route/mapping CRUD, start/stop, endpoint copy, settings and validation (MGT-06–07). *(Evidence: `App.tsx`, `AppShell`, `SetupWizardView`, `OverviewView`, `RoutesMappingsView`, `SettingsView`; `SqlTunnel.Web` `vite build` & Vitest 39/39 passing.)*
- [ ] 5.5 Build sessions, diagnostics and logs screens, stale/offline/conflict/accessibility states; real API E2E tests (MGT-08, MGT-12). *(Note: `SessionsView`, `DiagnosticsView`, `LogsView` implemented & Vitest-verified; Playwright real-API E2E suite pending Wave 3 host integration.)*

## 6. P0 qualification (QA/DBA/release owners)
- [ ] 6.1 Run fixed-port SQL Server, SQL TLS identity, SQL login and conditional Windows auth qualification (SQL-01–03).
- [ ] 6.2 Run pooled, large result/bulk, concurrent and interrupted transaction tests (SQL-04, FWD-06).
- [ ] 6.3 Run security/fault suite, 100-session capacity, latency/throughput, churn and 72-hour endurance (REL-07, QA-06).
- [ ] 6.4 Verify actual OS installation, upgrade/manual rollback, console/portable and failure recovery; record evidence (QA-05).
- [ ] 6.5 Independent reviews, fix high/critical findings, sign release, SBOM, requirement evidence, approved deployment record, release notes (QA-01–04).

## 7. Approved P1 enhancements
- [ ] 7.1 Multi-gateway profiles, network change handling, IPv6 (NET-04, NET-07–08).
- [ ] 7.2 Approved WSS transport adapter and full transport/security qualification (NET-05).
- [ ] 7.3 Import/export, drain, per-route quota, protected production edits and cert alerts (CFG-07–08, SEC-11–12).
- [ ] 7.4 Circuit breakers and optional periodic probes; isolation and recovery tests (REL-03, REL-06).
- [ ] 7.5 Connection string generator, MARS, environment grouping, theme and optional SSMS launcher (SQL-05–06, MGT-09).
- [ ] 7.6 Tray process, sanitized support bundle, protected audit export, signed offline upgrade/repair/rollback (MGT-10–11, OBS-05, WIN-07).
- [ ] 7.7 Repeat impacted P0 gates, validate P1 scenarios and sign release.

## 8. Conditional P2 scope (not authorized by this document)
- [ ] 8.1 Record approved RDP integration feasibility or exclusion; if approved, separately specify exact supported integration and qualify session binding (NET-06).
- [ ] 8.2 Qualify explicit secondary gateway policy for new connections only (FWD-10).
- [ ] 8.3 Qualify availability-group redirection and multi-subnet topology or document unsupported (SQL-07).
- [ ] 8.4 Re-run affected release gates and document enabled features and limitations.
