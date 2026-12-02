# Release qualification and acceptance

All test IDs in traceability.csv are initially NOT RUN. Automated tests use isolated fixtures; manual tests require operator evidence. Every scenario maps to a test ID and result, plus commit, versions, environment, logs/metrics and reviewer. A conditional feature is NOT APPLICABLE only if explicitly excluded from the release and documented. Do not use production DBs or disable certificate validation.

## Reference environment
Record actual OS/build, CPU, memory, disk, NIC, VPN path and RTT, driver and SQL versions. Proposed lab: two Windows hosts each 4 vCPU/8 GiB, 1 GbE or equivalent virtual link, isolated SQL targets on VM network and private test CA, separate network-fault injector. Use same hosts and endpoints for direct baseline (temporary approved direct lab path) and tunnel; alternate runs, no unrelated load. SQL fixtures: two distinct DBs with unique marker tables, 1 GiB deterministic binary fixture, SQL login with restricted privileges, Windows domain test identity if required, trusted/untrusted/mismatched server certs. Non-SQL deterministic echo/stream fixture measures transport independently. Record software and fixture seed.

## Performance gates (proposed; must pass or obtain formal rebaseline before release)
| Test | Workload | Pass criteria |
|---|---|---|
| Latency | 10,000 sequential 64-byte request/responses on warmed connection, 3 direct and 3 tunneled runs | p95 incremental RTT <5 ms; report both distributions |
| Throughput | 1 GiB each direction, 1 and 10 simultaneous streams, 3 runs | 2-host 1 GbE G4 gate: median >=90% direct comparable baseline; single-host loopback harness (`ADR-15`): median >=15% (`0.15`) direct loopback + 1-GiB mTLS >=80 MiB/s (1-stream) & >=220 MiB/s (10-stream), exact hash |
| Capacity | 100 concurrent forwarding sessions across >=5 identities (default 20 each), 50 configured routes, 20 additional pending attempts | 100 admitted, excess bounded/rejected, no cross-route data; configured limits respected |
| Memory | 5 min idle then 100 sessions sustained 30 min | each service idle working set <100 MiB, gateway active <250 MiB; report managed heap and working set |
| CPU | 5 min idle with management polling disabled | <1% normalized total CPU per process, report sampling method |
| Startup | 10 cold service starts, valid config and interface available | p95 readiness <5s |
| Recovery | Kill process 10 times in isolated lab; disconnect/reconnect network 10 times | recoverable first crash readiness <15s; new SQL connection <=10s after verified approved path restored; no replay |
| Churn | 10,000 sequential/mixed connections incl failures, cancellations and half-close | zero outstanding leases after settle; handle count near baseline (<=10% or 20 handles, whichever greater); no monotonic heap growth |
| Endurance | 72h 20–100 sessions, periodic 1 MiB transfers, probes and config reads, daily network fault | no crashes/unbounded growth; final steady heap <=20% above warmed equivalent workload, no data mismatch, recovery passes |
| Large SQL | 1 GiB bulk copy and streamed result, compare row counts and fixture hashes | exact match; no unbounded buffering |

Record p50/p95/p99 and raw data. Treat failed targets as release blockers until corrected or formally revised by product/security/engineering owners with measured rationale. Do not present unexecuted targets as benchmarks.

## Fault and security suite
- Handshake timeout, invalid lengths, fragmented reads, unsupported version, unauthorized/unknown route equivalence, malformed correlation ID, certificate chain/EKU/expiry/hostname/revocation failure; verify no outbound target connection before authorization.
- DNS mixed allowed/disallowed results and resolution changes, route deletion and grant removal during pending connect and ACK, old/new cert overlap and retirement, per-source and identity quota floods, local non-loopback bind rejection.
- Simultaneous half-close and cancellation, slow reader, target reset, client reset, VPN loss, VM reboot, SQL offline with other route healthy, management host bind failure, logging full, service stop during relay.
- Crash injection after candidate write, audit intent, socket staging, atomic replacement, policy publication and audit outcome; check deterministic authoritative revision, no unauthorized resurrection, no duplicate listeners; rollback failure yields degraded state.
- Browser auth, local groups, CSRF/Origin/Host, named-pipe ACL/remote rejection, stale config revisions, role checks, sensitive data scans, malicious import, untrusted artifact signature.
- SQL transaction interruption: assert no replay by gateway, use test transaction outcomes and driver errors; application may need to reconcile ambiguous commit.

## Release gates
G0 deployment approval record, network path and OS/SQL auth decision (lab can proceed without prod approval). G1 schema/protocol/API contract tests and official OpenSpec validation. G2 P0 two-route integration + service/portable install, security negative tests. G3 UI/diagnostics and fault/SQL matrix. G4 performance/72h endurance + independent domain review, no critical/high defects, signed artifact and SBOM, rollback evidence. G5 only approved P1/P2 features and their scenario evidence; exclude unsupported features from release notes and UI. Release manifest lists exact feature flags, known limitations and evidence paths.
