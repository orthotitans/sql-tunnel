# SqlTunnel.Performance.Tests (`REL-07`, `FWD-06`)

Automated performance, capacity, churn, memory-bound, startup, and endurance verification suite for SQL Tunnel Gateway v2 over real encrypted `SslStream` mutual TLS (`TLS 1.2/1.3`, ALPN `sqltunnel/1`, `FakePkiFixture` custom root trust, and `StrictCertificateValidator`).

## Covered Gates

- **Cold Start & Idle Working Set (`ThroughputMemoryTests`)**: Runs 10 cold harness starts with real `SslStream` mTLS readiness probes (`p95 < 5s`) and measures settled idle process working set (`< 100 MiB`).
- **Latency Delta (`LatencyBenchmarkTests`)**: Compares p50/p95/p99 RTT across 600 interleaved 64-byte round-trip exchanges (after 60 warmup exchanges) through `ClientForwardingEngine` -> encrypted `SslStream` mTLS -> `GatewayForwardingEngine` vs direct loopback TCP, asserting `p95 delta < 5 ms`.
- **Direct vs Encrypted mTLS Throughput & Bounded Memory (`ThroughputMemoryTests`)**: Measures direct comparable baseline vs encrypted `SslStream` mTLS tunneled throughput across 3 runs for both `1` stream and `10` simultaneous streams (reporting median throughput, exact ratio, SHA-256 integrity, GC allocation delta, working set `< 250 MiB`, and bounded heap growth). Supports `SQLTUNNEL_FULL_1GIB=1` for full 1 GiB CI runs and uses fast multi-MiB runs by default.
- **100 Concurrent Active Sessions across 50 Routes (`CapacityTests`)**: Establishes 100 simultaneous encrypted mTLS sessions across 5 identities (`20` each) and 50 configured routes (`MaxSessions = 100`), exchanges distinct route-tagged payloads with zero cross-route leakage, verifies 20 additional pending/excess attempts and the 101st STG1 `3/6` (`BUSY`) rejection, and verifies `ActiveSessions == 0` and zero retained tasks after close.
- **Mixed-Failure Connection Churn & Non-Replay (`ChurnLeakTests`)**: Runs mixed healthy half-close, abrupt mid-stream TCP RST, immediate disconnect, and denied-route STG1 cycles across 6 concurrent workers (`SQLTUNNEL_FULL_CHURN=1` for 10,000 cycles; 480 cycles default), asserting 0 unexpected errors, `<= max(10%, 20)` handle delta, `ActiveSessions == 0`, zero retained gateway/echo tasks, and explicit `FWD-06` interruption non-replay over mTLS.
- **Parameterized Endurance Soak (`EnduranceSoakTests`)**: Runs 20 concurrent workers with periodic probes, config reads, and a bounded O(1) `120`-sample ring buffer (5-second lab default; set `SQLTUNNEL_SOAK_HOURS=72` for staging), asserting `0` errors, zero retained tasks, and final steady heap `<= 20%` above the warmed equivalent workload.

## Running

Standard lab verification:

```powershell
dotnet test tests/SqlTunnel.Performance.Tests --no-build
```

Full 1 GiB throughput & SQL streaming CI runs:

```powershell
$env:SQLTUNNEL_FULL_1GIB = "1"
dotnet test tests/SqlTunnel.Performance.Tests --no-build --filter "FullyQualifiedName~ThroughputComparison"
dotnet test tests/SqlTunnel.Sql.Tests --no-build --filter "FullyQualifiedName~Fwd06"
```

72-hour CI/staging endurance soak (`REL-07`):

```powershell
$env:SQLTUNNEL_SOAK_HOURS = "72"
dotnet test tests/SqlTunnel.Performance.Tests --no-build --filter "FullyQualifiedName~EnduranceSoakTests"
```

Structured JSON metrics are emitted to xUnit test output (`[PERF_JSON:...]`) and written to `artifacts/perf-results.json` when writable.
