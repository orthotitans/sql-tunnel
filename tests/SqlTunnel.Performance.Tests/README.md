# SqlTunnel.Performance.Tests (`REL-07`, `FWD-06`)

Automated performance, capacity, churn, memory-bound, and endurance verification suite for SQL Tunnel Gateway v2.

## Covered Gates

- **Latency Delta (`LatencyBenchmarkTests`)**: Compares p50/p95/p99 RTT across 600 interleaved 64-byte round-trip exchanges (after 60 warmup exchanges) through `ClientForwardingEngine` + `BoundedDuplexRelay` + `GatewayForwardingEngine` vs direct loopback TCP, asserting `p95 delta < 5 ms`.
- **Throughput & Bounded Memory (`ThroughputMemoryTests`)**: Streams 128 MiB continuously through the 32 KiB `ArrayPool` relay, verifying SHA-256 byte integrity, throughput (MB/s and MiB/s), GC allocation delta, active working set (`< 250 MiB`), and non-linear managed heap growth.
- **100 Concurrent Active Sessions (`CapacityTests`)**: Establishes 100 simultaneous sessions across 5 identities (`MaxSessions = 100`, `MaxPerIdentity = 20`), exchanges verified payloads across all 100 concurrently, asserts the 101st session is deterministically rejected with STG1 `3/6` (`BUSY`), and verifies `ActiveSessions == 0` after close.
- **Connection Churn & Non-Replay (`ChurnLeakTests`)**: Runs 360 rapid connect -> transfer -> half-close -> verify cycles across 6 concurrent workers with 0 failed leases, stable post-GC managed heap, `ActiveSessions == 0`, and explicit `FWD-06` interruption non-replay verification.
- **Parameterized Endurance Soak (`EnduranceSoakTests`)**: Runs a 5-second multi-session lab soak by default with 500 ms telemetry sampling, or the full staging/CI endurance gate when `SQLTUNNEL_SOAK_HOURS` is configured.

## Running

Standard lab verification:

```powershell
dotnet test tests/SqlTunnel.Performance.Tests --no-build
```

72-hour CI/staging endurance soak (`REL-07`):

```powershell
$env:SQLTUNNEL_SOAK_HOURS = "72"
dotnet test tests/SqlTunnel.Performance.Tests --no-build --filter "FullyQualifiedName~EnduranceSoakTests"
```

Structured JSON metrics are emitted to xUnit test output (`[PERF_JSON:...]`) and written to `artifacts/perf-results.json` when writable.
