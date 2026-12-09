# Availability and resource management

## Purpose

Defines the externally observable behavior and acceptance conditions for availability and resource management in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: REL-01 The service

The service SHALL expose independent host readiness, listener state and per-route reachability without conflating idle with disabled. Release tier: P0.

#### Scenario: REL-01-T01 Idle route
- **WHEN** an enabled route has zero sessions
- **THEN** it remains enabled and its reachability is unknown or based on a recent probe

### Requirement: REL-02 Automatic listener recovery and background probes

Automatic listener recovery and background probes SHALL use bounded exponential backoff with jitter. Release tier: P0.

#### Scenario: REL-02-T01 Repeated bind failure
- **WHEN** the address stays unavailable
- **THEN** retry intervals increase to the configured cap without tight loops

### Requirement: REL-03 Per-destination circuit breakers

Per-destination circuit breakers SHALL affect only new admissions, SHALL release half-open trial slots cleanly on local cap rejection or cancellation, and SHALL expose their state. Release tier: P1.

#### Scenario: REL-03-T01 Failing route
- **WHEN** five transient failures occur in the observation window
- **THEN** the route opens its breaker and unrelated routes continue

### Requirement: REL-04 Management-plane faults

Management-plane faults SHALL NOT interrupt an otherwise healthy forwarding plane. Release tier: P0.

#### Scenario: REL-04-T01 UI failure
- **WHEN** management hosting fails to bind
- **THEN** the data plane remains active and management status is degraded

### Requirement: REL-05 Session tracking

Session tracking SHALL reconcile capacity leases and counters exactly once on every terminal path. Release tier: P0.

#### Scenario: REL-05-T01 Cancellation race
- **WHEN** disconnect and timeout happen concurrently
- **THEN** the session is removed once and capacity is fully restored

### Requirement: REL-06 Health checks

Health checks SHALL be bounded, rate-limited, isolated from caller-specific cancellation when coalesced, and restricted to configured routes without misclassifying cancellation as protocol invalidity. Release tier: P0.

#### Scenario: REL-06-T01 Manual probe storm
- **WHEN** multiple requests target the same route
- **THEN** probes are coalesced or throttled and no arbitrary address is contacted

### Requirement: REL-07 The release

The release SHALL pass reproducible latency, throughput, capacity, churn and endurance benchmarks. Release tier: P0.

#### Scenario: REL-07-T01 Reference run
- **WHEN** 100 concurrent sessions run on the documented fixture
- **THEN** the recorded results satisfy the acceptance plan or block release
