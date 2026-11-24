# Logging, monitoring and audit

## Purpose

Defines the externally observable behavior and acceptance conditions for logging, monitoring and audit in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: OBS-01 The service

The service SHALL emit structured lifecycle, connection, authorization and error events with UTC timestamps and correlation identifiers. Release tier: P0.

#### Scenario: OBS-01-T01 Connection failure
- **WHEN** a destination refuses TCP
- **THEN** both client and gateway events can be correlated without recording SQL content

### Requirement: OBS-02 Diagnostic logs

Diagnostic logs SHALL have bounded size and retention with controlled degradation when disk space is exhausted. Release tier: P0.

#### Scenario: OBS-02-T01 Disk full
- **WHEN** diagnostic logging cannot write
- **THEN** forwarding continues and the health state exposes the logging failure

### Requirement: OBS-03 The service

The service SHALL expose bounded counters for active and pending sessions, bytes, failures and connection durations. Release tier: P0.

#### Scenario: OBS-03-T01 Traffic
- **WHEN** one session transfers known byte counts
- **THEN** metrics reflect directional relay bytes without unbounded label cardinality

### Requirement: OBS-04 Startup and fatal failures

Startup and fatal failures SHALL be reported through Windows Event Log when installed and stderr in console mode. Release tier: P0.

#### Scenario: OBS-04-T01 Startup failure
- **WHEN** configuration is invalid
- **THEN** the failure category is available even when the management API never starts

### Requirement: OBS-05 Audit logs

Audit logs SHALL support protected export and explicit retention policy separate from ordinary diagnostic logs. Release tier: P1.

#### Scenario: OBS-05-T01 Audit export
- **WHEN** an authorized administrator requests a bounded time range
- **THEN** records are returned with integrity metadata and the export is audited
