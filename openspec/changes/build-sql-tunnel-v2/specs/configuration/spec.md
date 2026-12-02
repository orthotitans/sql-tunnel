# Configuration and route management

## Purpose

Defines the externally observable behavior and acceptance conditions for configuration and route management in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: CFG-01 Configuration

Configuration SHALL be schema-versioned, revisioned, validated and persisted in role-specific secured locations. Release tier: P0.

#### Scenario: CFG-01-T01 Invalid data
- **WHEN** unknown fields or out-of-range ports are supplied
- **THEN** the entire proposed configuration is rejected

### Requirement: CFG-02 Route identifiers and local mappings

Route identifiers and local mappings SHALL be unique under documented normalization rules. Release tier: P0.

#### Scenario: CFG-02-T01 Collision
- **WHEN** two local mappings request the same loopback endpoint
- **THEN** validation fails before changes are committed

### Requirement: CFG-03 Configuration writes

Configuration writes SHALL use optimistic concurrency, durable atomic replacement and deterministic crash recovery. Release tier: P0.

#### Scenario: CFG-03-T01 Stale revision
- **WHEN** two administrators edit the same revision
- **THEN** the second commit receives a conflict

#### Scenario: CFG-03-T02 Power loss
- **WHEN** a crash occurs before the durable commit point
- **THEN** restart restores the last committed revision

### Requirement: CFG-04 The service

The service SHALL stage changes and roll back if required listener or identity activation fails, and live management endpoint reconfigurations SHALL NOT self-cancel the committing management request. Release tier: P0.

#### Scenario: CFG-04-T01 Occupied replacement
- **WHEN** the new listener cannot bind
- **THEN** the previous revision and listeners remain active

#### Scenario: CFG-04-T02 Rollback failure
- **WHEN** the old listener cannot be restored
- **THEN** readiness reports degraded and an operator alert is recorded

### Requirement: CFG-05 Route disable, deletion or access revocation

Route disable, deletion or access revocation SHALL block new admissions and terminate affected active sessions, and CIDR narrowing SHALL evict only invalidated sessions. Release tier: P0.

#### Scenario: CFG-05-T01 Disable race
- **WHEN** a session is connecting while its route is disabled
- **THEN** it cannot enter forwarding under the revoked policy

### Requirement: CFG-06 Ordinary destination edits

Ordinary destination edits SHALL affect only subsequent admissions and SHALL NOT replay or migrate existing streams. Release tier: P0.

#### Scenario: CFG-06-T01 Target edit
- **WHEN** a route is changed to a different approved target
- **THEN** existing connections retain the original target and new connections use the revision

### Requirement: CFG-07 Profile import and export

Profile import and export SHALL omit secrets, reset `localTrustAccepted` on export, validate certificate store/private-key eligibility and endpoint reassignments, and require explicit confirmation before commit. Release tier: P1.

#### Scenario: CFG-07-T01 Untrusted import
- **WHEN** an imported profile contains an unknown gateway or certificate reference or ineligible certificate
- **THEN** the preview reports structured errors, warnings, and conflicts and makes no changes

### Requirement: CFG-08 Authorized administrators

Authorized administrators SHALL support graceful draining separate from immediate security disable. Release tier: P1.

#### Scenario: CFG-08-T01 Drain
- **WHEN** an operator starts a maintenance drain
- **THEN** new admissions fail and existing sessions finish until the configured deadline

### Requirement: CFG-09 Direct file editing

Direct file editing SHALL be supported only while the service is stopped; live writes use the authenticated management path. Release tier: P0.

#### Scenario: CFG-09-T01 External edit
- **WHEN** the file is modified while the service is running
- **THEN** the live revision remains unchanged and an integrity warning is recorded
