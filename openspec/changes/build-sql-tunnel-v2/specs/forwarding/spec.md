# Data-plane and protocol behavior

## Purpose

Defines the externally observable behavior and acceptance conditions for data-plane and protocol behavior in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: FWD-01 Each local TCP connection

Each local TCP connection SHALL map to exactly one independently authenticated upstream transport and one destination TCP connection. Release tier: P0.

#### Scenario: FWD-01-T01 Concurrent routes
- **WHEN** two SQL sessions use different local mappings
- **THEN** each reaches only its intended destination

### Requirement: FWD-02 The gateway

The gateway SHALL validate a bounded versioned route request before target connection and acknowledge success only after target TCP connection. Release tier: P0.

#### Scenario: FWD-02-T01 Fragmentation
- **WHEN** the request arrives one byte at a time
- **THEN** it is parsed within the deadline

#### Scenario: FWD-02-T02 Invalid request
- **WHEN** the version or length is unsupported
- **THEN** the gateway closes without target access

### Requirement: FWD-03 The relay

The relay SHALL preserve the exact ordered byte sequence in both directions and apply bounded backpressure. Release tier: P0.

#### Scenario: FWD-03-T01 Slow receiver
- **WHEN** a destination consumes bytes slowly
- **THEN** memory stays within configured limits and ordered data is preserved

### Requirement: FWD-04 EOF, half-close, cancellation and fatal IO

EOF, half-close, cancellation and fatal IO SHALL follow the documented bounded shutdown contract. Release tier: P0.

#### Scenario: FWD-04-T01 Half-close
- **WHEN** one side finishes sending while the opposite side still responds
- **THEN** the reverse stream may drain until its deadline

#### Scenario: FWD-04-T02 Fatal error
- **WHEN** one pump fails
- **THEN** both endpoints and all capacity leases are released

### Requirement: FWD-05 The gateway

The gateway SHALL enforce separate admission, handshake and connect deadlines with an absolute request budget. Release tier: P0.

#### Scenario: FWD-05-T01 Stalled peer
- **WHEN** a client completes only part of a request
- **THEN** the connection is closed within the bounded deadline

### Requirement: FWD-06 A failed or interrupted SQL connection

A failed or interrupted SQL connection SHALL never be replayed, migrated or transparently resumed by the gateway. Release tier: P0.

#### Scenario: FWD-06-T01 Interrupted transaction
- **WHEN** the VPN disconnects during a write
- **THEN** the SQL client receives a transport failure and no payload is retried

### Requirement: FWD-07 New connections

New connections SHALL recover after a transient network failure without restarting the application when listeners remain valid. Release tier: P0.

#### Scenario: FWD-07-T01 VPN restore
- **WHEN** the VPN returns after a loss
- **THEN** subsequent local connections can reach their configured route

### Requirement: FWD-08 Protocol negotiation

Protocol negotiation SHALL reject unsupported versions and return stable sanitized errors where a valid peer can receive them. Release tier: P0.

#### Scenario: FWD-08-T01 Version mismatch
- **WHEN** a newer incompatible client contacts the server
- **THEN** the connection fails without route access

### Requirement: FWD-09 TCP keepalive

TCP keepalive SHALL be configurable and no default application-level idle SQL timeout SHALL be imposed. Release tier: P0.

#### Scenario: FWD-09-T01 Idle pooled session
- **WHEN** a valid connection remains idle for 60 minutes
- **THEN** the gateway does not close it solely due to idleness

### Requirement: FWD-10 Explicitly approved secondary gateways

Explicitly approved secondary gateways MAY be selected only for new connections according to configured policy; the implementation SHALL never migrate existing streams. Release tier: P2.

#### Scenario: FWD-10-T01 Primary failure
- **WHEN** the configured primary is down before any SQL bytes are sent
- **THEN** an enabled secondary is used only if independently authorized
