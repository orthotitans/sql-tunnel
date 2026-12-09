# Identity, trust and authorization

## Purpose

Defines the externally observable behavior and acceptance conditions for identity, trust and authorization in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: SEC-01 Every remote tunnel

Every remote tunnel SHALL use TLS 1.2 or 1.3 and mutual certificate authentication with strict hostname, forwarded chain intermediates, EKU, validity, continuous active session revalidation, and configured revocation checks isolated appropriately for service context. Release tier: P0.

#### Scenario: SEC-01-T01 Invalid identity
- **WHEN** an expired, untrusted or hostname-mismatched certificate is presented
- **THEN** no route connection is made

#### Scenario: SEC-01-T02 Unavailable revocation
- **WHEN** required revocation status cannot be established
- **THEN** authentication fails closed

### Requirement: SEC-02 The gateway

The gateway SHALL map validated client certificate fingerprints to registered identities with explicit per-route grants. Release tier: P0.

#### Scenario: SEC-02-T01 Unknown route
- **WHEN** an authenticated identity asks for a missing or unauthorized route
- **THEN** the same generic denial is returned and no DNS lookup is attempted

### Requirement: SEC-03 Private keys

Private keys SHALL remain in approved Windows certificate stores with restricted key ACLs and never appear in configuration or logs. Release tier: P0.

#### Scenario: SEC-03-T01 Export
- **WHEN** an operator exports diagnostics or profiles
- **THEN** no private key, password or token is included

### Requirement: SEC-04 Enrollment

Enrollment SHALL use an administrator-approved trust anchor and out-of-band identity registration, never trust-on-first-use. Release tier: P0.

#### Scenario: SEC-04-T01 Enrollment
- **WHEN** an unknown gateway is contacted
- **THEN** the client cannot self-approve its presented certificate

### Requirement: SEC-05 Certificate rotation

Certificate rotation SHALL support overlapping valid certificate references and removal of old credentials without dropping unaffected sessions. Release tier: P0.

#### Scenario: SEC-05-T01 Rotation
- **WHEN** old and new client certificates are registered
- **THEN** both can authenticate during overlap

#### Scenario: SEC-05-T02 Retire
- **WHEN** the old fingerprint is removed
- **THEN** its active and pending sessions are revoked while new-certificate sessions continue

### Requirement: SEC-06 The gateway

The gateway SHALL authorize configured targets only, resolve through approved DNS, validate every returned address against route CIDRs and connect to a vetted literal address. Release tier: P0.

#### Scenario: SEC-06-T01 DNS rebinding
- **WHEN** resolution includes an unapproved address
- **THEN** no outbound connection is attempted

#### Scenario: SEC-06-T02 Arbitrary target
- **WHEN** a peer supplies a host or port outside the protocol
- **THEN** the request is rejected

### Requirement: SEC-07 Gateway limits

Gateway limits SHALL bound pending handshakes, active sessions, per-identity sessions and admission rate before expensive work can exhaust resources. Release tier: P0.

#### Scenario: SEC-07-T01 Handshake flood
- **WHEN** pending limit is reached
- **THEN** new attempts are rejected or closed without unbounded allocation

### Requirement: SEC-08 The local listener trust boundary

The local listener trust boundary SHALL be documented and require an approved dedicated workstation or explicitly accepted shared-host risk. Release tier: P0.

#### Scenario: SEC-08-T01 Shared machine
- **WHEN** another local process accesses an enabled loopback port
- **THEN** the design does not claim OS-user isolation and deployment is not approved without risk acceptance

### Requirement: SEC-09 Management

Management SHALL require authenticated local Windows administrators or operators with per-actor write rate limiting (`10/min` per `ActorSid`); operators have read and approved diagnostic access only. Release tier: P0.

#### Scenario: SEC-09-T01 Unauthorized management
- **WHEN** a nonmember or cross-origin request attempts mutation
- **THEN** no state changes occur

### Requirement: SEC-10 Security-sensitive actions

Security-sensitive actions SHALL create durable sanitized audit records with actor, action, outcome and correlation ID. Release tier: P0.

#### Scenario: SEC-10-T01 Audit unavailable
- **WHEN** an administrative mutation cannot be durably audited
- **THEN** ordinary mutations are rejected before commit when audit intent cannot be written; protective revocations fail closed and existing unaffected forwarding continues

### Requirement: SEC-11 The service

The service SHALL warn of certificate expiry at 30, 14 and 7 days without exposing key material. Release tier: P1.

#### Scenario: SEC-11-T01 Expiry
- **WHEN** an active certificate has 14 days remaining
- **THEN** one deduplicated warning is emitted for that threshold

### Requirement: SEC-12 Administrators

Administrators SHALL configure per-route quotas within global capacity and explicitly protect production route mutations. Release tier: P1.

#### Scenario: SEC-12-T01 Production edit
- **WHEN** an admin changes a protected route
- **THEN** an explicit confirmation is required and the event is audited

### Requirement: SEC-13 The system

The system SHALL never capture SQL credentials, SQL payloads or decrypted query content in logs, metrics or diagnostics. Release tier: P0.

#### Scenario: SEC-13-T01 Sensitive transfer
- **WHEN** a SQL login and query traverse the tunnel
- **THEN** exported logs contain only approved metadata
