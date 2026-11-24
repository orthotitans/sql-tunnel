# Approved network and transport selection

## Purpose

Defines the externally observable behavior and acceptance conditions for approved network and transport selection in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: NET-01 The deployment

The deployment SHALL record approved ingress, egress, VPN source ranges, VM bind address and destination inventory before production use. Release tier: P0.

#### Scenario: NET-01-T01 Feasibility gate
- **WHEN** only TCP 3389 is reachable
- **THEN** direct TLS release is blocked until an approved path is established

#### Scenario: NET-01-T02 Approved path
- **WHEN** TCP 7443 is approved and reachable from the VPN
- **THEN** the deployment can proceed to transport tests

### Requirement: NET-02 The gateway

The gateway SHALL expose only explicitly configured private interface endpoints and the client SHALL use loopback listeners. Release tier: P0.

#### Scenario: NET-02-T01 Unsafe binding
- **WHEN** an administrator proposes a wildcard or non-loopback client bind
- **THEN** validation rejects it

#### Scenario: NET-02-T02 Occupied port
- **WHEN** RDP or another process owns the selected port
- **THEN** the existing service is untouched and a bind error is reported

### Requirement: NET-03 The transport selection

The transport selection SHALL be explicit for every gateway profile and SHALL NOT silently fall back to another transport. Release tier: P0.

#### Scenario: NET-03-T01 Unavailable TLS
- **WHEN** the configured endpoint is inaccessible
- **THEN** the connection fails with transport diagnostics rather than trying other ports

### Requirement: NET-04 The client

The client SHALL support multiple independently configured gateway profiles. Release tier: P1.

#### Scenario: NET-04-T01 Two gateways
- **WHEN** one gateway becomes unavailable
- **THEN** routes assigned to the other gateway remain usable

### Requirement: NET-05 An approved WSS endpoint

An approved WSS endpoint SHALL provide the same route authorization and byte relay semantics as TCP TLS. Release tier: P1.

#### Scenario: NET-05-T01 WSS relay
- **WHEN** an authorized client connects to an approved endpoint
- **THEN** binary SQL traffic is delivered without alteration

#### Scenario: NET-05-T02 Unsupported endpoint
- **WHEN** the proxy cannot preserve required client authentication
- **THEN** the transport is not enabled

### Requirement: NET-06 RDP transport

RDP transport SHALL remain disabled unless supported integration, session identity binding and organizational approval are recorded. Release tier: P2.

#### Scenario: NET-06-T01 RDP only
- **WHEN** port 3389 is the only approved route and no approved virtual channel exists
- **THEN** deployment is blocked rather than sharing the RDP port

#### Scenario: NET-06-T02 Session ends
- **WHEN** an approved RDP implementation loses its session
- **THEN** all associated tunnels close and no alternate transport starts

### Requirement: NET-07 Network changes

Network changes SHALL update availability indicators and restore affected listeners when their configured interface returns. Release tier: P1.

#### Scenario: NET-07-T01 VPN changes
- **WHEN** the configured interface disappears then returns
- **THEN** new connections succeed after recovery and stale sessions are not resumed

### Requirement: NET-08 The service

The service SHALL support explicitly configured IPv4 and IPv6 addresses without broadening access policies. Release tier: P1.

#### Scenario: NET-08-T01 IPv6 target
- **WHEN** an approved IPv6 address resolves inside its approved range
- **THEN** the connection uses that address

#### Scenario: NET-08-T02 Unexpected family
- **WHEN** DNS returns an address outside approved ranges
- **THEN** the route fails closed
