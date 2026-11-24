# SQL Server compatibility

## Purpose

Defines the externally observable behavior and acceptance conditions for sql server compatibility in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: SQL-01 The release

The release SHALL qualify fixed TCP ports for SQL Server default and named instances without SQL Browser discovery. Release tier: P0.

#### Scenario: SQL-01-T01 Named instance
- **WHEN** its fixed TCP port is configured
- **THEN** SSMS connects using the mapped local address

### Requirement: SQL-02 The product

The product SHALL preserve SQL end-to-end encryption and document supported server identity overrides without disabling validation. Release tier: P0.

#### Scenario: SQL-02-T01 Certificate mismatch
- **WHEN** SQL server identity differs from localhost
- **THEN** the client uses the supported expected server name and validates its trust chain

### Requirement: SQL-03 SQL authentication

SQL authentication SHALL be qualified and Windows integrated authentication SHALL be independently qualified before being advertised or used in deployments requiring it. Release tier: P0.

#### Scenario: SQL-03-T01 Windows required
- **WHEN** Kerberos validation fails on the target environment
- **THEN** the deployment is blocked until an approved supported configuration passes

#### Scenario: SQL-03-T02 SQL auth
- **WHEN** valid SQL credentials are supplied in SSMS
- **THEN** login succeeds without the gateway inspecting credentials

### Requirement: SQL-04 The release

The release SHALL test pooled connections, large results, bulk copy, transactions and simultaneous query traffic. Release tier: P0.

#### Scenario: SQL-04-T01 Bulk copy
- **WHEN** a 1 GiB fixture is transferred
- **THEN** row counts and hashes match the direct baseline

### Requirement: SQL-05 The client

The client SHALL generate sanitized copyable SQL connection information with explicit encryption and expected SQL identity where supported. Release tier: P1.

#### Scenario: SQL-05-T01 Copy connection
- **WHEN** the user selects an ADO.NET connection string
- **THEN** the generated text contains no username or password and does not disable certificate validation

### Requirement: SQL-06 MARS

MARS SHALL be qualified against supported drivers before it is advertised. Release tier: P1.

#### Scenario: SQL-06-T01 Multiple results
- **WHEN** two readers share a MARS-enabled connection
- **THEN** results match the direct connection baseline

### Requirement: SQL-07 Availability-group listener redirection and multi-subnet failover

Availability-group listener redirection and multi-subnet failover SHALL remain unsupported until topology-specific qualification succeeds. Release tier: P2.

#### Scenario: SQL-07-T01 Read-only routing
- **WHEN** a SQL server redirects to an unmapped host
- **THEN** the product does not claim transparent compatibility and reports the limitation
