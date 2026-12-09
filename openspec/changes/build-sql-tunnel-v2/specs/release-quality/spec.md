# Verification and release engineering

## Purpose

Defines the externally observable behavior and acceptance conditions for verification and release engineering in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: QA-01 Every requirement

Every requirement SHALL map to named automated or manual tests and release evidence; conditional requirements require documented disposition. Release tier: P0.

#### Scenario: QA-01-T01 Release review
- **WHEN** a required test is missing or fails
- **THEN** release is blocked rather than marked complete

### Requirement: QA-02 CI

CI SHALL enforce formatting checks, build pinned dependencies, execute unit/integration/isolated-E2E/Windows tests on Windows runners (explicitly scoping `CleanLoopbackTls` tests on MITM-inspected hosts), and verify release packaging cleanly. Release tier: P0.

#### Scenario: QA-02-T01 Non-Windows CI
- **WHEN** portable tests pass but Windows tests have not run
- **THEN** Windows release qualification remains incomplete

### Requirement: QA-03 Artifacts

Artifacts SHALL be reproducible from a tagged source revision, include dependency inventory, omit CLI plaintext signing passwords, list accurate excluded P2 capabilities, and be signed for production distribution. Release tier: P0.

#### Scenario: QA-03-T01 Unsigned build
- **WHEN** a release candidate has no approved signature
- **THEN** production deployment is blocked

### Requirement: QA-04 The release

The release SHALL undergo independent security, networking, SQL, reliability and operations review with critical and high defects closed. Release tier: P0.

#### Scenario: QA-04-T01 Open high defect
- **WHEN** the independent review finds a route authorization bypass
- **THEN** release is blocked

### Requirement: QA-05 The deployment

The deployment SHALL verify installation, upgrade, rollback, configuration migration and uninstall on the qualified OS matrix. Release tier: P0.

#### Scenario: QA-05-T01 Upgrade failure
- **WHEN** the new service fails its readiness check
- **THEN** rollback is tested with preserved settings and prior service behavior

### Requirement: QA-06 The release

The release SHALL use non-production fixtures and fault injection for destructive and failure-mode tests. Release tier: P0.

#### Scenario: QA-06-T01 Fault suite
- **WHEN** tests disconnect a network adapter and kill a service
- **THEN** only isolated test infrastructure is affected
