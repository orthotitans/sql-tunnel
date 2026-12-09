# Local management API and UI

## Purpose

Defines the externally observable behavior and acceptance conditions for local management api and ui in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: MGT-01 The management interface

The management interface SHALL use local authenticated access only and provide a protected CLI path (including bounded pipe binary support/audit exports) when the HTTP web host is unavailable. Release tier: P0.

#### Scenario: MGT-01-T01 Browser auth fails
- **WHEN** Negotiate is unavailable
- **THEN** the UI is disabled or denies access and authorized CLI access remains available

### Requirement: MGT-02 All configuration mutations

All configuration mutations SHALL require an expected revision and return stable problem details on rejection. Release tier: P0.

#### Scenario: MGT-02-T01 Stale edit
- **WHEN** the caller supplies a previous ETag
- **THEN** HTTP 412 is returned and the UI preserves unsaved edits

### Requirement: MGT-03 The API

The API SHALL provide role-specific status, configuration, routes or mappings, sessions, certificates, diagnostics and paginated logs. Release tier: P0.

#### Scenario: MGT-03-T01 Operator read
- **WHEN** an authorized operator requests sessions
- **THEN** bounded metadata is returned without secrets

### Requirement: MGT-04 Administrators

Administrators SHALL terminate individual sessions through authenticated management controls. Release tier: P0.

#### Scenario: MGT-04-T01 Terminate
- **WHEN** an active session is selected
- **THEN** it closes without affecting other sessions and the action is audited

### Requirement: MGT-05 The interface

The interface SHALL provide staged connection diagnostics showing local listener, gateway, TLS, authorization, DNS and destination TCP outcomes. Release tier: P0.

#### Scenario: MGT-05-T01 Destination failure
- **WHEN** the gateway is reachable but SQL TCP times out
- **THEN** the UI marks TCP failed and SQL login not tested

### Requirement: MGT-06 The first-run wizard

The first-run wizard SHALL validate setup prerequisites, configure approved identities and routes, and present an explicit commit preview. Release tier: P0.

#### Scenario: MGT-06-T01 Cancel wizard
- **WHEN** the user cancels before commit
- **THEN** no live configuration or trust change is made

### Requirement: MGT-07 The workstation UI

The workstation UI SHALL show local endpoints, per-mapping enablement, start/stop controls and bracket-safe copyable SSMS addresses (including `tcp:[::1],<port>` for IPv6 loopback). Release tier: P0.

#### Scenario: MGT-07-T01 Copy
- **WHEN** an enabled mapping uses local port 14331
- **THEN** the clipboard contains tcp:127.0.0.1,14331 (or `tcp:[::1],14331` when bound to `::1`)

### Requirement: MGT-08 The UI

The UI SHALL handle loading, empty, stale, offline, permission, validation and conflict states without resetting unsaved Setup Wizard edits across periodic polling and SHALL satisfy WCAG 2.2 Level AA focus, target-size, and form-error association (`aria-invalid`/`aria-describedby`) requirements. Release tier: P0.

#### Scenario: MGT-08-T01 Offline
- **WHEN** the API becomes unreachable
- **THEN** last data is labeled stale with timestamp and no false healthy indicator is shown

### Requirement: MGT-09 The interface

The interface SHALL provide environment grouping, theme preferences and optional SSMS launching without embedded credentials. Release tier: P1.

#### Scenario: MGT-09-T01 Launch
- **WHEN** SSMS is installed and the user requests launch
- **THEN** the approved local endpoint is passed without secrets

### Requirement: MGT-10 The workstation

The workstation SHALL offer an optional tray utility with status, open UI, and authorized mapping controls. Release tier: P1.

#### Scenario: MGT-10-T01 Tray exits
- **WHEN** the tray process closes
- **THEN** the background service and active tunnels remain unaffected

### Requirement: MGT-11 Diagnostics

Diagnostics SHALL be exportable in a sanitized, size-bounded report. Release tier: P1.

#### Scenario: MGT-11-T01 Export
- **WHEN** an operator exports a support bundle
- **THEN** only approved operational metadata and configuration summaries are included

### Requirement: MGT-12 The interface

The interface SHALL enforce API-side permissions and prevent cross-origin, CSRF and DNS rebinding attacks. Release tier: P0.

#### Scenario: MGT-12-T01 Malicious site
- **WHEN** a foreign origin posts to localhost
- **THEN** the request is rejected before any mutation
