# Proposal: SQL Tunnel Gateway v2

## Why
Restore authorized private SQL Server access through a Windows VM, with predictable operations and a lightweight developer experience.

## What Changes
Create the entire application from an empty repository. Deliver direct mutual TLS forwarding, secured local management, Windows service/console operation, SQL compatibility, diagnostics, and qualified deployment. P1 adds optional productivity and alternate approved transport features; P2 is conditional on feasibility evidence.

## Capabilities

### New Capabilities
- `network`: Approved network and transport selection
- `hosting`: Windows hosting and lifecycle
- `configuration`: Configuration and route management
- `identity-security`: Identity, trust and authorization
- `forwarding`: Data-plane and protocol behavior
- `sql-compatibility`: SQL Server compatibility
- `reliability`: Availability and resource management
- `management`: Local management API and UI
- `observability`: Logging, monitoring and audit
- `release-quality`: Verification and release engineering

### Modified Capabilities
None.

## Impact
Two independently deployable Windows hosts, one shared React UI, a versioned protocol, local configuration and Windows certificate storage. No existing code or data migration assumed. Deployment requires approved connectivity, PKI, and SQL authentication qualification. Roll back via documented package restoration, not a fallback to unauthorized network paths.
