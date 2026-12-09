# Windows hosting and lifecycle

## Purpose

Defines the externally observable behavior and acceptance conditions for windows hosting and lifecycle in the SQL Tunnel Gateway solution.

## ADDED Requirements

### Requirement: WIN-01 Gateway and client

Gateway and client SHALL run using the same engine in Windows service and explicit console modes. Release tier: P0.

#### Scenario: WIN-01-T01 Console
- **WHEN** an operator runs --console
- **THEN** the engine starts and Ctrl+C initiates orderly shutdown

#### Scenario: WIN-01-T02 Service
- **WHEN** SCM starts the installed service
- **THEN** the service reports actual startup status

### Requirement: WIN-02 Installation

Installation SHALL be idempotent and validate elevation, OS support, identity, directory ACLs, certificate access against the canonical schema `store` property (`LocalMachine` or `CurrentUser`), and port availability. Release tier: P0.

#### Scenario: WIN-02-T01 Reinstall
- **WHEN** the same version is installed again
- **THEN** no duplicate service or firewall rule is created

#### Scenario: WIN-02-T02 Missing privilege
- **WHEN** an unelevated user installs a service
- **THEN** installation fails without partial changes

### Requirement: WIN-03 Service startup

Service startup SHALL distinguish invalid global configuration from individual listener degradation. Release tier: P0.

#### Scenario: WIN-03-T01 Invalid schema
- **WHEN** the settings file is malformed
- **THEN** the service reports failure and never listens

#### Scenario: WIN-03-T02 One local port occupied
- **WHEN** one of two enabled client listeners cannot bind
- **THEN** the other serves traffic and readiness is degraded

### Requirement: WIN-04 The service

The service SHALL support automatic or delayed automatic startup and SCM recovery after unexpected process failure. Release tier: P0.

#### Scenario: WIN-04-T01 Reboot
- **WHEN** the host restarts
- **THEN** the service starts without an interactive login

#### Scenario: WIN-04-T02 Crash
- **WHEN** the service exits unexpectedly
- **THEN** SCM recovery follows the configured bounded schedule

### Requirement: WIN-05 Shutdown

Shutdown SHALL stop admissions, cancel pending operations, allow a bounded drain and dispose every session. Release tier: P0.

#### Scenario: WIN-05-T01 Stop during query
- **WHEN** SCM requests stop
- **THEN** no new sessions are accepted and remaining sessions close within the stop budget

### Requirement: WIN-06 A portable client

A portable client SHALL run without installation or administrator privileges when policy and certificate access permit. Release tier: P0.

#### Scenario: WIN-06-T01 Portable mode
- **WHEN** a standard user has an approved per-user certificate and config
- **THEN** loopback mappings start without changing SCM or firewall

### Requirement: WIN-07 The installer

The installer SHALL support repair, signed offline upgrade gated by persisted `features.offlineUpgrade` policy, non-destructive staged binary swap, and explicit rollback while preserving settings and access controls. Release tier: P1.

#### Scenario: WIN-07-T01 Failed upgrade
- **WHEN** the new version fails readiness
- **THEN** the previous compatible binaries and configuration are restored

#### Scenario: WIN-07-T02 Uninstall
- **WHEN** an administrator removes the service
- **THEN** only owned registrations are removed and data is retained unless explicitly purged

### Requirement: WIN-08 The CLI

The CLI SHALL provide install, uninstall, status, validate-config, console and local administration commands with documented exit codes. Release tier: P0.

#### Scenario: WIN-08-T01 Status
- **WHEN** the service is stopped
- **THEN** the command reports stopped and returns the documented nonzero code

#### Scenario: WIN-08-T02 Validation
- **WHEN** configuration is invalid
- **THEN** no configuration is changed and actionable errors are returned
