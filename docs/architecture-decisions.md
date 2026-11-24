# Architecture decision records

| ADR | Decision | Rationale / alternative rejected |
|---|---|---|
| ADR-01 | Separate Gateway and Client executables; Core and Transport libraries; shared UI | Small utility, not ten assemblies or microservices; module boundaries remain testable |
| ADR-02 | Direct TLS with mTLS, fixed route registry | Approved network path and explicit identity; no unrestricted TCP proxy |
| ADR-03 | One tunnel per SQL socket | Independent flow control and failure; no multiplexing/compression |
| ADR-04 | Local management with Negotiate, protected pipe fallback | OS-based authorization; no anonymous mode, no external identity server |
| ADR-05 | JSON + atomic replace, revision, journal | No database dependency; defined crash recovery and rollback |
| ADR-06 | SQL bytes opaque | Keep original driver, authentication and TLS; no query parsing or retry |
| ADR-07 | Explicit transport selection | No automatic switch to unapproved endpoint; optional WSS and RDP separately qualified |
| ADR-08 | Dedicated workstation trust assumption | Loopback is not user isolation; risk acceptance necessary on shared hosts |
| ADR-09 | Fixed SQL TCP ports | No UDP discovery; AG redirects conditional |
| ADR-10 | Single integration owner, early merges | Prevent shared-contract conflicts from concurrent agents |
| ADR-11 | Self-contained .NET 10, React built into hosts | No Node/IIS runtime; actual OS support qualified before release |
| ADR-12 | Configuration writes serialize, security edits revoke immediately | Race-free route admission; no implicit drain for revocations |
| ADR-13 | Reconcile OpenAPI v1 DTOs, single gateway listener, pipe deadlines, CLI export/exit codes, and ErrorCode enum | Preserve `additionalProperties: false` with optional P0/P1 UI/CLI fields on `RouteSummary`/`CertificateSummary`; canonicalize single `listener` in P0/P1 (multi-interface deferred to schema v2); unify pipe deadlines (10s read / 30s mutation & probe); map `admin logs export` to `listLogs` paging and add exit code 1; add `ErrorCode` enum and `Config` `discriminator` for deterministic codegen |

## ADR-13 details (Contract & Spec Reconciliation)
- **`RouteSummary` & `CertificateSummary` (`contracts/openapi.json`)**: Align `RouteSummary.label` `maxLength` to `120` (matching `client.schema.json` and `gateway.schema.json`). Add optional fields on `RouteSummary` (`draining`, `drainUntil`, `reachabilitySource`, `profileId`, `routeId`, `protected`, `quota`, `sqlExpectedServerName`) and `CertificateSummary` (`eku`, `san`, `configured`) without relaxing `additionalProperties: false` or existing required sets.
- **Reachability `"stale"` state (`openspec/changes/build-sql-tunnel-v2/design.md`)**: Align state list (`unknown`, `reachable`, `unavailable`, `denied`, `stale`, `circuit-open`) with `contracts/openapi.json` and `docs/ui-specification.md`.
- **Canonical single gateway `listener` (`gateway.schema.json`, `gateway.example.json`, `design.md`)**: Schema v1 (`P0`/`P1`) standardizes on a single `listener` object on `GatewayConfig`. Multi-interface gateway listener arrays are deferred and require an explicit schema v2 ADR and contract update before implementation.
- **Named-pipe command deadlines (`design.md`, `contracts/management-semantics.md`)**: Unify pipe command deadlines with HTTP management semantics: `10s` read timeout and `30s` bounded mutation & probe deadline.
- **CLI exit code `1` and `admin logs export` mapping (`contracts/error-catalog.md`, `contracts/management-semantics.md`)**: Document exit code `1` as general/unexpected error alongside `0, 2..8`. CLI `admin logs export` executes paged `listLogs` queries over the local pipe and writes sanitized logs under caller identity, whereas `exportSupport` (`POST /support/export`) and `exportAudit` (`POST /audit/export`) serve P1 ZIP archives.
- **OpenAPI 3.1.0 codegen typing (`contracts/openapi.json`)**: Add `discriminator: { propertyName: "role", mapping: { gateway: "#/components/schemas/GatewayConfig", client: "#/components/schemas/ClientConfig" } }` to `Config.oneOf` and introduce `components.schemas.ErrorCode` enumerating the 27 stable codes from `contracts/error-catalog.md`, referenced by `Problem.code`, `RouteSummary.lastErrorCode`, `LogEvent.errorCode`, and `Diagnostic.stages[].code`.
