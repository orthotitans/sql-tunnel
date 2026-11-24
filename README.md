# SQL Tunnel Gateway v2 — complete greenfield specification

Status: design baseline for implementation; no application code, infrastructure approvals, or runtime test results are included. This package replaces the earlier specification in its entirety. Do not merge it into the old change folder.

## Start here
1. Read `AGENTS.md`, `docs/BRD.md`, `docs/network-feasibility.md`, and the change proposal.
2. Read `openspec/changes/build-sql-tunnel-v2/design.md`, the ten capability specs and `contracts/` before scaffolding.
3. Use `tasks.md` and `docs/implementation-plan.md` to execute P0, then approved P1 and conditional P2 scope. No P2 transport may be enabled without separate approval and qualification.
4. Validate the change with the official OpenSpec CLI (`openspec validate build-sql-tunnel-v2 --strict`) from the repository root. Then use the supported OpenSpec apply workflow or give the package to an implementation agent directly. No existing OpenSpec state is required; archive only after implementation and evidence.

## Navigation
- `docs/BRD.md`: business goals, actors, scope and decision gates.
- `docs/network-feasibility.md`: deployment approval record and options.
- `docs/threat-model.md`: trust boundaries, mitigations and residual risk.
- `docs/ui-specification.md`: screens, roles, flows, UX states.
- `docs/operations.md`: certificate, install, update, rollback and recovery runbooks.
- `docs/compatibility-matrix.md`: target and conditional SQL/Windows qualification.
- `docs/acceptance.md`: test environments, workloads and release gates.
- `docs/traceability.csv`: requirement-to-scenario test IDs; all initially NOT RUN.
- `docs/implementation-plan.md`: dependencies, sizing, ownership and work packages.
- `docs/architecture-decisions.md`: decisions and rejected alternatives.
- `docs/transport-extensions.md`: optional WSS, secondary gateway and gated RDP.
- `contracts/`: wire protocol, error catalog, API, JSON schemas and cross-field configuration semantics.
- `config/`: valid illustrative configurations; example names, CIDRs and fingerprints must be replaced with approved values before deployment.

Normative precedence: capability requirements define external behavior; protocol/API/schema contracts define interfaces; design and runbooks define implementation. If these conflict, stop the affected work and amend the baseline with a reviewed decision. No undocumented behavior changes.
