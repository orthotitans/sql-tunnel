# Implementation plan and work ownership

Effort is engineering time including tests, not elapsed AI-agent runtime. XS <2h; S 2–4h; M 4–12h; L 1.5–3d; XL 3–7d; XXL 1–3+ weeks. Estimates overlap; do not add every row mechanically. P0 expected roughly 16–27 engineering days with qualification; P1 additional 9–18 days; P2 dependent on evidence, RDP may add XXL or be rejected. Approvals and 72h endurance elapsed duration are separate constraints.

| Work package | Owner | Depends on | Size | Exit gate |
|---|---|---|---|---|
| A0 feasibility & contracts | integration + network/DBA/security | none | L | deployment record, frozen interfaces, tests |
| A1 build scaffolding & CI | integration | A0 contracts | M | pinned builds, Windows runner |
| B1 config store & policy | core | A1 | L | schema, revision, rollback and race tests |
| B2 identity & audit | security | A1 | L | certificate/authorization negative tests |
| B3 protocol & relay | transport | A1 | XL | golden vectors, two routes, resource tests |
| B4 Windows host & CLI | infrastructure | A1 interfaces | L | actual SCM, console, portable tests |
| C1 management API | API | B1/B2 interfaces | L | generated client, local auth tests |
| C2 React workflow | UI | A0 API contract | XL | real API integration and E2E |
| C3 diagnostics & telemetry | SRE | B3 interfaces | L | staged failure evidence |
| D1 SQL / fault / release | QA + DBA | B/C | XL | G2–G4 evidence |
| E1 optional P1 features | owners per capability | P0 core | XXL | approved P1 tests and release flags |
| E2 conditional P2 | network/DBA/security | feasibility & P0/P1 | XXL | separately approved change or exclusion |

Integration owner controls solution/lockfiles, shared interface changes and CI. Each agent owns one module and tests; use short worktrees, merge small changes continuously against current main, rebase/resolve before opening PR, contract changes reviewed centrally before dependent changes. Avoid all agents editing shared composition roots; each host owner integrates registered modules. QA writes test fixtures early, independently verifies evidence. No phase marked done based on generated code alone.
