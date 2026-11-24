# Implementation agent operating contract

Build from the supplied specifications; do not infer prior code exists. Implement P0 end-to-end first, then explicitly approved P1; P2 requires the corresponding feasibility/authorization record. Do not implement network-policy circumvention, port masquerading, credential capture, SQL replay or automatic unapproved transport fallback. Do not disable TLS or SQL certificate checks to get tests green.

- Establish contracts, solution boundaries, schema fixtures and build pipeline before independent feature work. One integration owner owns shared contracts, root solution, package locks and CI. Use short-lived branches/worktrees, integrate daily and run affected contract tests before merging; no final bulk merge.
- Each task owns its named module and requirement IDs. Unit, integration and fault tests accompany changes. Use fake certificates and isolated SQL fixtures only. Do not connect to production by default.
- Keep host composition roots small, async I/O cancellable, buffers bounded, security default-deny. No mock-only production features, empty screens, TODO-only tasks or unexecuted test claims.
- Record requirement IDs, test ID, commit, OS/driver/runtime version, result and artifact location. A conditional requirement may be marked NOT APPLICABLE only with reviewer signoff and documented limitations. Failures block the relevant release tier.
- Run build, lint, formatting, tests, schema and OpenAPI validation, dependency scans, signature verification, installation tests and independent release review. Do not claim official OpenSpec validation unless actually executed. Keep generated clients reproducible.
- When scope/contract changes are required, record an ADR and update the corresponding spec, contract, examples, tests and traceability in one reviewed change. Never silently reduce requirements.
