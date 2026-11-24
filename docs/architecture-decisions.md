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
