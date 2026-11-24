# Operations and lifecycle runbook

## Install / provision
1. Complete network feasibility and compatibility records. Obtain approved private endpoint, firewall rules, SQL destinations and service identities; do not alter RDP listener.
2. Provision CA trust and leaf certificates out of band, verify SAN/EKU/expiry/revocation and key ACL for actual service identity. Register client SHA-256 fingerprints and route grants on gateway. Do not export private keys through product.
3. Verify package signature and hash; unpack to restricted Program Files directory. Run elevated `SqlTunnel.Gateway.exe --install --config <absolute-path>` and equivalent Client. Installer validates prerequisites, writes initial config only if absent, creates owned service and required directories/groups, records rollback manifest. Firewall modifications are opt-in with approved source/destinations; default report requirements only. Start via SCM or CLI install option after explicit approval.
4. Verify `--status` and route diagnostics. Local UI defaults `http://127.0.0.1:8787` gateway / `8788` client; exact configured origin only. Configure SSMS endpoint and qualify both routes. Record evidence.

## Commands
`--console`, `--install`, `--uninstall [--purge]`, `--status`, `--validate-config`, `--config <path>`, `--data-root <path>`, `admin status`, `admin config get`, `admin config apply <file> --revision <n>`, `admin route test <id>`, `admin session terminate <id>`, `admin logs export <directory>`. CLI local operations use named pipe with same authorization; direct validation does not mutate. Install/uninstall require elevation; console uses caller identity and per-user store unless explicitly configured. `--purge` requires confirmation and never removes unrelated certs, rules or data. CLI output safe by default; documented JSON mode for automation, stable exit codes in error catalog. Do not expose password arguments.

## Certificate lifecycle
Enroll through organization PKI; inspect certificate metadata in UI/CLI; administrators verify fingerprints out of band. Add new client fingerprint alongside old, provision client, switch reference after validation, verify new admission, remove old fingerprint and revoke old cert; old sessions terminate, new unaffected. Server cert rotate by staging valid key/SAN and swapping for new TLS handshakes; existing sessions keep old cert until retirement/expiry/revocation. Monitor 30/14/7 day alerts (P1). Emergency revoke immediately and cancel associated sessions; if audit storage fails, enforce protective revocation and alert. No trust-on-first-use or automatic root install.

## Incidents
| Symptom | Action |
|---|---|
| Gateway unreachable | Check approved VPN/interface, private DNS/port, firewall owner; no fallback to 3389 |
| Local port occupied | Inspect owner; choose an approved free local port; do not terminate unrelated service |
| TLS failure | Verify clock, chain, SAN, EKU, key ACL, expiry, revocation; never disable validation |
| Route denied | Verify client identity and grant with gateway admin; do not attempt arbitrary target |
| Destination TCP fails | Check VM egress, approved DNS/CIDRs and SQL fixed port |
| SQL login fails | DBA checks SQL credentials/permissions, server identity, SPN; gateway TCP success is not SQL auth success |
| Config invalid | Stop affected service; preserve failed copy, verify last committed backup, validate and restore under approved change; restart and test |
| Audit full | Preserve protected audit per retention, restore space, reconcile intent records, verify mutation gate; forwarding may continue |
| Service restart loops | Inspect Event Log/stderr; stop repeated recovery if permanent config error; fix config under change approval |

## Upgrade / rollback / uninstall
Stage signed package, verify signature/hash and compatibility, back up binaries/config/journal/ACL manifest, block new admissions and drain (10s P0 or maintenance drain P1). Stop service, replace binaries, migrate schema only with explicit versioned transformation and backup, validate, start, wait readiness <=30s in reference environment. On failure restore prior binaries and compatible last-good config; do not restore revoked identities or trust. If schema migration cannot preserve security state, fail closed and require admin recovery. Offline signed upgrade support P1; P0 manual runbook still tested. Uninstall stops owned service and removes owned registration/rules only; retain configuration and logs unless purge confirmed. Never remove shared trust roots or certificates automatically.

## Retention and support
Diagnostic logs default 14 days, 100 MiB; audit default 90 days, 1 GiB with approved retention and protected backup. Support bundle P1 contains version, role, state, sanitized config summary, recent bounded events, certificate expiry metadata, no payload, passwords, private keys or raw connection strings. Operator reviews before external sharing. Audit exports admin-only; diagnostic exports operator allowed. Review resource metrics, route status and certificate expiry monthly; test rollback after every release.
