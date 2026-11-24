# Security threat model

Assets: private SQL network, tunnel identity keys, route inventory, config integrity, audit integrity, SQL credentials/payloads and availability. Trust boundaries: VPN ingress, TLS peers, local loopback socket, local management browser/pipe, Windows service account, DNS/egress and database authentication. VPN is routing, not identity. Gateway may relay sensitive bytes but must never inspect or persist them. SQL TLS remains between original driver and SQL Server.

| Threat | Mitigation / verification | Residual risk |
|---|---|---|
| Unauthorized remote client | Mutual TLS, registered SHA-256 leaf fingerprint, chain/EKU/expiry/revocation and route grant; negative cert tests | Compromised approved device can use granted routes |
| MITM or spoofed gateway | Configured CA and expected DNS name; strict validation; no TOFU | CA compromise; rotate trust using approved channel |
| Arbitrary target / DNS rebinding | Route ID only; approved DNS, all resolved IPs in CIDRs, connect to vetted IP; egress firewall | Approved host may be compromised |
| Local user piggybacks loopback | Dedicated trusted workstation or explicit shared-host acceptance; per-user mode protects keys/config, not port-level identity | Local processes can reach loopback; SQL auth remains independent |
| Revocation race | Policy-generation check before ack; cancel matching pending and active leases under admission barrier | Already sent SQL bytes cannot be recalled |
| Flood / resource exhaustion | Global pending/active limits, IP admission limiter, per-identity quotas, bounded buffers, deadlines; fault tests | Distributed flood may still require network mitigation |
| Browser CSRF or DNS rebinding | Exact Host, same Origin, anti-CSRF header, no CORS, Negotiate + Windows groups; negative browser tests | Local admin compromise |
| Named-pipe impersonation | ACL for authorized groups, reject remote pipe clients, verify impersonated token per command; bounded framing | Local elevated user is trusted |
| Config corruption / tampering | ACLs, revisioned durable commit and startup validation; no unmanaged reload | Host admin can change data; host admin is trusted |
| Log leakage or tampering | Metadata-only schema, no payload or secrets, separate audit ACLs/retention, redacted exports | Audit is not tamper-proof against host admin |
| Stolen/revoked cert | Key ACL, nonexportable key where possible, revoke leaf and remove registered fingerprint, terminate sessions | Offline revocation unavailable fails closed for new admissions |
| Supply chain | Locked dependencies, SBOM, signed artifacts, independent review | Signing key compromise; protected signing pipeline |
| WSS proxy misconfiguration | Require end-to-end mTLS to gateway; reject forwarded identity headers; explicit policy | Proxy availability and timeout constraints |
| RDP policy bypass | Disabled until approved supported integration; no port sharing, no protocol disguise | Session dependence and extension compatibility |

## Management permissions
Gateway and client each use Windows group SID resolution at startup; admins read/mutate, operators read/probe/export sanitized support reports. Installer/SCM privileges remain separate. No management endpoint accepts arbitrary host, file path, process or command. Rate-limit diagnostics and auth failures; no SQL login from gateway. Audit config intent and commit outcome before acknowledging administrative mutation; fail closed on audit write failure. Security revocation is a protective action: enforce cancellation in memory even if its audit completion write fails, flag critical health and deny subsequent administrative operations until recovered. Diagnostic logging failures never stop forwarding.

## Key handling and rotation
Use LocalMachine\My for services, CurrentUser\My for portable client, certificate refs SHA-256 over DER (not SHA-1 store thumbprint); root trust pre-provisioned by administrators, no dynamic root installation by app. Verify private key accessibility in the actual service identity. Server/client EKU as appropriate, expected hostname via platform validation, configured trusted root set, online revocation with explicit failure handling. Register old/new fingerprints for one identity, deploy new leaf, verify, retire old; monitor expiry. Revocation and identity removal cancel sessions for affected fingerprints; periodically revalidate active credentials at most every 60 seconds (expiry/revocation/config), cancel when invalid; no replay.

## Lab Security & Identity Disposition (2026-11-24)
For isolated lab development and test execution (OpenSpec task `1.2`, `SEC-01`–`SEC-13`), see the **Lab Development & Qualification Record (2026-11-24)** in [network-feasibility.md](network-feasibility.md):
- **Local trust assumption (`SEC-08`)**: Isolated single-operator Windows lab workstation only (`localTrustAccepted=true` in lab fixtures); production shared-host deployment remains blocked without formal risk acceptance.
- **Certificate enrollment (`SEC-01`, `SEC-03`–`SEC-05`)**: Lab tests use synthetic ephemeral CA/leaf/revoked/expired certificates from `FakePkiFixture` without disabling TLS, EKU, SAN, or revocation validation in production code; organization PKI enrollment is **PENDING EXTERNAL AUTHORIZATION**.
- **Service identity (`SEC-09`, `WIN-02`)**: Windows Service tests target dedicated virtual service accounts (`NT SERVICE\SqlTunnelGateway`, `NT SERVICE\SqlTunnelClient`), and `--console` / portable mode uses current caller identity; production `adminGroup`/`operatorGroup` SIDs are **PENDING EXTERNAL AUTHORIZATION**.
