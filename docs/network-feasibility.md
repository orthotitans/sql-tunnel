# Phase 0 — deployment feasibility gate

Complete a record for each environment before production. The software can be developed in an isolated lab while organizational approvals are pending, but production deployment cannot proceed.

| Evidence field | Required value (initially UNKNOWN) |
|---|---|
| Owner / approval ticket | VM, network, security and DBA approvers |
| Workstation and VM OS | edition, build, patch level, domain join |
| VPN network | approved client source CIDRs and routing |
| Gateway private endpoint | DNS, IP, TCP port, interface, firewall rule owner |
| SQL route inventory | route ID, DNS or literal, fixed TCP port, allowed destination CIDRs, owner |
| VM outbound rules | SQL allowlist and PKI/DNS dependencies |
| PKI | CA, SAN, EKU, revocation availability, enrollment process |
| SQL auth | SQL or Windows, driver versions, SQL TLS policy, SPN and DNS dependencies |
| RDP policy | approved RDP client and redirection/extension policy, if applicable |
| Deployment decision | approved mode, blocked items, limitations, signatures and date |

## Decision order
1. Establish whether the VPN already allows SQL endpoints directly. If authorized and sufficient, a tunnel is unnecessary.
2. Determine whether a private gateway port is permitted. Prefer TCP TLS, default example 7443, or another explicitly approved free port. Test from VPN workstation and VM to each approved SQL destination using native connectivity diagnostics. Confirm DNS and actual TLS handshake, not only a port probe.
3. If dedicated ingress is unavailable, evaluate an approved HTTPS endpoint with end-to-end client certificate authentication; require a separate WSS qualification.
4. If only RDP port 3389 is allowed, record BLOCKED for direct TLS. Consult infrastructure/security owners on supported RDP virtual channel options. Do not bind over RDP, change RDP settings, or attempt to disguise unrelated traffic as RDP. A service alone cannot supply session-bound virtual channel integration.
5. If no option is approved, stop deployment and request an authorized network change or use an approved existing solution.

Compare alternatives: managed OpenSSH is mature when approved; Windows portproxy is simpler but lacks per-client application authorization; custom TLS is chosen for explicit identities and management; WSS/RDP add infrastructure and qualification cost. Record why a custom gateway is needed in this environment.
