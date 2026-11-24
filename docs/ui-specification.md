# React management UI specification

One responsive application compiled into both hosts; `/api/v1/status` supplies role and supported feature flags. Browser is local only. Layout: left nav on wide screens, compact navigation on narrow, header role/host/readiness, main content. System theme default; P1 light/dark selection. No telemetry sent externally.

| Screen | Gateway | Client |
|---|---|---|
| Setup | certificate check, private endpoint, routes and grants, preview | gateway DNS/port, certificate, mappings, local endpoint preview |
| Overview | readiness, listener, active/pending, routes, last errors | gateway profiles, local listener cards, copy endpoints, start/stop mapping |
| Routes / mappings | inventory, grants, destination, quotas, environment | mapping ID, gateway profile, remote route ID, local port, SQL expected identity |
| Sessions | ID, route, actor, state, duration, bytes, terminate | local session ID, mapping, state, bytes, terminate |
| Settings | network, certificates, limits, audit, management | gateway profiles, limits, service/portable mode status |
| Logs | filter event/severity/time/route, bounded pages | equivalent with mapping filter |
| Diagnostics | configured route DNS/TCP probe | local listener, reachability, TLS, authorization, DNS, TCP, SQL login not tested |

## First run
Host is provisioned via install/console CLI with approved bootstrap config and certs. When no valid gateway listener exists, protected management/CLI recovery may be offered without admitting data-plane connections; never anonymous. Wizard step 1 prerequisites and permissions; 2 select existing certificate from eligible metadata; 3 endpoint and route/mapping; 4 validate and test saved routes (unsaved destinations cannot be probed; preview validation only); 5 review exact changes and commit with revision; 6 show outcome and SSMS endpoints. Cancel/back retains only in-memory draft, no persistent change; setup failure gives corrective instructions. Admin only. Operator sees read-only setup state.

## Route editor
Gateway fields: ID (immutable after create; rename via delete/add), label, environment dev/test/staging/prod/other, destination DNS/IP, fixed TCP port, CIDRs, enabled, protected (P1), quota (P1), identity grants in separate identity section. Client fields: mapping ID, label/environment, profile selector, route ID, local bind, port, enabled, optional SQL server name/SPN hints. Validate on blur and server response; no arbitrary diagnostics. Delete/disable confirmation shows affected active sessions, immediately terminates on commit; P1 drain separate. Production protected changes require deliberate confirmation, not color alone. Copy `tcp:127.0.0.1,14331`; IPv6 format qualified before advertising. P1 copy connection string with Encrypt=True, TrustServerCertificate=False, optional HostNameInCertificate, no credential or password. SSMS launch via separately installed tray or approved local launcher; browser does not invoke arbitrary executable/URI.

## State and interactions
- Explicit states: service starting/running/degraded/stopped, listener enabled/bound/bind-failed/disabled, reachability unknown/reachable/unavailable/denied/stale/circuit-open, session connecting/forwarding/closing. Zero sessions never means disabled. Distinguish service health from route reachability.
- Every list has loading skeleton, empty message and retry; last snapshot on failure labeled stale with timestamp; no false green. Form has dirty state, save disabled while invalid/submitting, field errors, conflict banner with refresh and manual reapply, cancellation confirmation when dirty. No automatic overwrite on 412.
- Diagnostics stages: local bind inspection, gateway TCP, TLS, route authorization, destination DNS/policy, destination TCP, SQL auth not tested. Each passed/failed/skipped/unknown with duration and safe error; no credential prompt. Probe opens/closes a route connection without SQL bytes; gateway local probe checks only DNS/TCP and labels earlier stages skipped.
- Accessibility: keyboard navigation, visible focus, semantic tables/labels, dialogs trap/restore focus, accessible status announcements, no color-only distinctions, 200% zoom, WCAG 2.2 AA target. No inert controls or mock screens in production.
- Operator can read/probe/export sanitized data only; hide admin actions but enforce on API. Polling aborts on unmount; avoid simultaneous refreshes. Optional tray shows last known status, opens UI, toggles mappings only with authorization, does not own service lifetime.

## UI acceptance
Use Playwright with real test API for wizard, two-route setup, stale revision, unauthorized role, offline/stale recovery, diagnostics failure, copy, keyboard navigation, disable/terminate confirmation and production protection; Vitest for form and state logic. Visual snapshots at 1280x800 and 390x844. Test no secrets in browser responses, no SQL content in logs and no CSRF bypass.
