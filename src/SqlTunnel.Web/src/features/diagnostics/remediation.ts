import type { Diagnostic, ErrorCode } from '../../api/generated';

export type DiagnosticStageId = Diagnostic['stages'][number]['id'];
export type DiagnosticStageState = Diagnostic['stages'][number]['state'];

export interface StageMetadata {
  readonly id: DiagnosticStageId;
  readonly order: number;
  readonly title: string;
  readonly description: string;
}

export const ORDERED_DIAGNOSTIC_STAGES: readonly StageMetadata[] = [
  {
    id: 'local-listener',
    order: 1,
    title: 'Local Listener Bind',
    description: 'Verifies local loopback listener configuration and bind readiness.',
  },
  {
    id: 'gateway-tcp',
    order: 2,
    title: 'Gateway TCP Reachability',
    description: 'Checks approved TCP connectivity to the SQL Tunnel Gateway endpoint.',
  },
  {
    id: 'tls',
    order: 3,
    title: 'TLS 1.2/1.3 & mTLS Handshake',
    description: 'Verifies mutual TLS certificates, chain trust, EKU, SAN, and revocation.',
  },
  {
    id: 'authorization',
    order: 4,
    title: 'Route & Identity Authorization',
    description: 'Confirms client fingerprint and STG1 route grant on the gateway.',
  },
  {
    id: 'destination-dns',
    order: 5,
    title: 'Destination DNS & CIDR Policy',
    description: 'Resolves target SQL hostname and verifies all IPs match allowed route CIDRs.',
  },
  {
    id: 'destination-tcp',
    order: 6,
    title: 'Destination SQL TCP Connect',
    description: 'Opens and closes a TCP connection to the approved SQL port without SQL bytes.',
  },
  {
    id: 'sql-auth',
    order: 7,
    title: 'SQL Login / Auth (Not Tested)',
    description: 'Diagnostic probe never transmits SQL bytes or credentials; verify login in SSMS.',
  },
] as const;

export const STAGE_STATE_DISPLAY: Record<
  DiagnosticStageState,
  { readonly icon: string; readonly label: string }
> = {
  passed: { icon: '✓', label: 'Passed' },
  failed: { icon: '✕', label: 'Failed' },
  skipped: { icon: '—', label: 'Skipped' },
  unknown: { icon: '?', label: 'Unknown' },
};

export const ERROR_REMEDIATION_GUIDANCE: Record<ErrorCode, string> = {
  INVALID_CONFIG: 'Correct the indicated configuration fields and validate before retrying.',
  INVALID_REQUEST: 'Verify the route identifier and request parameters, then retry.',
  AUTH_REQUIRED: 'Sign in with an approved local Windows identity (Negotiate authentication).',
  ACCESS_DENIED: 'Verify Windows operator/admin group membership and route grants.',
  ORIGIN_DENIED: 'Access the UI only from the local trusted management origin.',
  NOT_FOUND: 'Refresh the route or mapping list; the selected ID no longer exists.',
  CONFLICT: 'Resolve configuration or port collision; existing active state was preserved.',
  REVISION_MISMATCH: 'Refresh the configuration to pick up the latest revision before retrying.',
  PRECONDITION_REQUIRED: 'Provide the current If-Match revision ETag and retry.',
  RATE_LIMITED: 'Diagnostic probes are throttled to 1 per route every 10 seconds. Wait for the countdown to finish.',
  FEATURE_DISABLED: 'This capability requires its feature flag to be explicitly enabled and approved.',
  BIND_FAILED: 'Inspect local loopback IP/port ownership; choose a free approved port without displacing another service.',
  GATEWAY_UNREACHABLE: 'Check approved VPN connectivity, gateway host/port, and VM firewall rules (never use port 3389).',
  TLS_VALIDATION_FAILED: 'Verify system clock, trusted root CA, SAN/hostname, EKU (serverAuth/clientAuth), expiry, and online revocation reachability.',
  ROUTE_DENIED: 'Confirm the client certificate fingerprint is enabled and granted access to this route ID on the gateway.',
  DNS_FAILED: 'Verify gateway DNS resolution for the configured target hostname and ensure lowercase FQDN is resolvable.',
  TARGET_POLICY_FAILED: 'One or more resolved target IPs fall outside the route allowedCidrs or hit a blocked loopback/link-local/multicast range.',
  TARGET_REFUSED: 'Verify SQL Server TCP/IP is enabled on the configured fixed port and VM egress firewall permits the connection.',
  TARGET_TIMEOUT: 'Check SQL network reachability, subnet routing, and firewall between the gateway VM and SQL Server.',
  TARGET_UNAVAILABLE: 'Verify the destination SQL Server host and instance are running and reachable.',
  CAPACITY_EXCEEDED: 'Global, per-identity, or per-route session limits are reached; wait or review Limits settings.',
  CIRCUIT_OPEN: 'Route circuit breaker is open due to recent transient failures; wait for cooldown or run an authorized probe after recovery.',
  PROTOCOL_UNSUPPORTED: 'Ensure client and gateway run compatible STG1 protocol versions.',
  PROTOCOL_INVALID: 'Inspect diagnostic logs for malformed STG1 framing or ALPN mismatch.',
  AUDIT_UNAVAILABLE: 'Restore secured audit storage health before attempting further administrative mutations.',
  ROLLBACK_FAILED: 'Follow the configuration recovery runbook immediately; host readiness is degraded.',
  INTERNAL_ERROR: 'Review diagnostic logs with the correlation ID above or export a support bundle if enabled.',
};

export function getRemediationGuidance(
  stageId: DiagnosticStageId,
  state: DiagnosticStageState,
  code: ErrorCode | null,
): string | null {
  if (code) {
    return ERROR_REMEDIATION_GUIDANCE[code];
  }
  if (stageId === 'sql-auth' && (state === 'skipped' || state === 'unknown')) {
    return 'SQL login is intentionally not tested by the network probe. Use SSMS or your SQL client with Encrypt=True and TrustServerCertificate=False.';
  }
  if (state === 'failed') {
    return 'Check the stage detail message and correlated logs for additional context.';
  }
  return null;
}

export function extractRetryAfterSeconds(detail: string, fallbackSeconds = 10): number {
  const match = detail.match(/(\d+)\s*(?:s|sec|second|seconds)\b/i);
  if (match?.[1]) {
    const parsed = Number.parseInt(match[1], 10);
    if (Number.isFinite(parsed) && parsed > 0 && parsed <= 120) {
      return parsed;
    }
  }
  return fallbackSeconds;
}
