import type { Config, Features, Limits, Logging } from '../../api/generated';

export interface NumericFieldMeta<K extends string> {
  readonly key: K;
  readonly label: string;
  readonly min: number;
  readonly max: number;
  readonly unit: string;
}

export const LIMITS_FIELD_META: readonly NumericFieldMeta<keyof Limits>[] = [
  { key: 'maxSessions', label: 'Max Concurrent Sessions', min: 1, max: 1000, unit: 'sessions' },
  { key: 'maxPending', label: 'Max Pending Handshakes', min: 1, max: 100, unit: 'sessions' },
  { key: 'maxPerIdentity', label: 'Max Sessions Per Identity', min: 1, max: 1000, unit: 'sessions' },
  { key: 'acceptBacklog', label: 'TCP Accept Backlog', min: 1, max: 1024, unit: 'sockets' },
  { key: 'handshakeSeconds', label: 'TLS Handshake Timeout', min: 1, max: 30, unit: 's' },
  { key: 'requestSeconds', label: 'STG1 Request Timeout', min: 1, max: 15, unit: 's' },
  { key: 'targetConnectSeconds', label: 'Target Connect Timeout', min: 1, max: 60, unit: 's' },
  { key: 'clientSetupSeconds', label: 'Client Setup Deadline', min: 3, max: 120, unit: 's' },
  { key: 'gatewaySetupSeconds', label: 'Gateway Setup Deadline', min: 3, max: 120, unit: 's' },
  { key: 'halfCloseDrainSeconds', label: 'Half-Close Drain Timeout', min: 1, max: 30, unit: 's' },
  { key: 'stopDrainSeconds', label: 'Graceful Stop Drain', min: 1, max: 60, unit: 's' },
  { key: 'keepAliveIdleSeconds', label: 'TCP Keepalive Idle', min: 10, max: 3600, unit: 's' },
  { key: 'keepAliveIntervalSeconds', label: 'TCP Keepalive Interval', min: 1, max: 300, unit: 's' },
  { key: 'keepAliveProbes', label: 'TCP Keepalive Probes', min: 1, max: 20, unit: 'probes' },
];

export const LOGGING_FIELD_META: readonly NumericFieldMeta<keyof Logging>[] = [
  { key: 'diagnosticRetentionDays', label: 'Diagnostic Retention', min: 1, max: 90, unit: 'days' },
  { key: 'diagnosticFileMiB', label: 'Diagnostic File Max Size', min: 1, max: 100, unit: 'MiB' },
  { key: 'diagnosticFileCount', label: 'Diagnostic File Count', min: 1, max: 100, unit: 'files' },
  { key: 'auditRetentionDays', label: 'Audit Retention', min: 1, max: 3650, unit: 'days' },
  { key: 'auditMaxMiB', label: 'Audit Max Storage', min: 10, max: 100000, unit: 'MiB' },
];

export interface FeatureFlagMeta {
  readonly key: keyof Features;
  readonly label: string;
  readonly tier: 'P1' | 'P2';
  readonly description: string;
}

export const FEATURE_FLAG_META: readonly FeatureFlagMeta[] = [
  { key: 'multipleGateways', label: 'Multiple Gateways', tier: 'P1', description: 'Allow more than one gateway profile on client hosts (NET-04).' },
  { key: 'webSocket', label: 'WebSocket Tunnel (WSS)', tier: 'P1', description: 'Allow /tunnel/v1 WSS transport with end-to-end mTLS (NET-05).' },
  { key: 'networkChangeMonitoring', label: 'Network Change Monitoring', tier: 'P1', description: 'Re-probe reachability on OS network changes (NET-08).' },
  { key: 'ipv6', label: 'IPv6 Loopback / Listeners', tier: 'P1', description: 'Enable IPv6 ::1 listener and target support (NET-07).' },
  { key: 'drain', label: 'Maintenance Drain', tier: 'P1', description: 'Allow bounded route drain before disabling or upgrading (CFG-08, MGT-11).' },
  { key: 'routeQuota', label: 'Per-Route Session Quota', tier: 'P1', description: 'Enforce per-route concurrent session caps within global max (SEC-12).' },
  { key: 'productionProtection', label: 'Production Route Protection', tier: 'P1', description: 'Require explicit confirmation for protected route mutations (SEC-12).' },
  { key: 'certificateAlerts', label: 'Certificate Expiry Alerts', tier: 'P1', description: 'Emit 30/14/7-day certificate expiry alerts (SEC-11).' },
  { key: 'profileImportExport', label: 'Profile Import / Export', tier: 'P1', description: 'Enable sanitized profile export and previewed import (CFG-07).' },
  { key: 'circuitBreaker', label: 'Route Circuit Breaker', tier: 'P1', description: 'Trip route circuit on repeated transient target failures (REL-03).' },
  { key: 'periodicProbes', label: 'Periodic Background Probes', tier: 'P1', description: 'Run bounded periodic health probes on configured routes (REL-06).' },
  { key: 'connectionStrings', label: 'Connection String Generator', tier: 'P1', description: 'Generate safe Encrypt=True connection strings in UI (SQL-05).' },
  { key: 'marsQualified', label: 'MARS Qualified', tier: 'P1', description: 'Declare MARS driver qualification status (SQL-06).' },
  { key: 'tray', label: 'Workstation Tray Companion', tier: 'P1', description: 'Enable optional interactive workstation tray utility (MGT-10).' },
  { key: 'supportBundle', label: 'Support Bundle Export', tier: 'P1', description: 'Allow operator export of sanitized support ZIP archives (OBS-05, MGT-11).' },
  { key: 'offlineUpgrade', label: 'Signed Offline Upgrade', tier: 'P1', description: 'Enable signed offline upgrade/repair/rollback workflow (WIN-07).' },
  { key: 'auditExport', label: 'Audit Bundle Export', tier: 'P1', description: 'Allow admin export of tamper-evident audit ZIP archives (OBS-05, SEC-10).' },
  { key: 'secondaryGateway', label: 'Secondary Gateway Failover', tier: 'P2', description: 'Secondary gateway automatic failover (FWD-10). Requires separate P2 authorization.' },
];

export const UNIMPLEMENTED_P2_CAPABILITIES = [
  { id: 'NET-06', label: 'RDP Virtual-Channel Transport', reason: 'NOT AUTHORIZED — excluded from P0/P1 release.' },
  { id: 'SQL-07', label: 'Availability Group Listener Redirection', reason: 'NOT AUTHORIZED — requires topology qualification.' },
] as const;

export interface ConfigDiffRow {
  readonly path: string;
  readonly change: 'added' | 'removed' | 'modified';
  readonly currentValue: string;
  readonly candidateValue: string;
}

function formatSummaryValue(value: unknown): string {
  if (value === undefined) return '—';
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return JSON.stringify(value);
}

export function computeConfigDiff(current: Config | null, candidate: Config): ConfigDiffRow[] {
  if (!current) {
    return [
      {
        path: 'config',
        change: 'added',
        currentValue: '—',
        candidateValue: `${candidate.role} (${candidate.instanceId}, rev ${candidate.revision})`,
      },
    ];
  }

  const rows: ConfigDiffRow[] = [];

  const scalarKeys: readonly (keyof Config)[] = ['role', 'instanceId', 'revision'];
  for (const key of scalarKeys) {
    if (current[key] !== candidate[key]) {
      rows.push({
        path: String(key),
        change: 'modified',
        currentValue: formatSummaryValue(current[key]),
        candidateValue: formatSummaryValue(candidate[key]),
      });
    }
  }

  const compareObjects = (prefix: string, a: Record<string, unknown>, b: Record<string, unknown>) => {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of keys) {
      const av = a[key];
      const bv = b[key];
      if (JSON.stringify(av) !== JSON.stringify(bv)) {
        rows.push({
          path: `${prefix}.${key}`,
          change: av === undefined ? 'added' : bv === undefined ? 'removed' : 'modified',
          currentValue: formatSummaryValue(av),
          candidateValue: formatSummaryValue(bv),
        });
      }
    }
  };

  compareObjects('management', current.management as unknown as Record<string, unknown>, candidate.management as unknown as Record<string, unknown>);
  compareObjects('limits', current.limits as unknown as Record<string, unknown>, candidate.limits as unknown as Record<string, unknown>);
  compareObjects('logging', current.logging as unknown as Record<string, unknown>, candidate.logging as unknown as Record<string, unknown>);
  compareObjects('features', current.features as unknown as Record<string, unknown>, candidate.features as unknown as Record<string, unknown>);

  const compareById = <T extends { id: string }>(
    section: string,
    currItems: readonly T[],
    candItems: readonly T[],
  ) => {
    const currMap = new Map(currItems.map((item) => [item.id, item]));
    const candMap = new Map(candItems.map((item) => [item.id, item]));

    for (const [id, candItem] of candMap.entries()) {
      const currItem = currMap.get(id);
      if (!currItem) {
        rows.push({
          path: `${section}[${id}]`,
          change: 'added',
          currentValue: '—',
          candidateValue: formatSummaryValue(candItem),
        });
      } else if (JSON.stringify(currItem) !== JSON.stringify(candItem)) {
        rows.push({
          path: `${section}[${id}]`,
          change: 'modified',
          currentValue: formatSummaryValue(currItem),
          candidateValue: formatSummaryValue(candItem),
        });
      }
    }

    for (const [id, currItem] of currMap.entries()) {
      if (!candMap.has(id)) {
        rows.push({
          path: `${section}[${id}]`,
          change: 'removed',
          currentValue: formatSummaryValue(currItem),
          candidateValue: '—',
        });
      }
    }
  };

  if (current.role === 'client' && candidate.role === 'client') {
    if (current.localTrustAccepted !== candidate.localTrustAccepted) {
      rows.push({
        path: 'localTrustAccepted',
        change: 'modified',
        currentValue: String(current.localTrustAccepted),
        candidateValue: String(candidate.localTrustAccepted),
      });
    }
    compareById('profiles', current.profiles, candidate.profiles);
    compareById('mappings', current.mappings, candidate.mappings);
  } else if (current.role === 'gateway' && candidate.role === 'gateway') {
    if (JSON.stringify(current.listener) !== JSON.stringify(candidate.listener)) {
      rows.push({
        path: 'listener',
        change: 'modified',
        currentValue: formatSummaryValue(current.listener),
        candidateValue: formatSummaryValue(candidate.listener),
      });
    }
    if (current.probeIntervalSeconds !== candidate.probeIntervalSeconds) {
      rows.push({
        path: 'probeIntervalSeconds',
        change:
          current.probeIntervalSeconds === undefined
            ? 'added'
            : candidate.probeIntervalSeconds === undefined
              ? 'removed'
              : 'modified',
        currentValue: formatSummaryValue(current.probeIntervalSeconds),
        candidateValue: formatSummaryValue(candidate.probeIntervalSeconds),
      });
    }
    compareById('routes', current.routes, candidate.routes);
    compareById('identities', current.identities, candidate.identities);
  }

  return rows;
}

/**
 * Returns true if either the current or candidate configuration contains any protected gateway routes.
 */
export function hasProtectedRoutesInConfig(config: Config | null): boolean {
  return Boolean(
    config?.role === 'gateway' &&
      Array.isArray(config.routes) &&
      config.routes.some((route) => Boolean(route.protected)),
  );
}

/**
 * Detects whether any protected gateway route was added, modified, unprotected, or deleted
 * between the saved configuration and the candidate draft (including Raw JSON deletions).
 */
export function hasProtectedRouteChanges(
  current: Config | null,
  candidate: Config,
): boolean {
  const currentRoutes =
    current?.role === 'gateway' && Array.isArray(current.routes) ? current.routes : [];
  const candidateRoutes =
    candidate.role === 'gateway' && Array.isArray(candidate.routes) ? candidate.routes : [];

  if (!current || current.role !== 'gateway') {
    return candidateRoutes.some((route) => Boolean(route.protected));
  }

  if (candidate.role !== 'gateway') {
    return currentRoutes.some((route) => Boolean(route.protected));
  }

  const currentById = new Map(currentRoutes.map((route) => [route.id, route]));
  const candidateById = new Map(candidateRoutes.map((route) => [route.id, route]));

  for (const [id, currRoute] of currentById.entries()) {
    if (!currRoute.protected) continue;
    const candRoute = candidateById.get(id);
    if (!candRoute || JSON.stringify(currRoute) !== JSON.stringify(candRoute)) {
      return true;
    }
  }

  for (const [id, candRoute] of candidateById.entries()) {
    if (!candRoute.protected) continue;
    const currRoute = currentById.get(id);
    if (!currRoute || JSON.stringify(currRoute) !== JSON.stringify(candRoute)) {
      return true;
    }
  }

  return false;
}
