import { expect, type Page } from '@playwright/test';
import type {
  CertificateSummary,
  ClientConfig,
  Features,
  GatewayConfig,
  LogEvent,
  RouteSummary,
  Session,
  Status,
} from '../../src/api/generated';
import { SqlTunnelTestServer, type TestServerState } from './apiServer';

export const CSRF_TOKEN = 'csrf-token-sqltunnel-e2e-0123456789abcdef';
export const ROOT_FP = 'A'.repeat(64);
export const GW_CERT_FP = 'B'.repeat(64);
export const CLIENT_CERT_FP = 'C'.repeat(64);
export const WARN_CERT_FP = 'D'.repeat(64);
export const CRIT_CERT_FP = 'E'.repeat(64);
export const EXPIRED_CERT_FP = 'F'.repeat(64);

export function createFeatures(overrides: Partial<Features> = {}): Features {
  return {
    multipleGateways: true,
    webSocket: true,
    networkChangeMonitoring: true,
    ipv6: true,
    drain: true,
    routeQuota: true,
    productionProtection: true,
    certificateAlerts: true,
    profileImportExport: true,
    circuitBreaker: true,
    periodicProbes: true,
    connectionStrings: true,
    marsQualified: true,
    tray: false,
    supportBundle: true,
    offlineUpgrade: false,
    auditExport: true,
    secondaryGateway: false,
    ...overrides,
  };
}

export function createCertificates(): CertificateSummary[] {
  const now = Date.now();
  const isoOffset = (days: number) => new Date(now + days * 86_400_000).toISOString();
  return [
    {
      fingerprintSha256: CLIENT_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=workstation-01.corp.internal',
      notBefore: isoOffset(-180),
      notAfter: isoOffset(180),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.1'],
      san: ['DNS:workstation-01.corp.internal'],
      configured: true,
    },
    {
      fingerprintSha256: WARN_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=sql-tunnel-warn.corp.internal',
      notBefore: isoOffset(-345),
      notAfter: isoOffset(20),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.1'],
      san: ['DNS:sql-tunnel-warn.corp.internal'],
      configured: false,
    },
    {
      fingerprintSha256: CRIT_CERT_FP,
      store: 'CurrentUser',
      subject: 'CN=sql-tunnel-critical.corp.internal',
      notBefore: isoOffset(-360),
      notAfter: isoOffset(4),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.2'],
      san: ['DNS:sql-tunnel-critical.corp.internal'],
      configured: false,
    },
    {
      fingerprintSha256: EXPIRED_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=sql-tunnel-expired.corp.internal',
      notBefore: isoOffset(-400),
      notAfter: isoOffset(-5),
      hasAccessibleKey: true,
      eligible: false,
      eku: ['1.3.6.1.5.5.7.3.2'],
      san: ['DNS:sql-tunnel-expired.corp.internal'],
      configured: false,
    },
  ];
}

export function createLogs(routeIds: readonly string[]): LogEvent[] {
  const levels: readonly LogEvent['level'][] = ['info', 'warning', 'error', 'debug', 'critical'];
  const baseMs = Date.parse('2026-11-24T10:00:00Z');
  const events: LogEvent[] = [];

  for (let i = 0; i < 65; i += 1) {
    const level = levels[i % levels.length]!;
    const routeId = routeIds[i % routeIds.length] ?? null;
    const seqHex = (i + 1).toString(16).padStart(12, '0');
    const ts = new Date(baseMs - i * 15_000).toISOString();
    events.push({
      timestamp: ts,
      eventId: i % 2 === 0 ? `relay.session.${100 + i}` : `tls.handshake.${200 + i}`,
      level,
      message:
        level === 'error'
          ? `Transient SQL target check failed on ${routeId ?? 'host'} (#${i + 1})`
          : `Tunnel lifecycle event #${i + 1} for ${routeId ?? 'system'}`,
      routeId,
      correlationId: `12345678-1234-4123-8123-${seqHex}`,
      errorCode: level === 'error' ? 'TARGET_TIMEOUT' : null,
    });
  }
  return events;
}

export function createClientState(
  options: {
    canMutate?: boolean;
    initialized?: boolean;
    features?: Partial<Features>;
  } = {},
): TestServerState {
  const features = createFeatures(options.features);
  const canMutate = options.canMutate ?? true;
  const initialized = options.initialized ?? true;

  const clientConfig: ClientConfig | null = initialized
    ? {
        schemaVersion: 1,
        revision: 3,
        instanceId: 'workstation-01',
        management: {
          enabled: true,
          bindAddress: '127.0.0.1',
          port: 8788,
          adminGroup: 'SqlTunnelAdmins',
          operatorGroup: 'SqlTunnelOperators',
        },
        limits: {
          maxSessions: 100,
          maxPending: 20,
          maxPerIdentity: 20,
          acceptBacklog: 128,
          handshakeSeconds: 5,
          requestSeconds: 3,
          targetConnectSeconds: 10,
          clientSetupSeconds: 20,
          gatewaySetupSeconds: 18,
          halfCloseDrainSeconds: 5,
          stopDrainSeconds: 10,
          keepAliveIdleSeconds: 60,
          keepAliveIntervalSeconds: 15,
          keepAliveProbes: 4,
        },
        logging: {
          diagnosticRetentionDays: 14,
          diagnosticFileMiB: 10,
          diagnosticFileCount: 10,
          auditRetentionDays: 90,
          auditMaxMiB: 1024,
        },
        features,
        role: 'client',
        localTrustAccepted: true,
        profiles: [
          {
            id: 'cloud-vm',
            label: 'Primary Cloud Gateway',
            host: 'gw-primary.corp.internal',
            port: 7443,
            transport: 'TcpTls',
            expectedServerName: 'gw-primary.corp.internal',
            certificate: { store: 'LocalMachine', fingerprintSha256: CLIENT_CERT_FP },
            trust: { trustedRootFingerprints: [ROOT_FP], revocationMode: 'Online' },
          },
          {
            id: 'dr-vm',
            label: 'DR Gateway',
            host: 'gw-dr.corp.internal',
            port: 7443,
            transport: 'WebSocket',
            expectedServerName: 'gw-dr.corp.internal',
            certificate: { store: 'LocalMachine', fingerprintSha256: CLIENT_CERT_FP },
            trust: { trustedRootFingerprints: [ROOT_FP], revocationMode: 'Online' },
            webSocketPath: '/tunnel/v1',
          },
        ],
        mappings: [
          {
            id: 'sql-dev',
            label: 'SQL Dev Reporting',
            environment: 'dev',
            profileId: 'cloud-vm',
            routeId: 'sql-dev',
            bindAddress: '127.0.0.1',
            localPort: 14331,
            enabled: true,
            sqlExpectedServerName: 'sql-dev.corp.internal',
          },
          {
            id: 'sql-prod',
            label: 'SQL Prod Ledger',
            environment: 'prod',
            profileId: 'dr-vm',
            routeId: 'sql-prod',
            bindAddress: '127.0.0.1',
            localPort: 14332,
            enabled: true,
            sqlExpectedServerName: 'sql-prod.corp.internal',
          },
        ],
      }
    : null;

  const routes: RouteSummary[] = initialized
    ? [
        {
          id: 'sql-dev',
          label: 'SQL Dev Reporting',
          environment: 'dev',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T09:55:00Z',
          activeSessions: 1,
          localEndpoint: '127.0.0.1:14331',
          lastErrorCode: null,
          reachabilitySource: 'probe',
          profileId: 'cloud-vm',
          routeId: 'sql-dev',
          sqlExpectedServerName: 'sql-dev.corp.internal',
        },
        {
          id: 'sql-prod',
          label: 'SQL Prod Ledger',
          environment: 'prod',
          enabled: true,
          listenerState: 'bound',
          reachability: 'stale',
          lastCheckedAt: '2026-11-24T09:40:00Z',
          activeSessions: 1,
          localEndpoint: '127.0.0.1:14332',
          lastErrorCode: 'TARGET_TIMEOUT',
          reachabilitySource: 'observed',
          profileId: 'dr-vm',
          routeId: 'sql-prod',
          sqlExpectedServerName: 'sql-prod.corp.internal',
        },
      ]
    : [];

  const sessions: Session[] = initialized
    ? [
        {
          id: '11111111-1111-4111-8111-000000000001',
          correlationId: '22222222-2222-4222-8222-000000000001',
          routeId: 'sql-dev',
          identityId: 'workstation-01',
          state: 'forwarding',
          startedAt: new Date(Date.now() - 125_000).toISOString(),
          bytesUp: 65_536,
          bytesDown: 524_288,
        },
        {
          id: '11111111-1111-4111-8111-000000000002',
          correlationId: '22222222-2222-4222-8222-000000000002',
          routeId: 'sql-prod',
          identityId: 'workstation-01',
          state: 'connecting',
          startedAt: new Date(Date.now() - 12_000).toISOString(),
          bytesUp: 1_024,
          bytesDown: 512,
        },
      ]
    : [];

  const status: Status = {
    role: 'client',
    version: '2.0.0',
    instanceId: clientConfig?.instanceId ?? 'default',
    revision: clientConfig?.revision ?? 1,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T08:00:00Z',
    observedAt: new Date().toISOString(),
    activeSessions: sessions.length,
    pendingSessions: 0,
    bytesUp: 66_560,
    bytesDown: 524_800,
    features,
    canMutate,
  };

  return {
    status,
    config: clientConfig,
    routes,
    sessions,
    certificates: createCertificates(),
    logs: createLogs(['sql-dev', 'sql-prod']),
    csrfToken: CSRF_TOKEN,
  };
}

export function createGatewayState(
  options: {
    canMutate?: boolean;
    features?: Partial<Features>;
  } = {},
): TestServerState {
  const features = createFeatures(options.features);
  const canMutate = options.canMutate ?? true;

  const gatewayConfig: GatewayConfig = {
    schemaVersion: 1,
    revision: 5,
    instanceId: 'gw-east-01',
    management: {
      enabled: true,
      bindAddress: '127.0.0.1',
      port: 8787,
      adminGroup: 'SqlTunnelAdmins',
      operatorGroup: 'SqlTunnelOperators',
    },
    limits: {
      maxSessions: 100,
      maxPending: 20,
      maxPerIdentity: 20,
      acceptBacklog: 128,
      handshakeSeconds: 5,
      requestSeconds: 3,
      targetConnectSeconds: 10,
      clientSetupSeconds: 20,
      gatewaySetupSeconds: 18,
      halfCloseDrainSeconds: 5,
      stopDrainSeconds: 10,
      keepAliveIdleSeconds: 60,
      keepAliveIntervalSeconds: 15,
      keepAliveProbes: 4,
    },
    logging: {
      diagnosticRetentionDays: 14,
      diagnosticFileMiB: 10,
      diagnosticFileCount: 10,
      auditRetentionDays: 90,
      auditMaxMiB: 1024,
    },
    features,
    role: 'gateway',
    listener: {
      bindAddress: '10.20.0.10',
      port: 7443,
      transport: 'TcpTls',
      allowedSourceCidrs: ['10.30.0.0/24'],
      certificate: { store: 'LocalMachine', fingerprintSha256: GW_CERT_FP },
      trust: { trustedRootFingerprints: [ROOT_FP], revocationMode: 'Online' },
    },
    routes: [
      {
        id: 'sql-dev',
        label: 'SQL Dev Cluster',
        environment: 'dev',
        host: 'sql-dev.corp.internal',
        port: 1433,
        allowedCidrs: ['10.20.1.0/24'],
        enabled: true,
        protected: false,
      },
      {
        id: 'sql-prod',
        label: 'SQL Prod Protected',
        environment: 'prod',
        host: 'sql-prod.corp.internal',
        port: 1433,
        allowedCidrs: ['10.20.2.0/24'],
        enabled: true,
        protected: true,
        quota: 50,
      },
    ],
    identities: [
      {
        id: 'workstation-01',
        enabled: true,
        fingerprints: [CLIENT_CERT_FP],
        allowedRouteIds: ['sql-dev', 'sql-prod'],
      },
    ],
    probeIntervalSeconds: 60,
  };

  const routes: RouteSummary[] = [
    {
      id: 'sql-dev',
      label: 'SQL Dev Cluster',
      environment: 'dev',
      enabled: true,
      listenerState: 'bound',
      reachability: 'reachable',
      lastCheckedAt: '2026-11-24T09:55:00Z',
      activeSessions: 1,
      localEndpoint: null,
      lastErrorCode: null,
      reachabilitySource: 'probe',
      protected: false,
    },
    {
      id: 'sql-prod',
      label: 'SQL Prod Protected',
      environment: 'prod',
      enabled: true,
      listenerState: 'bound',
      reachability: 'reachable',
      lastCheckedAt: '2026-11-24T09:55:00Z',
      activeSessions: 2,
      localEndpoint: null,
      lastErrorCode: null,
      reachabilitySource: 'probe',
      protected: true,
      quota: 50,
    },
  ];

  const sessions: Session[] = [
    {
      id: '33333333-3333-4333-8333-000000000001',
      correlationId: '44444444-4444-4444-8444-000000000001',
      routeId: 'sql-dev',
      identityId: 'workstation-01',
      state: 'forwarding',
      startedAt: new Date(Date.now() - 240_000).toISOString(),
      bytesUp: 12_288,
      bytesDown: 98_304,
    },
    {
      id: '33333333-3333-4333-8333-000000000002',
      correlationId: '44444444-4444-4444-8444-000000000002',
      routeId: 'sql-prod',
      identityId: 'workstation-01',
      state: 'closing',
      startedAt: new Date(Date.now() - 35_000).toISOString(),
      bytesUp: 4_096,
      bytesDown: 8_192,
    },
  ];

  const status: Status = {
    role: 'gateway',
    version: '2.0.0',
    instanceId: gatewayConfig.instanceId,
    revision: gatewayConfig.revision,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T08:00:00Z',
    observedAt: new Date().toISOString(),
    activeSessions: sessions.length,
    pendingSessions: 0,
    bytesUp: 16_384,
    bytesDown: 106_496,
    features,
    canMutate,
  };

  return {
    status,
    config: gatewayConfig,
    routes,
    sessions,
    certificates: createCertificates(),
    logs: createLogs(['sql-dev', 'sql-prod']),
    csrfToken: CSRF_TOKEN,
  };
}

export interface RuntimeMonitor {
  consoleErrors: string[];
  pageErrors: string[];
  assertClean: () => void;
}

export function attachRuntimeMonitor(page: Page): RuntimeMonitor {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  return {
    consoleErrors,
    pageErrors,
    assertClean: () => {
      expect(consoleErrors, `Unexpected console errors: ${consoleErrors.join('; ')}`).toEqual([]);
      expect(pageErrors, `Unexpected uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
    },
  };
}

export async function assertZeroHorizontalOverflow(page: Page, contextLabel: string): Promise<void> {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    metrics.scrollWidth,
    `${contextLabel}: horizontal overflow detected (scrollWidth=${metrics.scrollWidth}, innerWidth=${metrics.innerWidth})`,
  ).toBeLessThanOrEqual(metrics.innerWidth);
}

export function resolvePreviewOrigin(): string {
  const origin =
    process.env.SQLTUNNEL_WEB_URL?.trim() ||
    process.env.SQLTUNNEL_PREVIEW_ORIGIN?.trim() ||
    (process.env.PW_PREVIEW_PORT?.trim()
      ? `http://127.0.0.1:${process.env.PW_PREVIEW_PORT.trim()}`
      : '');
  if (!origin) {
    throw new Error(
      'Preview origin is not configured. Run via Playwright config or set SQLTUNNEL_WEB_URL / PW_PREVIEW_PORT.',
    );
  }
  return origin;
}

export async function startServer(state: TestServerState): Promise<SqlTunnelTestServer> {
  const previewOrigin = resolvePreviewOrigin();
  const server = new SqlTunnelTestServer(state, previewOrigin);
  await server.start();
  return server;
}
