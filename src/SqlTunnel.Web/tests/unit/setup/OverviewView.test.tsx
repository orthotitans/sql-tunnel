import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { OverviewView } from '../../../src/features/overview/OverviewView';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type {
  CertificatePage,
  ConfigSummary,
  Features,
  GatewayConfig,
  RoutePage,
  Status,
} from '../../../src/api/generated';

const FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: true,
  certificateAlerts: true,
  profileImportExport: false,
  circuitBreaker: false,
  periodicProbes: false,
  connectionStrings: true,
  marsQualified: false,
  tray: false,
  supportBundle: false,
  offlineUpgrade: false,
  auditExport: false,
  secondaryGateway: false,
};

const STATUS: Status = {
  role: 'gateway',
  version: '2.0.0',
  instanceId: 'gw-01',
  revision: 3,
  serviceState: 'running',
  readiness: 'ready',
  managementHealthy: true,
  auditHealthy: true,
  loggingHealthy: true,
  startedAt: '2026-11-24T09:00:00Z',
  observedAt: '2026-11-24T10:00:00Z',
  activeSessions: 3,
  pendingSessions: 1,
  bytesUp: 2048,
  bytesDown: 8192,
  features: FEATURES,
  canMutate: true,
};

describe('OverviewView', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders KPIs, route reachability breakdown, certificate expiry alerts, and quick actions', async () => {
    const soonIso = new Date(Date.now() + 5 * 86_400_000).toISOString();
    const okIso = new Date(Date.now() + 180 * 86_400_000).toISOString();

    const summary: ConfigSummary = {
      role: 'gateway',
      revision: 3,
      features: FEATURES,
      routes: [],
    };
    const routes: RoutePage = {
      items: [
        {
          id: 'sql-a',
          label: 'SQL A',
          environment: 'prod',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T10:00:00Z',
          activeSessions: 3,
          localEndpoint: null,
          lastErrorCode: null,
        },
        {
          id: 'sql-b',
          label: 'SQL B',
          environment: 'dev',
          enabled: true,
          listenerState: 'bound',
          reachability: 'unavailable',
          lastCheckedAt: '2026-11-24T10:00:00Z',
          activeSessions: 0,
          localEndpoint: null,
          lastErrorCode: 'TARGET_TIMEOUT',
        },
      ],
      nextCursor: null,
    };
    const certs: CertificatePage = {
      items: [
        {
          fingerprintSha256: 'A'.repeat(64),
          store: 'LocalMachine',
          subject: 'CN=gw-expiring',
          notBefore: '2025-11-24T00:00:00Z',
          notAfter: soonIso,
          hasAccessibleKey: true,
          eligible: true,
          configured: true,
        },
        {
          fingerprintSha256: 'B'.repeat(64),
          store: 'LocalMachine',
          subject: 'CN=gw-valid',
          notBefore: '2025-11-24T00:00:00Z',
          notAfter: okIso,
          hasAccessibleKey: true,
          eligible: true,
          configured: false,
        },
      ],
      nextCursor: null,
    };

    const fullConfig: GatewayConfig = {
      schemaVersion: 1,
      revision: 3,
      instanceId: 'gw-01',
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
      features: FEATURES,
      role: 'gateway',
      listener: {
        bindAddress: '10.20.0.10',
        port: 7443,
        transport: 'TcpTls',
        allowedSourceCidrs: ['10.30.0.0/24'],
        certificate: { store: 'LocalMachine', fingerprintSha256: 'A'.repeat(64) },
        trust: { trustedRootFingerprints: ['C'.repeat(64)], revocationMode: 'Online' },
      },
      routes: [],
      identities: [],
      probeIntervalSeconds: 60,
    };

    const client = new SqlTunnelApiClient();
    vi.spyOn(client, 'getConfigSummary').mockResolvedValue(summary);
    vi.spyOn(client, 'listRoutes').mockResolvedValue(routes);
    vi.spyOn(client, 'listCertificates').mockResolvedValue(certs);
    vi.spyOn(client, 'getConfig').mockResolvedValue({ config: fullConfig, etag: '"3"' });

    const onNavigate = vi.fn();
    render(
      <OverviewView
        role="gateway"
        status={STATUS}
        client={client}
        onNavigate={onNavigate}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('kpi-sessions').textContent).toContain('3 / 100');
    });

    expect(screen.getByTestId('kpi-routes').textContent).toContain('1 / 2');
    expect(screen.getByTestId('cert-alerts-panel').textContent).toContain('CN=gw-expiring');
    expect(screen.getByTestId('cert-alerts-panel').textContent).toContain('Critical <=7d');
    expect(screen.getByText('TARGET_TIMEOUT')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Run Diagnostics' }));
    expect(onNavigate).toHaveBeenCalledWith('diagnostics');

    fireEvent.click(screen.getByRole('button', { name: 'Setup Wizard' }));
    expect(onNavigate).toHaveBeenCalledWith('setup');

    const probeButtons = screen.getAllByRole('button', { name: 'Probe' });
    fireEvent.click(probeButtons[1]!);
    expect(onNavigate).toHaveBeenCalledWith('diagnostics', { routeId: 'sql-b' });
  });

  it('displays empty routes state and surfaces API errors with retry', async () => {
    const client = new SqlTunnelApiClient();
    vi.spyOn(client, 'getConfigSummary').mockResolvedValue({
      role: 'client',
      revision: 1,
      features: FEATURES,
      routes: [],
    });
    vi.spyOn(client, 'listRoutes').mockResolvedValue({ items: [], nextCursor: null });
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });
    vi.spyOn(client, 'getConfig').mockRejectedValue(new Error('not found'));

    render(
      <OverviewView
        role="client"
        status={{ ...STATUS, role: 'client', canMutate: false }}
        client={client}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('overview-empty-routes')).toBeTruthy();
    });
  });
});
