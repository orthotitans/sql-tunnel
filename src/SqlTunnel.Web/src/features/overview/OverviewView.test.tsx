import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { OverviewView } from './OverviewView';
import {
  buildConnectionStrings,
  formatRawSsmsEndpoint,
  formatSsmsEndpoint,
} from '../routes/connectionStrings';
import { SqlTunnelApiClient } from '../../api/client';
import type {
  ConfigSummary,
  Features,
  GatewayConfig,
  RoutePage,
  Status,
} from '../../api/generated';

const FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: true,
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

function makeStatus(overrides: Partial<Status> = {}): Status {
  return {
    role: 'client',
    version: '2.0.0',
    instanceId: 'ws-01',
    revision: 3,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T09:00:00Z',
    observedAt: '2026-11-24T10:00:00Z',
    activeSessions: 3,
    pendingSessions: 0,
    bytesUp: 1024,
    bytesDown: 4096,
    features: { ...FEATURES },
    canMutate: true,
    ...overrides,
  };
}

function makeGatewayConfig(revision: number, maxSessions: number): GatewayConfig {
  return {
    schemaVersion: 1,
    revision,
    instanceId: 'gw-01',
    management: {
      enabled: true,
      bindAddress: '127.0.0.1',
      port: 8787,
      adminGroup: 'SqlTunnelAdmins',
      operatorGroup: 'SqlTunnelOperators',
    },
    limits: {
      maxSessions,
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
    features: { ...FEATURES },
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
}

describe('OverviewView & IPv6 SSMS endpoints', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('copies bracketed IPv6 [::1]:14331 as tcp:[::1],14331 and adds scope="col" to table headers (WEB-002, A11Y-002)', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const summary: ConfigSummary = {
      role: 'client',
      revision: 3,
      features: { ...FEATURES },
      routes: [],
    };
    const routes: RoutePage = {
      items: [
        {
          id: 'sql-v6',
          label: 'SQL IPv6',
          environment: 'dev',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T10:00:00Z',
          activeSessions: 1,
          localEndpoint: '[::1]:14331',
          lastErrorCode: null,
        },
        {
          id: 'sql-v4',
          label: 'SQL IPv4',
          environment: 'prod',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T10:00:00Z',
          activeSessions: 2,
          localEndpoint: '127.0.0.1:14332',
          lastErrorCode: null,
        },
      ],
      nextCursor: null,
    };

    const client = new SqlTunnelApiClient();
    vi.spyOn(client, 'getConfigSummary').mockResolvedValue(summary);
    vi.spyOn(client, 'listRoutes').mockResolvedValue(routes);
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });
    vi.spyOn(client, 'getConfig').mockRejectedValue(new Error('not needed'));

    const { container } = render(
      <OverviewView
        role="client"
        status={makeStatus({ canMutate: false })}
        client={client}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('[::1]:14331')).toBeTruthy();
    });

    const headerCells = Array.from(container.querySelectorAll('table th'));
    expect(headerCells).toHaveLength(7);
    for (const th of headerCells) {
      expect(th.getAttribute('scope')).toBe('col');
    }

    fireEvent.click(screen.getByRole('button', { name: 'Copy tcp:[::1],14331' }));
    expect(writeText).toHaveBeenCalledWith('tcp:[::1],14331');
    await screen.findByRole('button', { name: 'Copied tcp:[::1],14331' });

    fireEvent.click(screen.getByRole('button', { name: 'Copy tcp:127.0.0.1,14332' }));
    expect(writeText).toHaveBeenCalledWith('tcp:127.0.0.1,14332');
    await screen.findByRole('button', { name: 'Copied tcp:127.0.0.1,14332' });
  });

  it('caches getConfig() across 3s polling ticks when revision is unchanged and refreshes on revision change (PERF-005)', async () => {
    vi.useFakeTimers();

    const client = new SqlTunnelApiClient();
    const summarySpy = vi
      .spyOn(client, 'getConfigSummary')
      .mockResolvedValueOnce({ role: 'gateway', revision: 3, features: { ...FEATURES }, routes: [] })
      .mockResolvedValueOnce({ role: 'gateway', revision: 3, features: { ...FEATURES }, routes: [] })
      .mockResolvedValueOnce({ role: 'gateway', revision: 4, features: { ...FEATURES }, routes: [] });

    const routesSpy = vi
      .spyOn(client, 'listRoutes')
      .mockResolvedValue({ items: [], nextCursor: null });
    const certsSpy = vi
      .spyOn(client, 'listCertificates')
      .mockResolvedValue({ items: [], nextCursor: null });
    const getConfigSpy = vi
      .spyOn(client, 'getConfig')
      .mockResolvedValueOnce({ config: makeGatewayConfig(3, 100), etag: '"3"' })
      .mockResolvedValueOnce({ config: makeGatewayConfig(4, 250), etag: '"4"' });

    render(
      <OverviewView
        role="gateway"
        status={makeStatus({ role: 'gateway', revision: 3 })}
        client={client}
      />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByTestId('kpi-sessions').textContent).toContain('3 / 100');
    expect(getConfigSpy).toHaveBeenCalledTimes(1);
    expect(summarySpy).toHaveBeenCalledTimes(1);

    // Tick 2 (3s later, revision still 3): lightweight polls run, getConfig is NOT re-fetched
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(summarySpy).toHaveBeenCalledTimes(2);
    expect(routesSpy).toHaveBeenCalledTimes(2);
    expect(certsSpy).toHaveBeenCalledTimes(2);
    expect(getConfigSpy).toHaveBeenCalledTimes(1);

    // Tick 3 (3s later, revision increments to 4): getConfig refreshes maxSessions cleanly
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(summarySpy).toHaveBeenCalledTimes(3);
    expect(getConfigSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('kpi-sessions').textContent).toContain('3 / 250');
  });

  it('formats IPv4/IPv6 SSMS endpoints and aligns explicit SQL Auth tokens (WEB-002, DUP-003)', () => {
    expect(formatSsmsEndpoint('::1', 14331)).toBe('tcp:[::1],14331');
    expect(formatSsmsEndpoint('[::1]', 14331)).toBe('tcp:[::1],14331');
    expect(formatSsmsEndpoint('127.0.0.1', 14331)).toBe('tcp:127.0.0.1,14331');

    expect(formatRawSsmsEndpoint('[::1]:14331')).toBe('tcp:[::1],14331');
    expect(formatRawSsmsEndpoint('127.0.0.1:14331')).toBe('tcp:127.0.0.1,14331');
    expect(formatRawSsmsEndpoint('tcp:[::1],14331')).toBe('tcp:[::1],14331');
    expect(formatRawSsmsEndpoint('tcp:::1,14331')).toBe('tcp:[::1],14331');
    expect(formatRawSsmsEndpoint('::1')).toBe('::1');

    const bundle = buildConnectionStrings(
      { bindAddress: '::1', localPort: 14331 },
      { sqlExpectedServerName: 'sql.corp.local' },
    );
    expect(bundle.ssmsAddress).toBe('tcp:[::1],14331');
    expect(bundle.ssmsCommand).toBe('ssms.exe -S [::1],14331');
    expect(bundle.adoNet).toBe(
      'Server=[::1],14331;Database=YourDatabase;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql.corp.local;Integrated Security=False;',
    );
    expect(bundle.odbc).toBe(
      'Driver={ODBC Driver 18 for SQL Server};Server=tcp:[::1],14331;Database=YourDatabase;Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate=sql.corp.local;Trusted_Connection=no;',
    );
    expect(bundle.jdbc).toBe(
      'jdbc:sqlserver://[::1]:14331;databaseName=YourDatabase;encrypt=true;trustServerCertificate=false;hostNameInCertificate=sql.corp.local;integratedSecurity=false;',
    );
  });
});
