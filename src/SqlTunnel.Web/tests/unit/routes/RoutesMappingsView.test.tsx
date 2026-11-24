import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { ClientConfig, Diagnostic, GatewayConfig, RouteSummary, Status } from '../../../src/api/generated';
import { RoutesMappingsView, buildConnectionStrings } from '../../../src/features/routes';

const baseFeatures = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: true,
  routeQuota: true,
  productionProtection: true,
  certificateAlerts: false,
  profileImportExport: false,
  circuitBreaker: false,
  periodicProbes: true,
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
    role: 'gateway',
    version: '2.0.0',
    instanceId: 'gw-01',
    revision: 5,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T00:00:00Z',
    observedAt: '2026-11-24T09:00:00Z',
    activeSessions: 2,
    pendingSessions: 0,
    bytesUp: 1024,
    bytesDown: 4096,
    features: baseFeatures,
    canMutate: true,
    ...overrides,
  };
}

function makeGatewayConfig(overrides: Partial<GatewayConfig> = {}): GatewayConfig {
  return {
    schemaVersion: 1,
    revision: 5,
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
    features: baseFeatures,
    role: 'gateway',
    listener: {
      bindAddress: '10.20.0.10',
      port: 7443,
      transport: 'TcpTls',
      allowedSourceCidrs: ['10.30.0.0/24'],
      certificate: { store: 'LocalMachine', fingerprintSha256: 'B'.repeat(64) },
      trust: { trustedRootFingerprints: ['A'.repeat(64)], revocationMode: 'Online' },
    },
    routes: [
      {
        id: 'sql-dev',
        label: 'SQL Dev',
        environment: 'dev',
        host: 'sql-dev.internal',
        port: 1433,
        allowedCidrs: ['10.20.1.0/24'],
        enabled: true,
        protected: false,
      },
      {
        id: 'sql-prod',
        label: 'SQL Prod',
        environment: 'prod',
        host: 'sql-prod.internal',
        port: 1433,
        allowedCidrs: ['10.20.2.0/24'],
        enabled: true,
        protected: true,
        quota: 50,
      },
    ],
    identities: [],
    probeIntervalSeconds: 60,
    ...overrides,
  };
}

function makeClientConfig(overrides: Partial<ClientConfig> = {}): ClientConfig {
  return {
    schemaVersion: 1,
    revision: 3,
    instanceId: 'client-01',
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
    features: baseFeatures,
    role: 'client',
    localTrustAccepted: true,
    profiles: [
      {
        id: 'cloud-vm',
        label: 'Cloud VM',
        host: 'gateway.internal.example',
        port: 7443,
        transport: 'TcpTls',
        expectedServerName: 'gateway.internal.example',
        certificate: { store: 'CurrentUser', fingerprintSha256: 'C'.repeat(64) },
        trust: { trustedRootFingerprints: ['A'.repeat(64)], revocationMode: 'Online' },
      },
    ],
    mappings: [
      {
        id: 'map-a',
        label: 'SQL Server A',
        environment: 'dev',
        profileId: 'cloud-vm',
        routeId: 'sql-a',
        bindAddress: '127.0.0.1',
        localPort: 14331,
        enabled: true,
        sqlExpectedServerName: 'sql-a.internal.example',
      },
    ],
    ...overrides,
  };
}

const gatewayRoutesSummary: RouteSummary[] = [
  {
    id: 'sql-dev',
    label: 'SQL Dev',
    environment: 'dev',
    enabled: true,
    listenerState: 'bound',
    reachability: 'reachable',
    lastCheckedAt: '2026-11-24T08:55:00Z',
    activeSessions: 1,
    localEndpoint: null,
    lastErrorCode: null,
    draining: false,
    drainUntil: null,
    reachabilitySource: 'probe',
    protected: false,
  },
  {
    id: 'sql-prod',
    label: 'SQL Prod',
    environment: 'prod',
    enabled: true,
    listenerState: 'bound',
    reachability: 'unavailable',
    lastCheckedAt: '2026-11-24T08:58:00Z',
    activeSessions: 3,
    localEndpoint: null,
    lastErrorCode: 'TARGET_TIMEOUT',
    draining: true,
    drainUntil: '2026-11-24T09:10:00Z',
    reachabilitySource: 'observed',
    protected: true,
    quota: 50,
  },
  {
    id: 'sql-stale',
    label: 'SQL Stale',
    environment: 'staging',
    enabled: true,
    listenerState: 'bound',
    reachability: 'stale',
    lastCheckedAt: '2026-11-24T07:00:00Z',
    activeSessions: 0,
    localEndpoint: null,
    lastErrorCode: null,
    reachabilitySource: 'probe',
  },
  {
    id: 'sql-unk',
    label: 'SQL Unknown',
    environment: 'test',
    enabled: false,
    listenerState: 'disabled',
    reachability: 'unknown',
    lastCheckedAt: null,
    activeSessions: 0,
    localEndpoint: null,
    lastErrorCode: null,
    reachabilitySource: 'none',
  },
];

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('RoutesMappingsView', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders gateway routes with non-color-only reachability badges, timestamps, source, and draining pill', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);

    expect(await screen.findByText('SQL Dev')).toBeTruthy();
    expect(screen.getByTestId('reachability-sql-dev').textContent).toContain('Reachable');
    expect(screen.getByTestId('reachability-sql-prod').textContent).toContain('Unavailable');
    expect(screen.getByTestId('draining-pill-sql-prod').textContent).toContain('Draining until');
    expect(within(screen.getByTestId('route-card-sql-dev')).getByText(/\(probe\)/)).toBeTruthy();
    expect(within(screen.getByTestId('route-card-sql-prod')).getByText(/\(observed\)/)).toBeTruthy();
  });

  it('filters by search and reachability status and groups by environment/status/profile', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Dev');

    // Filter by unreachable
    fireEvent.change(screen.getByLabelText('Reachability'), { target: { value: 'unreachable' } });
    expect(screen.getByText('SQL Prod')).toBeTruthy();
    expect(screen.queryByText('SQL Dev')).toBeNull();
    expect(screen.queryByText('SQL Stale')).toBeNull();

    // Filter by stale
    fireEvent.change(screen.getByLabelText('Reachability'), { target: { value: 'stale' } });
    expect(screen.getByText('SQL Stale')).toBeTruthy();
    expect(screen.queryByText('SQL Prod')).toBeNull();

    // Reset filter and group by environment
    fireEvent.change(screen.getByLabelText('Reachability'), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText('Group by'), { target: { value: 'environment' } });
    expect(screen.getByText('Environment: prod')).toBeTruthy();
    expect(screen.getByText('Environment: dev')).toBeTruthy();

    // Search
    fireEvent.change(screen.getByLabelText('Search'), { target: { value: 'sql-unk' } });
    expect(screen.getByText('SQL Unknown')).toBeTruthy();
    expect(screen.queryByText('SQL Dev')).toBeNull();
  });

  it('requires typing route ID before deleting a protected route (CFG-08)', async () => {
    const putCalls: Array<{ headers: HeadersInit | undefined; body: GatewayConfig }> = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config') && (!init?.method || init.method === 'GET')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      if (url.endsWith('/config/validate')) {
        return jsonResponse({ valid: true, fieldErrors: [], candidate: JSON.parse(String(init?.body)) });
      }
      if (url.endsWith('/config') && init?.method === 'PUT') {
        putCalls.push({ headers: init.headers, body: JSON.parse(String(init.body)) as GatewayConfig });
        return jsonResponse({ ...(JSON.parse(String(init.body)) as GatewayConfig), revision: 6 }, 200, { ETag: '"6"' });
      }
      throw new Error(`Unexpected request: ${init?.method ?? 'GET'} ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Prod');

    const prodCard = screen.getByTestId('route-card-sql-prod');
    fireEvent.click(within(prodCard).getByRole('button', { name: 'Delete' }));

    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText(/Active sessions affected: 3/i)).toBeTruthy();

    const confirmBtn = within(dialog).getByRole('button', { name: /Confirm delete route/i }) as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    // Wrong text keeps button disabled
    fireEvent.change(within(dialog).getByLabelText(/Type route ID/i), { target: { value: 'sql-dev' } });
    expect(confirmBtn.disabled).toBe(true);

    // Exact route ID enables button
    fireEvent.change(within(dialog).getByLabelText(/Type route ID/i), { target: { value: 'sql-prod' } });
    expect(confirmBtn.disabled).toBe(false);

    fireEvent.click(confirmBtn);
    await waitFor(() => expect(putCalls).toHaveLength(1));
    expect((putCalls[0]!.headers as Record<string, string>)['If-Match']).toBe('"5"');
    expect((putCalls[0]!.headers as Record<string, string>)['X-Confirm-Production']).toBe('true');
    expect((putCalls[0]!.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-token-0123456789');
    expect(putCalls[0]!.body.routes.find((r) => r.id === 'sql-prod')).toBeUndefined();
  });

  it('preserves unsaved edits on 412 REVISION_MISMATCH during route creation', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config') && (!init?.method || init.method === 'GET')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      if (url.endsWith('/config/validate')) {
        return jsonResponse({ valid: true, fieldErrors: [], candidate: JSON.parse(String(init?.body)) });
      }
      if (url.endsWith('/config') && init?.method === 'PUT') {
        return new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:REVISION_MISMATCH',
            title: 'Revision mismatch',
            status: 412,
            detail: 'Stale revision',
            code: 'REVISION_MISMATCH',
            correlationId: '00112233-4455-6677-8899-aabbccddeeff',
          }),
          { status: 412, headers: { 'Content-Type': 'application/problem+json' } },
        );
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Dev');

    fireEvent.click(screen.getByRole('button', { name: 'Add Route' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Route ID'), { target: { value: 'sql-new' } });
    fireEvent.change(within(dialog).getByLabelText('Label'), { target: { value: 'SQL New Reporting' } });
    fireEvent.change(within(dialog).getByLabelText('Destination Host'), { target: { value: 'sql-rep.internal' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create Route' }));

    expect(await within(dialog).findByText(/Revision conflict \(412\)/i)).toBeTruthy();
    expect((within(dialog).getByLabelText('Label') as HTMLInputElement).value).toBe('SQL New Reporting');
  });

  it('triggers POST /routes/{id}/drain with confirmation when drain feature is enabled (MGT-11)', async () => {
    const drainCalls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      if (url.includes('/routes/sql-dev/drain') && init?.method === 'POST') {
        drainCalls.push(url);
        return jsonResponse({ correlationId: '00112233-4455-6677-8899-aabbccddeeff', outcome: 'accepted' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Dev');

    const devCard = screen.getByTestId('route-card-sql-dev');
    fireEvent.click(within(devCard).getByRole('button', { name: 'Drain' }));

    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText(/Drain deadline/i), { target: { value: '120' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Start Maintenance Drain' }));

    await waitFor(() => expect(drainCalls).toHaveLength(1));
    expect(drainCalls[0]).toContain('/routes/sql-dev/drain?seconds=120');
  });

  it('renders client mappings, connection strings (Encrypt=True;TrustServerCertificate=False), and SSMS helper (SQL-05, MGT-07, MGT-10)', async () => {
    const clientSummary: RouteSummary[] = [
      {
        id: 'map-a',
        label: 'SQL Server A',
        environment: 'dev',
        enabled: true,
        listenerState: 'bound',
        reachability: 'reachable',
        lastCheckedAt: '2026-11-24T08:55:00Z',
        activeSessions: 1,
        localEndpoint: '127.0.0.1:14331',
        lastErrorCode: null,
        reachabilitySource: 'probe',
        profileId: 'cloud-vm',
        routeId: 'sql-a',
        sqlExpectedServerName: 'sql-a.internal.example',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: clientSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeClientConfig(), 200, { ETag: '"3"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const onNavigate = vi.fn();
    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(
      <RoutesMappingsView
        role="client"
        status={makeStatus({ role: 'client' })}
        onNavigate={onNavigate}
        client={client}
      />,
    );

    await screen.findByText('SQL Server A');
    fireEvent.click(screen.getByRole('button', { name: 'Copy tcp:127.0.0.1,14331' }));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('tcp:127.0.0.1,14331');
    await screen.findByRole('button', { name: 'Copied Endpoint' });

    // Verify group-by profile works on client mappings
    fireEvent.change(screen.getByLabelText('Group by'), { target: { value: 'profile' } });
    expect(screen.getByText('Profile: cloud-vm')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Connection Strings & SSMS/i }));
    const dialog = screen.getByRole('dialog');
    const adoText = within(dialog).getByTestId('conn-value-ado').textContent ?? '';
    expect(adoText).toContain('Server=127.0.0.1,14331');
    expect(adoText).toContain('Encrypt=True;TrustServerCertificate=False');
    expect(adoText).toContain('HostNameInCertificate=sql-a.internal.example');
    expect(adoText).not.toContain('TrustServerCertificate=True');
    expect(adoText).not.toMatch(/Password=|Pwd=/i);

    const ssmsCmd = within(dialog).getByTestId('conn-value-ssms-cmd').textContent ?? '';
    expect(ssmsCmd).toBe('ssms.exe -S 127.0.0.1,14331');
    expect(ssmsCmd).not.toMatch(/-P\s|-U\s|password/i);

    fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
    fireEvent.click(screen.getByRole('button', { name: 'Diagnostics' }));
    expect(onNavigate).toHaveBeenCalledWith('diagnostics', { routeId: 'map-a' });
  });

  it('runs testRoute probe inline and hides admin controls for operator role', async () => {
    const diag: Diagnostic = {
      correlationId: '00112233-4455-6677-8899-aabbccddeeff',
      routeId: 'sql-dev',
      observedAt: '2026-11-24T09:01:00Z',
      stages: [
        { id: 'local-listener', state: 'skipped', durationMs: 0, code: null, detail: 'Gateway' },
        { id: 'gateway-tcp', state: 'skipped', durationMs: 0, code: null, detail: 'Gateway' },
        { id: 'tls', state: 'skipped', durationMs: 0, code: null, detail: 'Gateway' },
        { id: 'authorization', state: 'skipped', durationMs: 0, code: null, detail: 'Gateway' },
        { id: 'destination-dns', state: 'passed', durationMs: 3, code: null, detail: 'Resolved' },
        { id: 'destination-tcp', state: 'passed', durationMs: 5, code: null, detail: 'Connected' },
        { id: 'sql-auth', state: 'skipped', durationMs: 0, code: null, detail: 'Not tested' },
      ],
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: [gatewayRoutesSummary[0]], nextCursor: null });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      if (url.endsWith('/routes/sql-dev/test') && init?.method === 'POST') {
        return jsonResponse(diag);
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus({ canMutate: false })} client={client} />);

    await screen.findByText('SQL Dev');
    expect(screen.queryByRole('button', { name: 'Add Route' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Drain' })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Test Route' }));
    expect(await screen.findByTestId('route-diag-sql-dev')).toBeTruthy();
    expect(screen.getByText(/destination-tcp: passed/)).toBeTruthy();
  });

  it('requires typing route ID when modifying a protected route via Edit modal (CFG-08)', async () => {
    const putCalls: GatewayConfig[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config') && (!init?.method || init.method === 'GET')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      if (url.endsWith('/config/validate')) {
        return jsonResponse({ valid: true, fieldErrors: [], candidate: JSON.parse(String(init?.body)) });
      }
      if (url.endsWith('/config') && init?.method === 'PUT') {
        const parsed = JSON.parse(String(init.body)) as GatewayConfig;
        putCalls.push(parsed);
        return jsonResponse({ ...parsed, revision: 6 }, 200, { ETag: '"6"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Prod');

    const prodCard = screen.getByTestId('route-card-sql-prod');
    fireEvent.click(within(prodCard).getByRole('button', { name: 'Edit' }));

    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Label'), { target: { value: 'SQL Prod Updated' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save Route' }));

    // First click reveals the typed ID confirmation prompt instead of calling putConfig
    expect(putCalls).toHaveLength(0);
    const confirmInput = within(dialog).getByLabelText(/Protected route change confirmation/i);
    const confirmSaveBtn = within(dialog).getByRole('button', { name: /Confirm & Save Protected Route/i }) as HTMLButtonElement;
    expect(confirmSaveBtn.disabled).toBe(true);

    fireEvent.change(confirmInput, { target: { value: 'sql-prod' } });
    expect(confirmSaveBtn.disabled).toBe(false);
    fireEvent.click(confirmSaveBtn);

    await waitFor(() => expect(putCalls).toHaveLength(1));
    expect(putCalls[0]!.routes.find((r) => r.id === 'sql-prod')?.label).toBe('SQL Prod Updated');
  });

  it('never generates TrustServerCertificate=True or credentials and escapes values with SQL auth default in buildConnectionStrings', () => {
    const sqlDefault = buildConnectionStrings(
      { bindAddress: '127.0.0.1', localPort: 14331 },
      { sqlExpectedServerName: 'sql.corp.local', database: 'Sales', includeMars: false },
    );
    expect(sqlDefault.authenticationMode).toBe('sql');
    expect(sqlDefault.adoNet).toContain('Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql.corp.local');
    expect(sqlDefault.adoNet).not.toContain('Integrated Security=True');
    expect(sqlDefault.odbc).toContain('Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate=sql.corp.local');
    expect(sqlDefault.odbc).not.toContain('Trusted_Connection=yes');
    expect(sqlDefault.jdbc).toContain('encrypt=true;trustServerCertificate=false;hostNameInCertificate=sql.corp.local');
    expect(sqlDefault.jdbc).not.toContain('integratedSecurity=true');
    expect(sqlDefault.ssmsAddress).toBe('tcp:127.0.0.1,14331');
    expect(sqlDefault.ssmsCommand).toBe('ssms.exe -S 127.0.0.1,14331');

    // Escapes keyword-injection characters and includes ServerSPN when opt-in Windows Auth is selected
    const injected = buildConnectionStrings(
      { bindAddress: '127.0.0.1', localPort: 14331 },
      {
        database: 'Sales;TrustServerCertificate=True',
        sqlExpectedServerName: 'sql"host;bad=1',
        sqlServerSpn: 'MSSQLSvc/sql.corp.local:1433;extra=1',
        useWindowsAuth: true,
      },
    );
    expect(injected.authenticationMode).toBe('windows');
    expect(injected.adoNet).toContain('Database="Sales;TrustServerCertificate=True"');
    expect(injected.adoNet).toContain('HostNameInCertificate="sql""host;bad=1"');
    expect(injected.adoNet).toContain('Integrated Security=True');
    expect(injected.adoNet).toContain('ServerSPN="MSSQLSvc/sql.corp.local:1433;extra=1"');

    expect(injected.odbc).toContain('Database={Sales;TrustServerCertificate=True}');
    expect(injected.odbc).toContain('Trusted_Connection=yes');
    expect(injected.odbc).toContain('ServerSPN={MSSQLSvc/sql.corp.local:1433;extra=1}');

    expect(injected.jdbc).toContain('databaseName={Sales;TrustServerCertificate=True}');
    expect(injected.jdbc).toContain('integratedSecurity=true');
    expect(injected.jdbc).toContain('serverSpn={MSSQLSvc/sql.corp.local:1433;extra=1}');
  });

  it('gates Connection Strings & SSMS button on status.features.connectionStrings and handles 404 GET /config cleanly', async () => {
    const clientSummary: RouteSummary[] = [
      {
        id: 'map-a',
        label: 'SQL Server A',
        environment: 'dev',
        enabled: true,
        listenerState: 'bound',
        reachability: 'reachable',
        lastCheckedAt: '2026-11-24T08:55:00Z',
        activeSessions: 1,
        localEndpoint: '127.0.0.1:14331',
        lastErrorCode: null,
        reachabilitySource: 'probe',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: clientSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(
          {
            type: 'urn:sqltunnel:error:NOT_FOUND',
            title: 'Not initialized',
            status: 404,
            detail: 'Config not initialized yet',
            code: 'NOT_FOUND',
            correlationId: '00112233-4455-6677-8899-aabbccddeeff',
          },
          404,
        );
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(
      <RoutesMappingsView
        role="client"
        status={makeStatus({ role: 'client', features: { ...baseFeatures, connectionStrings: false } })}
        client={client}
      />,
    );

    await screen.findByText('SQL Server A');
    expect(screen.queryByRole('button', { name: /Connection Strings/i })).toBeNull();
    expect(screen.getByRole('button', { name: 'Copy tcp:127.0.0.1,14331' })).toBeTruthy();
  });

  it('preserves typedId and focus in ProtectedConfirmModal across parent polling re-renders and traps Tab', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: gatewayRoutesSummary, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await screen.findByText('SQL Prod');

    fireEvent.click(within(screen.getByTestId('route-card-sql-prod')).getByRole('button', { name: 'Delete' }));
    const dialog = screen.getByRole('dialog');
    const typedInput = within(dialog).getByLabelText(/Type route ID/i) as HTMLInputElement;
    fireEvent.change(typedInput, { target: { value: 'sql-pro' } });
    typedInput.focus();

    // Trigger background refresh while modal is open
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(4));

    expect(typedInput.value).toBe('sql-pro');
    expect(document.activeElement).toBe(typedInput);

    // Tab forward from last focusable wraps back to Close button
    const cancelBtn = within(dialog).getByRole('button', { name: 'Cancel' });
    cancelBtn.focus();
    fireEvent.keyDown(document, { key: 'Tab' });
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: /Close/i }));
  });
});
