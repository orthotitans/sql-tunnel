import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../api/client';
import type { ClientConfig, GatewayConfig, RouteSummary, Status } from '../../api/generated';
import { DrainRouteModal } from './DrainRouteModal';
import { RouteFormModal } from './RouteFormModal';
import { RoutesMappingsView } from './RoutesMappingsView';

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

const sampleRoutes: RouteSummary[] = [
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
];

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('RouteFormModal, DrainRouteModal & RoutesMappingsView A11Y-001 / PERF-005', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
  });

  it('associates deterministic error IDs via aria-invalid and aria-describedby on invalid edits and server errors in RouteFormModal', () => {
    const { rerender } = render(
      <RouteFormModal
        open
        mode="create"
        config={makeGatewayConfig()}
        submitting={false}
        serverError={null}
        serverFieldErrors={[]}
        conflict412={false}
        onRefreshConflict={vi.fn()}
        onSubmitCandidate={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    const idInput = screen.getByLabelText('Route ID') as HTMLInputElement;
    const labelInput = screen.getByLabelText('Label') as HTMLInputElement;
    const hostInput = screen.getByLabelText('Destination Host') as HTMLInputElement;
    const portInput = screen.getByLabelText('Destination Fixed TCP Port') as HTMLInputElement;
    const cidrsInput = screen.getByLabelText('Allowed Destination CIDRs') as HTMLInputElement;

    // No premature errors before touching/editing fields
    expect(idInput.getAttribute('aria-invalid')).toBe('false');
    expect(idInput.getAttribute('aria-describedby')).toBeNull();
    expect(labelInput.getAttribute('aria-invalid')).toBe('false');
    expect(document.querySelectorAll('.st-field-error')).toHaveLength(0);

    // Invalid edit immediately binds aria-invalid + aria-describedby without waiting for blur/submit
    fireEvent.change(idInput, { target: { value: 'BAD ID!' } });
    expect(idInput.getAttribute('aria-invalid')).toBe('true');
    expect(idInput.getAttribute('aria-describedby')).toBe('rf-id-error');
    expect(document.getElementById('rf-id-error')?.className).toBe('st-field-error');
    expect(document.getElementById('rf-id-error')?.textContent).toContain('lowercase letters');

    // Fixing input clears aria-invalid and aria-describedby
    fireEvent.change(idInput, { target: { value: 'sql-valid' } });
    expect(idInput.getAttribute('aria-invalid')).toBe('false');
    expect(idInput.getAttribute('aria-describedby')).toBeNull();
    expect(document.getElementById('rf-id-error')).toBeNull();

    // Invalid port & CIDRs
    fireEvent.change(portInput, { target: { value: '70000' } });
    expect(portInput.getAttribute('aria-invalid')).toBe('true');
    expect(portInput.getAttribute('aria-describedby')).toBe('rf-port-error');
    expect(document.getElementById('rf-port-error')?.textContent).toContain('1 and 65535');

    fireEvent.change(cidrsInput, { target: { value: 'invalid-cidr' } });
    expect(cidrsInput.getAttribute('aria-invalid')).toBe('true');
    expect(cidrsInput.getAttribute('aria-describedby')).toBe('rf-cidrs-error');
    expect(document.getElementById('rf-cidrs-error')?.textContent).toContain('prefix length');

    // Server field errors bind to the corresponding input's error ID
    rerender(
      <RouteFormModal
        open
        mode="create"
        config={makeGatewayConfig()}
        submitting={false}
        serverError="Validation failed"
        serverFieldErrors={[{ field: 'routes[0].host', message: 'Host rejected by gateway policy' }]}
        conflict412={false}
        onRefreshConflict={vi.fn()}
        onSubmitCandidate={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    expect(hostInput.getAttribute('aria-invalid')).toBe('true');
    expect(hostInput.getAttribute('aria-describedby')).toBe('rf-host-error');
    expect(document.getElementById('rf-host-error')?.textContent).toBe('Host rejected by gateway policy');

    // Client mode validation (select + port collision + routeId)
    cleanup();
    render(
      <RouteFormModal
        open
        mode="create"
        config={makeClientConfig({ profiles: [] })}
        submitting={false}
        serverError={null}
        serverFieldErrors={[]}
        conflict412={false}
        onRefreshConflict={vi.fn()}
        onSubmitCandidate={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    const profileSelect = screen.getByLabelText('Gateway Profile') as HTMLSelectElement;
    const remoteRouteInput = screen.getByLabelText('Remote Route ID') as HTMLInputElement;
    const localPortInput = screen.getByLabelText('Local Port') as HTMLInputElement;

    fireEvent.blur(profileSelect);
    expect(profileSelect.getAttribute('aria-invalid')).toBe('true');
    expect(profileSelect.getAttribute('aria-describedby')).toBe('rf-profile-error');
    expect(document.getElementById('rf-profile-error')?.textContent).toContain('Gateway profile is required');

    fireEvent.change(remoteRouteInput, { target: { value: 'INVALID ROUTE' } });
    expect(remoteRouteInput.getAttribute('aria-invalid')).toBe('true');
    expect(remoteRouteInput.getAttribute('aria-describedby')).toBe('rf-route-id-error');
    expect(document.getElementById('rf-route-id-error')?.textContent).toContain('Route ID must be');

    // Default localPort 14331 collides with map-a on 127.0.0.1:14331
    fireEvent.blur(localPortInput);
    expect(localPortInput.getAttribute('aria-invalid')).toBe('true');
    expect(localPortInput.getAttribute('aria-describedby')).toBe('rf-local-port-error');
    expect(document.getElementById('rf-local-port-error')?.textContent).toContain('already used by "map-a"');
  });

  it('associates #drain-seconds-error on invalid DrainRouteModal input', () => {
    render(
      <DrainRouteModal
        route={sampleRoutes[0]!}
        submitting={false}
        onConfirm={vi.fn()}
        onCancel={vi.fn()}
      />,
    );

    const input = screen.getByLabelText(/Drain deadline/i) as HTMLInputElement;
    expect(input.getAttribute('aria-invalid')).toBe('false');
    expect(input.getAttribute('aria-describedby')).toBeNull();

    fireEvent.change(input, { target: { value: '0' } });
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(input.getAttribute('aria-describedby')).toBe('drain-seconds-error');
    expect(document.getElementById('drain-seconds-error')?.textContent).toContain('1 and 3600');

    fireEvent.change(input, { target: { value: '120' } });
    expect(input.getAttribute('aria-invalid')).toBe('false');
    expect(input.getAttribute('aria-describedby')).toBeNull();
    expect(document.getElementById('drain-seconds-error')).toBeNull();
  });

  it('moves focus into Escape dirty-confirm alertdialog, restores field focus on Keep Editing, and restores trigger focus on close', async () => {
    vi.useFakeTimers();

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        return jsonResponse({ items: sampleRoutes, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse(makeGatewayConfig(), 200, { ETag: '"5"' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<RoutesMappingsView role="gateway" status={makeStatus()} client={client} />);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText('SQL Dev')).toBeTruthy();

    // 0. When clean (not dirty), single Escape closes immediately without alertdialog and restores focus
    const addBtn = screen.getByRole('button', { name: 'Add Route' });
    act(() => {
      addBtn.focus();
    });
    expect(document.activeElement).toBe(addBtn);
    fireEvent.click(addBtn);

    const cleanDialog = screen.getByRole('dialog');
    expect(document.activeElement).toBe(within(cleanDialog).getByLabelText('Route ID'));
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(addBtn);

    // 1. Open Create modal from Add Route button and edit a field
    fireEvent.click(addBtn);

    const dialog = screen.getByRole('dialog');
    const idInput = within(dialog).getByLabelText('Route ID') as HTMLInputElement;
    expect(document.activeElement).toBe(idInput);

    // Edit Label while focused on Label input
    const labelInput = within(dialog).getByLabelText('Label') as HTMLInputElement;
    act(() => {
      labelInput.focus();
    });
    fireEvent.change(labelInput, { target: { value: 'Dirty Route Label' } });
    expect(document.activeElement).toBe(labelInput);

    // Press Escape -> alertdialog opens and focus immediately moves off background <input> to Keep Editing
    fireEvent.keyDown(document, { key: 'Escape' });
    const alertDialog = within(dialog).getByRole('alertdialog');
    expect(alertDialog.textContent).toContain('You have unsaved changes. Discard edits and close?');
    const keepEditingBtn = within(alertDialog).getByRole('button', { name: 'Keep Editing' });
    expect(document.activeElement).toBe(keepEditingBtn);
    expect(alertDialog.contains(document.activeElement)).toBe(true);

    // Clicking Keep Editing closes the prompt and restores focus back to the Label input
    fireEvent.click(keepEditingBtn);
    expect(within(dialog).queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(labelInput);

    // Press Escape again -> Discard Changes closes modal and useFocusTrap restores focus to Add Route trigger
    fireEvent.keyDown(document, { key: 'Escape' });
    const alertDialog2 = within(dialog).getByRole('alertdialog');
    const discardBtn = within(alertDialog2).getByRole('button', { name: 'Discard Changes' });
    expect(document.activeElement).toBe(within(alertDialog2).getByRole('button', { name: 'Keep Editing' }));
    fireEvent.click(discardBtn);

    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(addBtn);

    // 2. Verify Edit modal focus restoration on second Escape
    const editBtn = within(screen.getByTestId('route-card-sql-dev')).getByRole('button', { name: 'Edit' });
    act(() => {
      editBtn.focus();
    });
    fireEvent.click(editBtn);

    const editDialog = screen.getByRole('dialog');
    const editLabelInput = within(editDialog).getByLabelText('Label') as HTMLInputElement;
    expect(document.activeElement).toBe(editLabelInput);

    fireEvent.change(editLabelInput, { target: { value: 'SQL Dev Edited' } });
    fireEvent.keyDown(document, { key: 'Escape' });
    const editAlert = within(editDialog).getByRole('alertdialog');
    expect(document.activeElement).toBe(within(editAlert).getByRole('button', { name: 'Keep Editing' }));

    // Second Escape discards and closes, restoring focus to the card's Edit button
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(editBtn);
  });

  it('caches GET /config keyed by status.revision during 3s polls and pauses when tab is hidden (PERF-005)', async () => {
    vi.useFakeTimers();

    let routesCalls = 0;
    let configCalls = 0;
    let currentRev = 5;

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/routes?limit=200')) {
        routesCalls += 1;
        return jsonResponse({ items: sampleRoutes, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        configCalls += 1;
        return jsonResponse(makeGatewayConfig({ revision: currentRev }), 200, {
          ETag: `"${currentRev}"`,
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const { rerender } = render(
      <RoutesMappingsView role="gateway" status={makeStatus({ revision: 5 })} client={client} />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(routesCalls).toBe(1);
    expect(configCalls).toBe(1);

    // Two more 3s background polls at same revision 5: /routes polls, /config is NOT re-requested
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(routesCalls).toBe(3);
    expect(configCalls).toBe(1);

    // Status revision bumps to 6 -> next poll fetches /config once for revision 6
    currentRev = 6;
    rerender(<RoutesMappingsView role="gateway" status={makeStatus({ revision: 6 })} client={client} />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(routesCalls).toBe(4);
    expect(configCalls).toBe(2);

    // Tab hidden pauses RoutesMappingsView polling completely
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(15_000);
    });
    expect(routesCalls).toBe(4);
    expect(configCalls).toBe(2);

    // Tab visible resumes cleanly without redundant /config fetch
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(routesCalls).toBe(5);
    expect(configCalls).toBe(2);
  });
});
