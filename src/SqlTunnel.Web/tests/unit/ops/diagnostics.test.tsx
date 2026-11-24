import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { Diagnostic, Features, RouteSummary, Status } from '../../../src/api/generated';
import { DiagnosticsView } from '../../../src/features/diagnostics';

const BASE_FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: false,
  certificateAlerts: false,
  profileImportExport: false,
  circuitBreaker: false,
  periodicProbes: false,
  connectionStrings: false,
  marsQualified: false,
  tray: false,
  supportBundle: false,
  offlineUpgrade: false,
  auditExport: false,
  secondaryGateway: false,
};

const CLIENT_STATUS: Status = {
  role: 'client',
  version: '2.0.0',
  instanceId: 'default',
  revision: 1,
  serviceState: 'running',
  readiness: 'ready',
  managementHealthy: true,
  auditHealthy: true,
  loggingHealthy: true,
  startedAt: '2026-11-24T00:00:00Z',
  observedAt: '2026-11-24T01:00:00Z',
  activeSessions: 0,
  pendingSessions: 0,
  bytesUp: 0,
  bytesDown: 0,
  features: BASE_FEATURES,
  canMutate: true,
};

const ROUTES: RouteSummary[] = [
  {
    id: 'sql-a',
    label: 'SQL Server A',
    environment: 'dev',
    enabled: true,
    listenerState: 'bound',
    reachability: 'reachable',
    lastCheckedAt: '2026-11-24T01:00:00Z',
    activeSessions: 1,
    localEndpoint: '127.0.0.1:14331',
    lastErrorCode: null,
  },
  {
    id: 'sql-b',
    label: 'SQL Server B',
    environment: 'prod',
    enabled: false,
    listenerState: 'disabled',
    reachability: 'unknown',
    lastCheckedAt: null,
    activeSessions: 0,
    localEndpoint: '127.0.0.1:14332',
    lastErrorCode: null,
  },
];

const SAMPLE_DIAGNOSTIC: Diagnostic = {
  correlationId: '11111111-2222-3333-4444-555555555555',
  routeId: 'sql-a',
  observedAt: '2026-11-24T01:05:00Z',
  stages: [
    { id: 'local-listener', state: 'passed', durationMs: 1, code: null, detail: 'Loopback bound 127.0.0.1:14331' },
    { id: 'gateway-tcp', state: 'passed', durationMs: 8, code: null, detail: 'Connected to 10.20.0.10:7443' },
    { id: 'tls', state: 'passed', durationMs: 15, code: null, detail: 'TLS 1.3 mTLS verified' },
    { id: 'authorization', state: 'passed', durationMs: 4, code: null, detail: 'Route sql-a authorized' },
    { id: 'destination-dns', state: 'passed', durationMs: 6, code: null, detail: 'Resolved sql-a.internal.example' },
    { id: 'destination-tcp', state: 'failed', durationMs: 3000, code: 'TARGET_TIMEOUT', detail: 'Timed out connecting to 10.20.1.5:1433' },
    { id: 'sql-auth', state: 'skipped', durationMs: 0, code: null, detail: 'SQL login not tested' },
  ],
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' },
  });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe('DiagnosticsView', () => {
  it('renders all 7 stages sequentially with non-color-only labels, latency, error code, and remediation', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: ROUTES, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(jsonResponse(SAMPLE_DIAGNOSTIC));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const onNavigate = vi.fn();

    render(
      <DiagnosticsView
        role="client"
        status={CLIENT_STATUS}
        initialParams={{ routeId: 'sql-a' }}
        onNavigate={onNavigate}
        apiClient={client}
      />,
    );

    const select = await screen.findByLabelText(/Select Local Mapping/i);
    await waitFor(() => expect((select as HTMLSelectElement).value).toBe('sql-a'));

    const runBtn = screen.getByRole('button', { name: /Run 7-Stage Diagnostic/i });
    fireEvent.click(runBtn);

    await screen.findByTestId('diag-stage-destination-tcp');

    expect(screen.getByTestId('diag-stage-local-listener').textContent).toContain('Passed');
    expect(screen.getByTestId('diag-stage-local-listener').textContent).toContain('1 ms');
    expect(screen.getByTestId('diag-stage-destination-tcp').textContent).toContain('Failed');
    expect(screen.getByTestId('diag-stage-destination-tcp').textContent).toContain('TARGET_TIMEOUT');
    expect(screen.getByTestId('diag-stage-destination-tcp').textContent).toContain('3000 ms');
    expect(screen.getByTestId('diag-stage-destination-tcp').textContent).toContain('Check SQL network reachability');
    expect(screen.getByTestId('diag-stage-sql-auth').textContent).toContain('Skipped');
    expect(screen.getByTestId('diag-stage-sql-auth').textContent).toContain('Encrypt=True');

    fireEvent.click(screen.getByRole('button', { name: /View Correlated Logs/i }));
    expect(onNavigate).toHaveBeenCalledWith('logs', {
      routeId: 'sql-a',
      correlationId: '11111111-2222-3333-4444-555555555555',
    });
  });

  it('handles 429 RATE_LIMITED with a 10-second countdown notice and re-enables after expiry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: ROUTES, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:RATE_LIMITED',
            title: 'Rate limited',
            status: 429,
            detail: 'Probe throttled; retry after 10s.',
            code: 'RATE_LIMITED',
            correlationId: '22222222-2222-3333-4444-555555555555',
          },
          429,
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });

    render(<DiagnosticsView role="client" status={CLIENT_STATUS} apiClient={client} />);

    await screen.findByLabelText(/Select Local Mapping/i);
    await waitFor(() =>
      expect((screen.getByRole('button', { name: /Run 7-Stage Diagnostic/i }) as HTMLButtonElement).disabled).toBe(false),
    );

    vi.useFakeTimers();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Run 7-Stage Diagnostic/i }));
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByRole('alert').textContent).toContain('RATE LIMITED');
    expect(screen.getByRole('alert').textContent).toContain('10s');
    const countdownBtn = screen.getByRole('button', { name: /Retry in 10s/i }) as HTMLButtonElement;
    expect(countdownBtn.disabled).toBe(true);

    await act(async () => {
      vi.advanceTimersByTime(10000);
    });

    expect((screen.getByRole('button', { name: /Run 7-Stage Diagnostic/i }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('prevents probing disabled routes with clear notice', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: [ROUTES[1]], nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });

    render(<DiagnosticsView role="gateway" status={{ ...CLIENT_STATUS, role: 'gateway' }} apiClient={client} />);

    await waitFor(() =>
      expect(screen.getByText(/is disabled/i)).toBeTruthy(),
    );
    expect((screen.getByRole('button', { name: /Run 7-Stage Diagnostic/i }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('includes errorCode and correlationId in stale-snapshot banner when route refresh fails', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: ROUTES, nextCursor: null }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:INTERNAL_ERROR',
            title: 'Backend unavailable',
            status: 503,
            detail: 'Host busy',
            code: 'INTERNAL_ERROR',
            correlationId: '55556666-7777-8888-9999-000011112222',
          },
          503,
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<DiagnosticsView role="client" status={CLIENT_STATUS} apiClient={client} />);
    await screen.findByLabelText(/Select Local Mapping/i);

    fireEvent.click(screen.getByRole('button', { name: /Refresh Local Mappings/i }));
    const staleBanner = await screen.findByText(/\[STALE\]/i);
    expect(staleBanner.textContent).toContain('INTERNAL_ERROR');
    expect(staleBanner.textContent).toContain('55556666-7777-8888-9999-000011112222');
  });
});
