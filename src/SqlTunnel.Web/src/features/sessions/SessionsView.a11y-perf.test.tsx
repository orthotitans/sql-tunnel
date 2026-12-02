import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../api/client';
import type { Session, Status } from '../../api/generated';
import { SessionsView } from './SessionsView';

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
    observedAt: '2026-11-24T09:05:00Z',
    activeSessions: 2,
    pendingSessions: 1,
    bytesUp: 2048,
    bytesDown: 8192,
    features: {
      multipleGateways: false,
      webSocket: false,
      networkChangeMonitoring: false,
      ipv6: false,
      drain: true,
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
    },
    canMutate: true,
    ...overrides,
  };
}

const sampleSessions: Session[] = [
  {
    id: '11111111-1111-1111-1111-111111111111',
    correlationId: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    routeId: 'sql-a',
    identityId: 'workstation-01',
    state: 'forwarding',
    startedAt: '2026-11-24T09:03:00Z',
    bytesUp: 2048,
    bytesDown: 1048576,
  },
];

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('SessionsView PERF-005 & A11Y-002', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
  });

  it('caches maxSessions from getConfig() keyed by status.revision and pauses polling when hidden', async () => {
    vi.useFakeTimers();

    let sessionCalls = 0;
    let configCalls = 0;
    let currentRev = 5;
    let currentMaxSessions = 100;

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.includes('/sessions')) {
        sessionCalls += 1;
        return jsonResponse({ items: sampleSessions, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        configCalls += 1;
        return jsonResponse({
          role: 'gateway',
          revision: currentRev,
          limits: { maxSessions: currentMaxSessions },
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const { rerender } = render(
      <SessionsView role="gateway" status={makeStatus({ revision: 5 })} client={client} />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(sessionCalls).toBe(1);
    expect(configCalls).toBe(1);
    expect(screen.getByText(/2 active \/ 100 max/)).toBeTruthy();

    // Subsequent 3s polls at the same revision must NOT call getConfig()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(sessionCalls).toBe(3);
    expect(configCalls).toBe(1);

    // Revision changes to 6 -> getConfig() runs once and updates maxSessions
    currentRev = 6;
    currentMaxSessions = 250;
    rerender(<SessionsView role="gateway" status={makeStatus({ revision: 6 })} client={client} />);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(sessionCalls).toBe(4);
    expect(configCalls).toBe(2);
    expect(screen.getByText(/2 active \/ 250 max/)).toBeTruthy();

    // Another 3s poll at revision 6 uses cached maxSessions (no extra getConfig)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(sessionCalls).toBe(5);
    expect(configCalls).toBe(2);

    // Hidden tab pauses SessionsView polling completely
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(15_000);
    });
    expect(sessionCalls).toBe(5);
    expect(configCalls).toBe(2);

    // Visible resumes cleanly
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(sessionCalls).toBe(6);
    expect(configCalls).toBe(2);
  });

  it('sets scope="col" consistently on every table header cell in admin and operator modes (A11Y-002)', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.includes('/sessions')) {
        return jsonResponse({ items: sampleSessions, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse({ role: 'gateway', revision: 5, limits: { maxSessions: 100 } });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SessionsView role="gateway" status={makeStatus({ canMutate: true })} client={client} />);
    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');

    const adminHeaders = screen.getAllByRole('columnheader');
    expect(adminHeaders).toHaveLength(10);
    for (const th of adminHeaders) {
      expect(th.getAttribute('scope')).toBe('col');
    }

    cleanup();
    render(<SessionsView role="client" status={makeStatus({ role: 'client', canMutate: false })} client={client} />);
    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');

    const operatorHeaders = screen.getAllByRole('columnheader');
    expect(operatorHeaders).toHaveLength(9);
    for (const th of operatorHeaders) {
      expect(th.getAttribute('scope')).toBe('col');
    }
  });
});
