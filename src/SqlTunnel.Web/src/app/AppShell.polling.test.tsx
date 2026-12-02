import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';
import { AppShell } from './AppShell';
import { SqlTunnelApiClient } from '../api/client';
import type { Features, Status } from '../api/generated';

const DEFAULT_FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: false,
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
    revision: 4,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T09:00:00Z',
    observedAt: '2026-11-24T10:00:00Z',
    activeSessions: 2,
    pendingSessions: 0,
    bytesUp: 1024,
    bytesDown: 4096,
    features: DEFAULT_FEATURES,
    canMutate: true,
    ...overrides,
  };
}

function setVisibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', {
    configurable: true,
    get: () => state,
  });
  document.dispatchEvent(new Event('visibilitychange'));
}

describe('AppShell polling visibility & deduplication (PERF-005)', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
  });

  it('pauses status polling while tab is hidden and resumes cleanly on visible without duplicate calls', async () => {
    vi.useFakeTimers();

    const fetchMock = vi.fn<typeof fetch>(async () => {
      return new Response(JSON.stringify(makeStatus()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(
      <AppShell
        client={client}
        renderView={(_tab, ctx) => <div data-testid="rev">{ctx.status?.revision ?? 'none'}</div>}
      />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('rev').textContent).toBe('4');

    // Active visible cadence: 3s poll
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Switch tab hidden: polling pauses completely
    await act(async () => {
      setVisibility('hidden');
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Return visible after 30s elapsed -> immediately refreshes once without duplicate burst
    await act(async () => {
      setVisibility('visible');
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);

    // Rapid hidden -> visible flip within 500ms respects active cadence instead of bursting
    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
      setVisibility('hidden');
      setVisibility('visible');
      await Promise.resolve();
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_500);
    });
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('coalesces overlapping refreshStatus calls when a status poll is already in flight', async () => {
    vi.useFakeTimers();

    let resolveSecond!: (res: Response) => void;
    const secondPromise = new Promise<Response>((resolve) => {
      resolveSecond = resolve;
    });

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(makeStatus({ revision: 1 })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockReturnValueOnce(secondPromise);

    let capturedRefresh: (() => Promise<void>) | null = null;
    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });

    render(
      <AppShell
        client={client}
        renderView={(_tab, ctx) => {
          capturedRefresh = ctx.refreshStatus;
          return <div data-testid="rev">{ctx.status?.revision ?? 'none'}</div>;
        }}
      />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Trigger 3s scheduled poll so second fetch is in flight
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Concurrent manual refresh calls reuse the in-flight request instead of firing duplicates
    let r1Resolved = false;
    let r2Resolved = false;
    const p1 = capturedRefresh!().then(() => {
      r1Resolved = true;
    });
    const p2 = capturedRefresh!().then(() => {
      r2Resolved = true;
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(r1Resolved).toBe(false);
    expect(r2Resolved).toBe(false);

    await act(async () => {
      resolveSecond(
        new Response(JSON.stringify(makeStatus({ revision: 2 })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
      await Promise.all([p1, p2]);
    });

    expect(r1Resolved).toBe(true);
    expect(r2Resolved).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('rev').textContent).toBe('2');
  });
});
