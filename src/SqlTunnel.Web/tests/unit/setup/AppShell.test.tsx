import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { AppShell } from '../../../src/app/AppShell';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { Features, Status } from '../../../src/api/generated';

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

describe('AppShell', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('renders role-aware navigation, landmarks, skip link, and keyboard arrow navigation', () => {
    const gatewayStatus = makeStatus({ role: 'gateway', canMutate: false });
    render(
      <AppShell
        statusOverride={gatewayStatus}
        renderView={(tab, ctx) => (
          <div data-testid="active-view">
            {tab}:{ctx.role}:{String(ctx.canMutate)}
          </div>
        )}
      />,
    );

    expect(screen.getByRole('banner')).toBeTruthy();
    expect(screen.getByRole('navigation', { name: 'Primary navigation' })).toBeTruthy();
    expect(screen.getByRole('main')).toBeTruthy();
    expect(screen.getByText('Skip to main content')).toBeTruthy();
    expect(screen.getByTestId('role-badge').textContent).toContain('Gateway');
    expect(screen.getByTestId('access-mode-badge').textContent).toContain('Read-Only Operator');

    const routesBtn = screen.getByRole('button', { name: 'Routes' });
    const overviewBtn = screen.getByRole('button', { name: 'Overview' });
    expect(overviewBtn.getAttribute('aria-current')).toBe('page');

    overviewBtn.focus();
    fireEvent.keyDown(overviewBtn, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(routesBtn);

    fireEvent.click(routesBtn);
    expect(routesBtn.getAttribute('aria-current')).toBe('page');
    expect(screen.getByTestId('active-view').textContent).toBe('routes:gateway:false');

    fireEvent.keyDown(routesBtn, { key: 'End' });
    const setupBtn = screen.getByRole('button', { name: 'Setup Wizard' });
    expect(document.activeElement).toBe(setupBtn);

    fireEvent.keyDown(setupBtn, { key: 'Home' });
    expect(document.activeElement).toBe(overviewBtn);
  });

  it('switches client navigation label to Mappings and toggles theme persisted in localStorage', () => {
    render(
      <AppShell
        statusOverride={makeStatus({ role: 'client' })}
        renderView={(tab) => <div data-testid="active-view">{tab}</div>}
      />,
    );

    expect(screen.getByTestId('role-badge').textContent).toContain('Client');
    expect(screen.getByRole('button', { name: 'Mappings' })).toBeTruthy();

    const themeBtn = screen.getByTestId('theme-toggle');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(themeBtn.getAttribute('aria-pressed')).toBe('false');

    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem('sqltunnel.theme')).toBe('dark');
    expect(themeBtn.getAttribute('aria-pressed')).toBe('true');

    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(window.localStorage.getItem('sqltunnel.theme')).toBe('light');
  });

  it('shows offline/stale banner without false green when subsequent status poll fails', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(makeStatus()), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockRejectedValueOnce(new TypeError('Failed to fetch'));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });

    render(
      <AppShell
        client={client}
        renderView={(_tab, ctx) => (
          <div data-testid="stale-flag">{String(ctx.isStale)}</div>
        )}
      />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByTestId('connection-pill').textContent).toContain('Ready');
    expect(screen.getByTestId('stale-flag').textContent).toBe('false');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });

    expect(screen.getByTestId('connection-pill').textContent).toContain('Offline');
    expect(screen.getByTestId('connection-pill').getAttribute('data-variant')).toBe('danger');
    expect(screen.getByTestId('offline-banner')).toBeTruthy();
    expect(screen.getByTestId('stale-flag').textContent).toBe('true');
  });
});
