import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { Session, Status } from '../../../src/api/generated';
import { SessionsView, formatBytes, formatDuration } from '../../../src/features/sessions';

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
  {
    id: '22222222-2222-2222-2222-222222222222',
    correlationId: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    routeId: 'sql-b',
    identityId: 'workstation-02',
    state: 'connecting',
    startedAt: '2026-11-24T09:04:45Z',
    bytesUp: 512,
    bytesDown: 0,
  },
];

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('SessionsView', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders active sessions, formatted bytes, duration, and global session utilization bar', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.includes('/sessions')) {
        return jsonResponse({ items: sampleSessions, nextCursor: 'cursor-2' });
      }
      if (url.endsWith('/config')) {
        return jsonResponse({
          role: 'gateway',
          revision: 5,
          limits: { maxSessions: 100 },
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SessionsView role="gateway" status={makeStatus()} client={client} />);

    const row1 = await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    expect(within(row1).getByText('2.00 KiB')).toBeTruthy();
    expect(within(row1).getByText('1.00 MiB')).toBeTruthy();
    expect(within(row1).getByText('2m 0s')).toBeTruthy();
    expect(screen.getByText(/2 active \/ 100 max \(2%\)/)).toBeTruthy();
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('2');

    // Filter by routeId
    fireEvent.change(screen.getByLabelText('Route ID'), { target: { value: 'sql-b' } });
    expect(screen.queryByTestId('session-row-11111111-1111-1111-1111-111111111111')).toBeNull();
    expect(screen.getByTestId('session-row-22222222-2222-2222-2222-222222222222')).toBeTruthy();
  });

  it('supports cursor pagination (Next Page / Previous Page)', async () => {
    const page2Session: Session = {
      id: '33333333-3333-3333-3333-333333333333',
      correlationId: 'cccccccc-cccc-cccc-cccc-cccccccccccc',
      routeId: 'sql-c',
      identityId: 'workstation-03',
      state: 'forwarding',
      startedAt: '2026-11-24T09:00:00Z',
      bytesUp: 100,
      bytesDown: 200,
    };

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.includes('cursor=page-2')) {
        return jsonResponse({ items: [page2Session], nextCursor: null });
      }
      if (url.includes('/sessions')) {
        return jsonResponse({ items: sampleSessions, nextCursor: 'page-2' });
      }
      if (url.endsWith('/config')) {
        return jsonResponse({ role: 'gateway', revision: 5, limits: { maxSessions: 100 } });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SessionsView role="gateway" status={makeStatus()} client={client} />);

    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    fireEvent.click(screen.getByRole('button', { name: 'Next Page' }));
    expect(await screen.findByTestId('session-row-33333333-3333-3333-3333-333333333333')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Previous Page' }));
    expect(await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111')).toBeTruthy();
  });

  it('confirms and terminates a session via terminateSession (MGT-04)', async () => {
    let terminated = false;
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.includes('/sessions/11111111-1111-1111-1111-111111111111/terminate') && init?.method === 'POST') {
        terminated = true;
        return jsonResponse({ correlationId: 'dddddddd-dddd-dddd-dddd-dddddddddddd', outcome: 'completed' });
      }
      if (url.includes('/sessions')) {
        return jsonResponse({
          items: terminated ? [sampleSessions[1]] : sampleSessions,
          nextCursor: null,
        });
      }
      if (url.endsWith('/config')) {
        return jsonResponse({ role: 'gateway', revision: 5, limits: { maxSessions: 100 } });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SessionsView role="gateway" status={makeStatus()} client={client} />);

    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    fireEvent.click(
      screen.getByRole('button', { name: 'Terminate session 11111111-1111-1111-1111-111111111111' }),
    );

    const dialog = screen.getByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm Terminate' }));

    await waitFor(() => expect(terminated).toBe(true));
    await waitFor(() =>
      expect(screen.queryByTestId('session-row-11111111-1111-1111-1111-111111111111')).toBeNull(),
    );
    expect(screen.getByTestId('session-row-22222222-2222-2222-2222-222222222222')).toBeTruthy();
  });

  it('handles 403 ACCESS_DENIED gracefully on session termination and hides terminate for operator role', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.includes('/sessions/11111111-1111-1111-1111-111111111111/terminate') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:ACCESS_DENIED',
            title: 'Access denied',
            status: 403,
            detail: 'Operator cannot terminate sessions',
            code: 'ACCESS_DENIED',
            correlationId: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee',
          }),
          { status: 403, headers: { 'Content-Type': 'application/problem+json' } },
        );
      }
      if (url.includes('/sessions')) {
        return jsonResponse({ items: sampleSessions, nextCursor: null });
      }
      if (url.endsWith('/config')) {
        return jsonResponse({ role: 'gateway', revision: 5, limits: { maxSessions: 100 } });
      }
      if (url.endsWith('/csrf')) {
        return jsonResponse({ token: 'csrf-token-0123456789' });
      }
      throw new Error(`Unexpected request: ${url}`);
    });

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SessionsView role="gateway" status={makeStatus()} client={client} />);

    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    fireEvent.click(
      screen.getByRole('button', { name: 'Terminate session 11111111-1111-1111-1111-111111111111' }),
    );
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Confirm Terminate' }));

    expect(await screen.findByText(/Permission denied \(ACCESS_DENIED\)/i)).toBeTruthy();

    cleanup();
    render(<SessionsView role="client" status={makeStatus({ role: 'client', canMutate: false })} client={client} />);
    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    expect(screen.queryByRole('button', { name: /Terminate/i })).toBeNull();
  });

  it('formats bytes and durations accurately', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.50 KiB');
    expect(formatDuration('2026-11-24T09:00:00Z', new Date('2026-11-24T10:02:05Z').getTime())).toBe('1h 2m 5s');
  });

  it('traps Tab and Shift+Tab across Close, Cancel, and Confirm Terminate inside TerminateSessionModal', async () => {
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
    render(<SessionsView role="gateway" status={makeStatus()} client={client} />);

    await screen.findByTestId('session-row-11111111-1111-1111-1111-111111111111');
    const triggerBtn = screen.getByRole('button', {
      name: 'Terminate session 11111111-1111-1111-1111-111111111111',
    });
    fireEvent.click(triggerBtn);

    const dialog = screen.getByRole('dialog');
    const closeBtn = within(dialog).getByRole('button', { name: 'Close terminate dialog' });
    const cancelBtn = within(dialog).getByRole('button', { name: 'Cancel' });
    const confirmBtn = within(dialog).getByRole('button', { name: 'Confirm Terminate' });

    expect(document.activeElement).toBe(cancelBtn);

    // Shift+Tab from first (Close) wraps to Confirm Terminate
    closeBtn.focus();
    fireEvent.keyDown(document, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(confirmBtn);

    // Tab from last (Confirm Terminate) wraps to Close
    fireEvent.keyDown(document, { key: 'Tab' });
    expect(document.activeElement).toBe(closeBtn);
  });
});
