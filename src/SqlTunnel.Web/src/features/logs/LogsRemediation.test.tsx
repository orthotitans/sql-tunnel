import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../api/client';
import type { Features, LogEvent, Status } from '../../api/generated';
import { LogsView, buildStableLogRowKey } from './LogsView';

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

const BASE_STATUS: Status = {
  role: 'gateway',
  version: '2.0.0',
  instanceId: 'gw-01',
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

const LOG_EVENTS: LogEvent[] = [
  {
    timestamp: '2026-11-24T01:10:00Z',
    eventId: 'tls.handshake.failed',
    level: 'error',
    message: 'Handshake failed on sql-a',
    routeId: 'sql-a',
    correlationId: 'aaaa1111-2222-3333-4444-555555555555',
    errorCode: 'TLS_VALIDATION_FAILED',
  },
  {
    timestamp: '2026-11-24T01:09:00Z',
    eventId: 'relay.session.opened',
    level: 'info',
    message: 'Session forwarding started on sql-b',
    routeId: 'sql-b',
    correlationId: 'bbbb1111-2222-3333-4444-555555555555',
    errorCode: null,
  },
  {
    timestamp: '2026-11-24T01:05:00Z',
    eventId: 'auth.grant.checked',
    level: 'info',
    message: 'Grant verified on sql-c',
    routeId: 'sql-c',
    correlationId: 'cccc1111-2222-3333-4444-555555555555',
    errorCode: null,
  },
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('WEB-003 LogsView remediations', () => {
  it('preserves expanded row state across client-side filtering without relying on array index', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: LOG_EVENTS, nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={BASE_STATUS} apiClient={client} />);

    await screen.findByText('relay.session.opened');

    // Verify all log table column headers expose scope="col"
    const columnHeaders = screen.getAllByRole('columnheader');
    expect(columnHeaders.length).toBe(6);
    for (const th of columnHeaders) {
      expect(th.getAttribute('scope')).toBe('col');
    }

    // Expand the second row (index 1: relay.session.opened)
    const inspectButtons = screen.getAllByRole('button', { name: /Inspect JSON/i });
    expect(inspectButtons).toHaveLength(3);
    fireEvent.click(inspectButtons[1]!);

    const expandedPre = screen.getByLabelText(/Read-only JSON payload for relay\.session\.opened/i);
    expect(expandedPre.textContent).toContain('bbbb1111-2222-3333-4444-555555555555');

    // Filter down so relay.session.opened shifts from index 1 -> index 0
    fireEvent.change(screen.getByLabelText(/Category/i), { target: { value: 'relay' } });

    expect(screen.queryByText('tls.handshake.failed')).toBeNull();
    expect(screen.getByText('relay.session.opened')).toBeTruthy();
    expect(
      screen.getByLabelText(/Read-only JSON payload for relay\.session\.opened/i),
    ).toBeTruthy();
    expect(screen.getByRole('button', { name: /Hide JSON/i })).toBeTruthy();

    // Verify helper does not match identical vs distinct occurrences
    expect(buildStableLogRowKey(LOG_EVENTS[0]!, 0)).not.toBe(
      buildStableLogRowKey(LOG_EVENTS[1]!, 0),
    );
    expect(buildStableLogRowKey(LOG_EVENTS[0]!, 0)).not.toBe(
      buildStableLogRowKey(LOG_EVENTS[0]!, 1),
    );
  });

  it('validates and wires from/to UTC timestamp filters to listLogs and clears them on Clear', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: LOG_EVENTS, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ items: [LOG_EVENTS[1]], nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ items: LOG_EVENTS, nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={BASE_STATUS} apiClient={client} />);

    await screen.findByText('tls.handshake.failed');

    const fromInput = screen.getByLabelText(/From \(UTC\)/i) as HTMLInputElement;
    const toInput = screen.getByLabelText(/To \(UTC\)/i) as HTMLInputElement;

    // Invalid timestamp shows validation alert without calling API
    fireEvent.change(fromInput, { target: { value: 'not-a-timestamp' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply Filters/i }));
    expect(await screen.findByTestId('logs-filter-error')).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Inverted range (from > to) shows validation alert without calling API
    fireEvent.change(fromInput, { target: { value: '2026-11-24T02:00:00Z' } });
    fireEvent.change(toInput, { target: { value: '2026-11-24T01:00:00Z' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply Filters/i }));
    expect(await screen.findByTestId('logs-filter-error')).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Valid UTC range queries listLogs with from & to
    fireEvent.change(fromInput, { target: { value: '2026-11-24T01:06:00Z' } });
    fireEvent.change(toInput, { target: { value: '2026-11-24T01:09:30Z' } });
    fireEvent.click(screen.getByRole('button', { name: /Apply Filters/i }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const filteredUrl = String(fetchMock.mock.calls[1]?.[0]);
    expect(filteredUrl).toContain('from=2026-11-24T01%3A06%3A00Z');
    expect(filteredUrl).toContain('to=2026-11-24T01%3A09%3A30Z');
    expect(screen.queryByTestId('logs-filter-error')).toBeNull();
    expect(screen.getByText('relay.session.opened')).toBeTruthy();

    // Clear resets from & to and re-queries without them
    fireEvent.click(screen.getByRole('button', { name: /Clear/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    expect(fromInput.value).toBe('');
    expect(toInput.value).toBe('');
    const clearedUrl = String(fetchMock.mock.calls[2]?.[0]);
    expect(clearedUrl).not.toContain('from=');
    expect(clearedUrl).not.toContain('to=');
  });
});
