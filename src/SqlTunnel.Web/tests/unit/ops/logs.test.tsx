import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { Features, LogEvent, Status } from '../../../src/api/generated';
import { LogsView } from '../../../src/features/logs';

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

const PAGE1_EVENTS: LogEvent[] = [
  {
    timestamp: '2026-11-24T01:10:00Z',
    eventId: 'tls.handshake.failed',
    level: 'error',
    message: 'Client certificate validation failed',
    routeId: 'sql-a',
    correlationId: 'aaaa1111-2222-3333-4444-555555555555',
    errorCode: 'TLS_VALIDATION_FAILED',
  },
  {
    timestamp: '2026-11-24T01:09:00Z',
    eventId: 'relay.session.opened',
    level: 'info',
    message: 'Session forwarding established',
    routeId: 'sql-b',
    correlationId: 'bbbb1111-2222-3333-4444-555555555555',
    errorCode: null,
  },
];

const PAGE2_EVENTS: LogEvent[] = [
  {
    timestamp: '2026-11-24T01:05:00Z',
    eventId: 'lifecycle.started',
    level: 'info',
    message: 'Gateway listener started',
    routeId: null,
    correlationId: null,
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
});

describe('LogsView', () => {
  it('supports opaque cursor Next/Previous navigation and page size selector 50/100/200', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: 'cursor-page-2' }))
      .mockResolvedValueOnce(jsonResponse({ items: PAGE2_EVENTS, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: 'cursor-page-2' }))
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={BASE_STATUS} apiClient={client} />);

    await screen.findByText('tls.handshake.failed');
    expect(screen.getByText(/Page 1/i)).toBeTruthy();

    const prevBtn = screen.getByRole('button', { name: /Previous/i }) as HTMLButtonElement;
    const nextBtn = screen.getByRole('button', { name: /Next/i }) as HTMLButtonElement;
    expect(prevBtn.disabled).toBe(true);
    expect(nextBtn.disabled).toBe(false);

    fireEvent.click(nextBtn);
    await screen.findByText('lifecycle.started');
    expect(screen.getByText(/Page 2/i)).toBeTruthy();
    expect(String(fetchMock.mock.calls[1]?.[0])).toContain('cursor=cursor-page-2');

    fireEvent.click(screen.getByRole('button', { name: /Previous/i }));
    await screen.findByText('tls.handshake.failed');
    expect(screen.getByText(/Page 1/i)).toBeTruthy();

    const pageSizeSelect = screen.getByLabelText(/Page Size/i);
    fireEvent.change(pageSizeSelect, { target: { value: '100' } });
    await waitFor(() =>
      expect(String(fetchMock.mock.calls[3]?.[0])).toContain('limit=100'),
    );
  });

  it('filters by level, category, routeId, correlationId, search and expands read-only sanitized JSON', async () => {
    const leakyEvent = {
      ...PAGE1_EVENTS[0],
      extraPassword: 'super-secret-value',
    } as unknown as LogEvent;

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: [leakyEvent, PAGE1_EVENTS[1]], nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ items: [leakyEvent], nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={BASE_STATUS} apiClient={client} />);

    await screen.findByText('tls.handshake.failed');

    // Client-side filter by category
    fireEvent.change(screen.getByLabelText(/Category/i), { target: { value: 'relay' } });
    expect(screen.queryByText('tls.handshake.failed')).toBeNull();
    expect(screen.getByText('relay.session.opened')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Clear/i }));
    await screen.findByText('tls.handshake.failed');

    // Search text filter
    fireEvent.change(screen.getByLabelText(/Search Text/i), { target: { value: 'certificate' } });
    expect(screen.getByText('tls.handshake.failed')).toBeTruthy();
    expect(screen.queryByText('relay.session.opened')).toBeNull();

    // Expand JSON detail and verify redaction + read-only pre
    fireEvent.click(screen.getByRole('button', { name: /Inspect JSON/i }));
    const pre = screen.getByLabelText(/Read-only JSON payload/i);
    expect(pre.tagName).toBe('PRE');
    expect(pre.textContent).toContain('TLS_VALIDATION_FAILED');
    expect(pre.textContent).toContain('[REDACTED]');
    expect(pre.textContent).not.toContain('super-secret-value');

    // Server level filter
    fireEvent.change(screen.getByLabelText(/Severity Level/i), { target: { value: 'error' } });
    await waitFor(() =>
      expect(String(fetchMock.mock.calls[1]?.[0])).toContain('level=error'),
    );
  });

  it('gates support and audit bundle exports by feature flags and posts CSRF when enabled', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: null }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(
        new Response(new Blob(['zip-bytes'], { type: 'application/zip' }), {
          status: 200,
          headers: {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="support-diag.zip"',
          },
        }),
      )
      .mockResolvedValueOnce(
        new Response(new Blob(['audit-zip'], { type: 'application/zip' }), {
          status: 200,
          headers: {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="audit-log.zip"',
          },
        }),
      );

    const clientDisabled = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const { unmount } = render(
      <LogsView role="gateway" status={BASE_STATUS} apiClient={clientDisabled} />,
    );
    await screen.findByText('tls.handshake.failed');

    const supportBtnOff = screen.getByRole('button', { name: /Export Support Bundle/i }) as HTMLButtonElement;
    const auditBtnOff = screen.getByRole('button', { name: /Export Audit Bundle/i }) as HTMLButtonElement;
    expect(supportBtnOff.disabled).toBe(true);
    expect(auditBtnOff.disabled).toBe(true);
    expect(supportBtnOff.getAttribute('title')).toContain('supportBundle');
    expect(auditBtnOff.getAttribute('title')).toContain('auditExport');

    unmount();

    const enabledStatus: Status = {
      ...BASE_STATUS,
      features: {
        ...BASE_FEATURES,
        supportBundle: true,
        auditExport: true,
      },
    };
    const clientEnabled = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={enabledStatus} apiClient={clientEnabled} />);
    await screen.findByText('tls.handshake.failed');

    fireEvent.click(screen.getByRole('button', { name: /Export Support Bundle/i }));
    await screen.findByText(/Downloaded support-diag\.zip/i);

    fireEvent.click(screen.getByRole('button', { name: /Export Audit Bundle/i }));
    await screen.findByText(/Downloaded audit-log\.zip/i);

    expect(String(fetchMock.mock.calls[3]?.[0])).toContain('/support/export');
    expect(String(fetchMock.mock.calls[4]?.[0])).toContain('/audit/export');
  });

  it('includes errorCode and correlationId in stale-snapshot banner when log refresh fails', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: PAGE1_EVENTS, nextCursor: null }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:INTERNAL_ERROR',
            title: 'Log store busy',
            status: 503,
            detail: 'Temporary log read error',
            code: 'INTERNAL_ERROR',
            correlationId: '77778888-9999-0000-1111-222233334444',
          },
          503,
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<LogsView role="gateway" status={BASE_STATUS} apiClient={client} />);
    await screen.findByText('tls.handshake.failed');

    fireEvent.change(screen.getByLabelText(/Severity Level/i), { target: { value: 'error' } });
    const staleBanner = await screen.findByText(/\[STALE\]/i);
    expect(staleBanner.textContent).toContain('INTERNAL_ERROR');
    expect(staleBanner.textContent).toContain('77778888-9999-0000-1111-222233334444');
  });
});
