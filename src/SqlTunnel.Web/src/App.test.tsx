import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { App } from './App';
import { SqlTunnelApiClient, ApiProblemError } from './api/client';
import { API_OPERATIONS, type Status } from './api/generated';

const SAMPLE_STATUS: Status = {
  role: 'client',
  version: '2.0.0',
  instanceId: 'default',
  revision: 1,
  serviceState: 'running',
  readiness: 'ready',
  managementHealthy: true,
  auditHealthy: true,
  loggingHealthy: true,
  startedAt: '2026-11-24T10:00:00Z',
  observedAt: '2026-11-24T10:01:00Z',
  activeSessions: 0,
  pendingSessions: 0,
  bytesUp: 0,
  bytesDown: 0,
  features: {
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
  },
  canMutate: true,
};

describe('SqlTunnel.Web foundation', () => {
  it('exposes all 17 OpenAPI operations and mounts AppShell', () => {
    expect(Object.keys(API_OPERATIONS)).toHaveLength(17);
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ role: 'client', revision: 1, features: SAMPLE_STATUS.features, routes: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<App client={client} statusOverride={SAMPLE_STATUS} />);
    expect(screen.getByRole('navigation')).toBeTruthy();
  });

  it('fetches CSRF token and sends X-CSRF-Token with credentials on mutations', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'csrf-token-0123456789' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            correlationId: '00112233-4455-6677-8899-aabbccddeeff',
            routeId: 'sql-a',
            observedAt: '2026-11-24T12:00:00Z',
            stages: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const diag = await client.testRoute('sql-a');

    expect(diag.routeId).toBe('sql-a');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondCallInit = fetchMock.mock.calls[1]?.[1];
    expect(secondCallInit?.credentials).toBe('include');
    expect((secondCallInit?.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-token-0123456789');
  });

  it('parses RFC 9457 Problem responses into ApiProblemError', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          type: 'urn:sqltunnel:error:REVISION_MISMATCH',
          title: 'Revision mismatch',
          status: 412,
          detail: 'Stale revision',
          code: 'REVISION_MISMATCH',
          correlationId: '00112233-4455-6677-8899-aabbccddeeff',
        }),
        { status: 412, headers: { 'Content-Type': 'application/problem+json' } },
      ),
    );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    await expect(client.getStatus()).rejects.toBeInstanceOf(ApiProblemError);
  });

  it('refreshes CSRF token and retries once on 403 ACCESS_DENIED / CSRF failure for JSON mutations', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'stale-csrf-token' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:ACCESS_DENIED',
            title: 'Access denied',
            status: 403,
            detail: 'CSRF_INVALID: Anti-CSRF token is expired.',
            code: 'ACCESS_DENIED',
            correlationId: '11112222-3333-4444-5555-666677778888',
          }),
          { status: 403, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'fresh-csrf-token' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            correlationId: '00112233-4455-6677-8899-aabbccddeeff',
            routeId: 'sql-a',
            observedAt: '2026-11-24T12:00:00Z',
            stages: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const diag = await client.testRoute('sql-a');

    expect(diag.routeId).toBe('sql-a');
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect((fetchMock.mock.calls[1]?.[1]?.headers as Record<string, string>)['X-CSRF-Token']).toBe(
      'stale-csrf-token',
    );
    expect((fetchMock.mock.calls[3]?.[1]?.headers as Record<string, string>)['X-CSRF-Token']).toBe(
      'fresh-csrf-token',
    );
  });

  it('refreshes CSRF token and retries once for binary ZIP exports and stops after one retry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'stale-export-csrf' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:ACCESS_DENIED',
            title: 'CSRF invalid',
            status: 403,
            detail: 'CSRF_INVALID',
            code: 'ACCESS_DENIED',
            correlationId: 'aaaa2222-3333-4444-5555-666677778888',
          }),
          { status: 403, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'fresh-export-csrf' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response('zip-ok', {
          status: 200,
          headers: {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="support-retry.zip"',
          },
        }),
      )
      // Second call (exportAudit) fails twice with 403 and must not loop forever
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:ACCESS_DENIED',
            title: 'Access denied',
            status: 403,
            detail: 'CSRF_INVALID',
            code: 'ACCESS_DENIED',
            correlationId: 'bbbb2222-3333-4444-5555-666677778888',
          }),
          { status: 403, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ token: 'fresh-export-csrf-2' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            type: 'urn:sqltunnel:error:ACCESS_DENIED',
            title: 'Access denied',
            status: 403,
            detail: 'Admin required',
            code: 'ACCESS_DENIED',
            correlationId: 'cccc2222-3333-4444-5555-666677778888',
          }),
          { status: 403, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    const support = await client.exportSupport();
    expect(support.filename).toBe('support-retry.zip');
    expect(support.sizeBytes).toBe(6);
    expect((fetchMock.mock.calls[3]?.[1]?.headers as Record<string, string>)['X-CSRF-Token']).toBe(
      'fresh-export-csrf',
    );

    await expect(client.exportAudit()).rejects.toBeInstanceOf(ApiProblemError);
    expect(fetchMock).toHaveBeenCalledTimes(7);
  });
});
