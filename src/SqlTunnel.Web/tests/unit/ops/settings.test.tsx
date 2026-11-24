import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SqlTunnelApiClient } from '../../../src/api/client';
import type { CertificateSummary, ClientConfig, Features, Status } from '../../../src/api/generated';
import { SettingsView } from '../../../src/features/settings';

const BASE_FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: false,
  certificateAlerts: false,
  profileImportExport: true,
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
  role: 'client',
  version: '2.0.0',
  instanceId: 'default',
  revision: 3,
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

const SAMPLE_CLIENT_CONFIG: ClientConfig = {
  schemaVersion: 1,
  revision: 3,
  instanceId: 'default',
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
  features: BASE_FEATURES,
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
      certificate: {
        store: 'LocalMachine',
        fingerprintSha256: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC',
      },
      trust: {
        trustedRootFingerprints: ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
        revocationMode: 'Online',
      },
    },
  ],
  mappings: [
    {
      id: 'sql-a',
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
};

function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json',
      ...extraHeaders,
    },
  });
}

afterEach(() => {
  cleanup();
});

describe('SettingsView', () => {
  it('renders structured limits/features (P1 editable, P2 locked), runs validateConfig, and handles 409 CONFLICT reload prompt', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(SAMPLE_CLIENT_CONFIG, 200, { ETag: '"3"' }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(jsonResponse({ valid: true, fieldErrors: [], candidate: SAMPLE_CLIENT_CONFIG }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:CONFLICT',
            title: 'Conflict',
            status: 409,
            detail: 'Revision conflict on If-Match "3".',
            code: 'CONFLICT',
            correlationId: '99999999-2222-3333-4444-555555555555',
          },
          409,
        ),
      )
      .mockResolvedValueOnce(jsonResponse({ ...SAMPLE_CLIENT_CONFIG, revision: 4 }, 200, { ETag: '"4"' }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="client" status={BASE_STATUS} apiClient={client} />);

    const maxSessionsInput = (await screen.findByLabelText(/Max Concurrent Sessions/i)) as HTMLInputElement;
    expect(maxSessionsInput.value).toBe('100');

    // Verify P2 flag is locked & marked NOT AUTHORIZED
    const secondaryGw = screen.getByLabelText(/Secondary Gateway Failover/i) as HTMLInputElement;
    expect(secondaryGw.disabled).toBe(true);
    expect(screen.getAllByText(/P2 — NOT AUTHORIZED/i).length).toBeGreaterThanOrEqual(1);

    // Edit limit and run dry-run validate
    fireEvent.change(maxSessionsInput, { target: { value: '150' } });
    fireEvent.click(screen.getByRole('button', { name: /Validate \(Dry Run\)/i }));
    await screen.findByText(/Dry-run validation passed/i);

    // Save -> 409 conflict
    fireEvent.click(screen.getByRole('button', { name: /Save Configuration/i }));
    await screen.findByText(/CONFLICT \/ REVISION MISMATCH/i);

    // Verify If-Match header was sent
    const putHeaders = fetchMock.mock.calls[3]?.[1]?.headers as Record<string, string>;
    expect(putHeaders['If-Match']).toBe('"3"');

    // Unsaved draft value is preserved during conflict
    expect((screen.getByLabelText(/Max Concurrent Sessions/i) as HTMLInputElement).value).toBe('150');

    // Reload latest config
    fireEvent.click(screen.getByRole('button', { name: /Reload Latest Config/i }));
    await waitFor(() =>
      expect((screen.getByLabelText(/Max Concurrent Sessions/i) as HTMLInputElement).value).toBe('100'),
    );
    expect(screen.getByText('"4"')).toBeTruthy();
  });

  it('displays SEC-12 certificate inventory with non-color-only expiry banners for expired, <=7d critical, and <=30d warning', async () => {
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;
    const certs: CertificateSummary[] = [
      {
        fingerprintSha256: '1'.repeat(64),
        store: 'LocalMachine',
        subject: 'CN=expired-gateway',
        notBefore: new Date(now - 60 * dayMs).toISOString(),
        notAfter: new Date(now - 2 * dayMs).toISOString(),
        hasAccessibleKey: true,
        eligible: false,
        eku: ['1.3.6.1.5.5.7.3.1'],
        san: ['gateway.internal.example'],
        configured: true,
      },
      {
        fingerprintSha256: '2'.repeat(64),
        store: 'LocalMachine',
        subject: 'CN=critical-client',
        notBefore: new Date(now - 30 * dayMs).toISOString(),
        notAfter: new Date(now + 4 * dayMs).toISOString(),
        hasAccessibleKey: true,
        eligible: true,
        eku: ['1.3.6.1.5.5.7.3.2'],
        san: ['workstation-01'],
        configured: false,
      },
      {
        fingerprintSha256: '3'.repeat(64),
        store: 'CurrentUser',
        subject: 'CN=warning-client',
        notBefore: new Date(now - 30 * dayMs).toISOString(),
        notAfter: new Date(now + 20 * dayMs).toISOString(),
        hasAccessibleKey: false,
        eligible: false,
        eku: ['1.3.6.1.5.5.7.3.2'],
        san: ['workstation-02'],
        configured: false,
      },
    ];

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(SAMPLE_CLIENT_CONFIG, 200, { ETag: '"3"' }))
      .mockResolvedValueOnce(jsonResponse({ items: certs, nextCursor: null }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="client" status={BASE_STATUS} apiClient={client} />);

    fireEvent.click(screen.getByRole('tab', { name: /Certificates/i }));
    await screen.findByText('CN=expired-gateway');

    const banner = screen.getByTestId('cert-expiry-banner');
    expect(banner.textContent).toContain('1 expired');
    expect(banner.textContent).toContain('1 critical (<=7 days)');
    expect(banner.textContent).toContain('1 warning (<=30 days)');

    const expiredCard = screen.getByTestId(`cert-card-${'1'.repeat(64)}`);
    expect(expiredCard.textContent).toContain('EXPIRED');
    expect(expiredCard.textContent).toContain('Configured');
    expect(expiredCard.textContent).toContain('gateway.internal.example');
    expect(expiredCard.textContent).toContain('1.3.6.1.5.5.7.3.1');

    const criticalCard = screen.getByTestId(`cert-card-${'2'.repeat(64)}`);
    expect(criticalCard.textContent).toContain('CRITICAL');

    const warningCard = screen.getByTestId(`cert-card-${'3'.repeat(64)}`);
    expect(warningCard.textContent).toContain('WARNING');
  });

  it('supports CFG-07 profile export and mandatory previewImport diff table before putConfig commit', async () => {
    const importedCandidate: ClientConfig = {
      ...SAMPLE_CLIENT_CONFIG,
      limits: {
        ...SAMPLE_CLIENT_CONFIG.limits,
        maxSessions: 200,
      },
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(SAMPLE_CLIENT_CONFIG, 200, { ETag: '"3"' }))
      .mockResolvedValueOnce(jsonResponse(SAMPLE_CLIENT_CONFIG))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(jsonResponse({ valid: true, fieldErrors: [], candidate: importedCandidate }))
      .mockResolvedValueOnce(jsonResponse({ ...importedCandidate, revision: 4 }, 200, { ETag: '"4"' }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="client" status={BASE_STATUS} apiClient={client} />);

    await screen.findByLabelText(/Max Concurrent Sessions/i);
    fireEvent.click(screen.getByRole('tab', { name: /Profile Import \/ Export/i }));

    // Export sanitized profile
    fireEvent.click(screen.getByRole('button', { name: /Export Profile/i }));
    await screen.findByLabelText(/Exported sanitized profile JSON/i);

    // Paste imported JSON & preview
    fireEvent.change(screen.getByLabelText(/Profile JSON Candidate/i), {
      target: { value: JSON.stringify(importedCandidate) },
    });
    fireEvent.click(screen.getByRole('button', { name: /Preview Import/i }));

    await screen.findByTestId('import-diff-section');
    const diffTable = screen.getByRole('table', { name: /Import configuration diff/i });
    expect(diffTable.textContent).toContain('limits.maxSessions');
    expect(diffTable.textContent).toContain('MODIFIED');
    expect(diffTable.textContent).toContain('200');

    const applyBtn = screen.getByRole('button', { name: /Apply Imported Configuration/i }) as HTMLButtonElement;
    expect(applyBtn.disabled).toBe(true);

    fireEvent.click(screen.getByLabelText(/I have reviewed the diff/i));
    expect(applyBtn.disabled).toBe(false);

    fireEvent.click(applyBtn);
    await screen.findByText(/Imported configuration committed successfully/i);
  });

  it('supports Raw JSON editing, validation failure fieldErrors, and feature-disabled profile tab', async () => {
    const disabledStatus: Status = {
      ...BASE_STATUS,
      features: { ...BASE_FEATURES, profileImportExport: false },
    };
    const disabledConfig: ClientConfig = {
      ...SAMPLE_CLIENT_CONFIG,
      features: { ...BASE_FEATURES, profileImportExport: false },
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(disabledConfig, 200, { ETag: '"3"' }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(
        jsonResponse({
          valid: false,
          fieldErrors: [{ field: 'limits.maxSessions', message: 'Must be <= 1000' }],
          candidate: null,
        }),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="client" status={disabledStatus} apiClient={client} />);

    await screen.findByLabelText(/Max Concurrent Sessions/i);
    fireEvent.click(screen.getByRole('button', { name: /Raw JSON/i }));

    const textarea = screen.getByLabelText(/Raw Configuration JSON/i) as HTMLTextAreaElement;
    const badLimits = {
      ...disabledConfig,
      limits: { ...disabledConfig.limits, maxSessions: 9999 },
    };
    fireEvent.change(textarea, { target: { value: JSON.stringify(badLimits) } });
    fireEvent.click(screen.getByRole('button', { name: /Validate \(Dry Run\)/i }));

    await screen.findByText(/Must be <= 1000/i);

    fireEvent.click(screen.getByRole('tab', { name: /Profile Import \/ Export/i }));
    expect(screen.getByText(/FEATURE DISABLED/i)).toBeTruthy();
  });

  it('allows clearing numeric inputs cleanly, disables Save when !isDirty, and surfaces 409/428 errors and confirmProduction on Profile Import', async () => {
    const importedCandidate: ClientConfig = {
      ...SAMPLE_CLIENT_CONFIG,
      features: { ...BASE_FEATURES, productionProtection: true },
      limits: { ...SAMPLE_CLIENT_CONFIG.limits, maxSessions: 175 },
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(SAMPLE_CLIENT_CONFIG, 200, { ETag: '"3"' }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(jsonResponse({ valid: true, fieldErrors: [], candidate: importedCandidate }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:PRECONDITION_REQUIRED',
            title: 'Production confirmation required',
            status: 428,
            detail: 'Confirm production-protected changes.',
            code: 'PRECONDITION_REQUIRED',
            correlationId: '42800000-1111-2222-3333-444455556666',
          },
          428,
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'urn:sqltunnel:error:CONFLICT',
            title: 'Conflict',
            status: 409,
            detail: 'Revision conflict on import.',
            code: 'CONFLICT',
            correlationId: '40900000-1111-2222-3333-444455556666',
          },
          409,
        ),
      )
      .mockResolvedValueOnce(jsonResponse({ ...SAMPLE_CLIENT_CONFIG, revision: 4 }, 200, { ETag: '"4"' }))
      .mockResolvedValueOnce(jsonResponse({ ...importedCandidate, revision: 5 }, 200, { ETag: '"5"' }));

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="client" status={BASE_STATUS} apiClient={client} />);

    const maxSessionsInput = (await screen.findByLabelText(/Max Concurrent Sessions/i)) as HTMLInputElement;
    const saveBtn = screen.getByRole('button', { name: /Save Configuration/i }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);

    // Clear numeric input to "" cleanly
    fireEvent.change(maxSessionsInput, { target: { value: '' } });
    expect(maxSessionsInput.value).toBe('');
    expect(saveBtn.disabled).toBe(true);

    // Restore original value -> still !isDirty
    fireEvent.change(maxSessionsInput, { target: { value: '100' } });
    expect(saveBtn.disabled).toBe(true);

    // Switch to Profile Import / Export
    fireEvent.click(screen.getByRole('tab', { name: /Profile Import \/ Export/i }));
    fireEvent.change(screen.getByLabelText(/Profile JSON Candidate/i), {
      target: { value: JSON.stringify(importedCandidate) },
    });
    fireEvent.click(screen.getByRole('button', { name: /Preview Import/i }));
    await screen.findByTestId('import-diff-section');

    fireEvent.click(screen.getByLabelText(/I have reviewed the diff/i));
    fireEvent.click(screen.getByRole('button', { name: /Apply Imported Configuration/i }));

    // 428 Precondition Required error renders visibly with correlationId
    const saveErrBanner = await screen.findByTestId('import-save-error-banner');
    expect(saveErrBanner.textContent).toContain('PRECONDITION_REQUIRED');
    expect(saveErrBanner.textContent).toContain('42800000-1111-2222-3333-444455556666');

    // Check confirmProduction and retry -> hits 409 Conflict with Reload action
    const confirmProdCheckbox = screen
      .getByTestId('import-confirm-production-row')
      .querySelector('input[type="checkbox"]') as HTMLInputElement;
    fireEvent.click(confirmProdCheckbox);
    fireEvent.click(screen.getByRole('button', { name: /Apply Imported Configuration/i }));

    const conflictBanner = await screen.findByTestId('import-conflict-banner');
    expect(conflictBanner.textContent).toContain('CONFLICT');
    expect(conflictBanner.textContent).toContain('40900000-1111-2222-3333-444455556666');

    // Verify X-Confirm-Production: true was sent
    const putHeaders = fetchMock.mock.calls[4]?.[1]?.headers as Record<string, string>;
    expect(putHeaders['X-Confirm-Production']).toBe('true');

    // Reload Latest Config and re-apply
    fireEvent.click(screen.getByRole('button', { name: /Reload Latest Config/i }));
    await waitFor(() => expect(screen.getByText(/"4"/)).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: /Apply Imported Configuration/i }));
    await screen.findByText(/Imported configuration committed successfully/i);
  });
});
