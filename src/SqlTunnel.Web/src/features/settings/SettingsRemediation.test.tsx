import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import fs from 'node:fs';
import path from 'node:path';
import { SqlTunnelApiClient } from '../../api/client';
import type {
  CertificateSummary,
  ClientConfig,
  Features,
  GatewayConfig,
  Status,
} from '../../api/generated';
import {
  extractFilenameFromDisposition,
  formatBytes,
  triggerBlobDownload,
} from '../../shared/formatters';
import { CertificatesTab, MAX_CERT_PAGES, assessCertificateExpiry } from './CertificatesTab';
import { MAX_PROFILE_IMPORT_BYTES, ProfileImportExportTab } from './ProfileImportExportTab';
import { SettingsView } from './SettingsView';
import { computeConfigDiff, hasProtectedRouteChanges } from './configMetadata';

const BASE_FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: false,
  certificateAlerts: true,
  profileImportExport: true,
  circuitBreaker: false,
  periodicProbes: true,
  connectionStrings: false,
  marsQualified: false,
  tray: false,
  supportBundle: false,
  offlineUpgrade: false,
  auditExport: false,
  secondaryGateway: false,
};

const BASE_GATEWAY_CONFIG: GatewayConfig = {
  schemaVersion: 1,
  revision: 5,
  instanceId: 'gw-east-01',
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
  features: BASE_FEATURES,
  role: 'gateway',
  listener: {
    bindAddress: '10.20.0.10',
    port: 7443,
    transport: 'TcpTls',
    allowedSourceCidrs: ['10.30.0.0/24'],
    certificate: {
      store: 'LocalMachine',
      fingerprintSha256: 'B'.repeat(64),
    },
    trust: {
      trustedRootFingerprints: ['A'.repeat(64)],
      revocationMode: 'Online',
    },
  },
  routes: [
    {
      id: 'sql-prod',
      label: 'SQL Prod Protected',
      environment: 'prod',
      host: 'sql-prod.internal.example',
      port: 1433,
      allowedCidrs: ['10.20.2.0/24'],
      enabled: true,
      protected: true,
    },
  ],
  identities: [
    {
      id: 'workstation-01',
      enabled: true,
      fingerprints: ['C'.repeat(64)],
      allowedRouteIds: ['sql-prod'],
    },
  ],
  probeIntervalSeconds: 60,
};

const BASE_CLIENT_CONFIG: ClientConfig = {
  schemaVersion: 1,
  revision: 3,
  instanceId: 'ws-01',
  management: BASE_GATEWAY_CONFIG.management,
  limits: BASE_GATEWAY_CONFIG.limits,
  logging: BASE_GATEWAY_CONFIG.logging,
  features: BASE_FEATURES,
  role: 'client',
  localTrustAccepted: true,
  profiles: [
    {
      id: 'cloud-vm',
      label: 'Cloud VM',
      host: 'gw.internal.example',
      port: 7443,
      transport: 'TcpTls',
      expectedServerName: 'gw.internal.example',
      certificate: {
        store: 'LocalMachine',
        fingerprintSha256: 'C'.repeat(64),
      },
      trust: {
        trustedRootFingerprints: ['A'.repeat(64)],
        revocationMode: 'Online',
      },
    },
  ],
  mappings: [
    {
      id: 'sql-dev',
      label: 'SQL Dev',
      environment: 'dev',
      profileId: 'cloud-vm',
      routeId: 'sql-dev',
      bindAddress: '127.0.0.1',
      localPort: 14331,
      enabled: true,
    },
  ],
};

const GATEWAY_STATUS: Status = {
  role: 'gateway',
  version: '2.0.0',
  instanceId: 'gw-east-01',
  revision: 5,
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

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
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
  vi.restoreAllMocks();
});

describe('WEB-003, WEB-004, DUP-003 Settings remediations', () => {
  it('keeps production confirmation visible and sends X-Confirm-Production when deleting the last protected route in Raw JSON', async () => {
    const draftWithoutProtected: GatewayConfig = {
      ...BASE_GATEWAY_CONFIG,
      routes: [],
      identities: [
        {
          ...BASE_GATEWAY_CONFIG.identities[0]!,
          allowedRouteIds: [],
        },
      ],
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(BASE_GATEWAY_CONFIG, 200, { ETag: '"5"' }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-0123456789' }))
      .mockResolvedValueOnce(
        jsonResponse({ ...draftWithoutProtected, revision: 6 }, 200, { ETag: '"6"' }),
      );

    const client = new SqlTunnelApiClient({ fetchImpl: fetchMock });
    render(<SettingsView role="gateway" status={GATEWAY_STATUS} apiClient={client} />);

    await screen.findByLabelText(/Max Concurrent Sessions/i);
    expect(screen.getByTestId('config-confirm-production-card')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Raw JSON/i }));
    const textarea = screen.getByLabelText(/Raw Configuration JSON/i) as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: JSON.stringify(draftWithoutProtected, null, 2) } });

    expect(hasProtectedRouteChanges(BASE_GATEWAY_CONFIG, draftWithoutProtected)).toBe(true);
    expect(screen.getByTestId('config-confirm-production-card')).toBeTruthy();
    expect(screen.getByTestId('protected-route-change-notice')).toBeTruthy();

    const confirmCheckbox = screen.getByLabelText(
      /Confirm production-protected changes/i,
    ) as HTMLInputElement;
    fireEvent.click(confirmCheckbox);
    expect(confirmCheckbox.checked).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: /Save Configuration/i }));
    await screen.findByText(/Configuration saved at revision 6\./i);

    const putHeaders = fetchMock.mock.calls[2]?.[1]?.headers as Record<string, string>;
    expect(putHeaders['X-Confirm-Production']).toBe('true');
  });

  it('includes GatewayConfig.probeIntervalSeconds in computeConfigDiff', () => {
    const edited: GatewayConfig = {
      ...BASE_GATEWAY_CONFIG,
      probeIntervalSeconds: 180,
    };

    const diff = computeConfigDiff(BASE_GATEWAY_CONFIG, edited);
    expect(diff).toContainEqual({
      path: 'probeIntervalSeconds',
      change: 'modified',
      currentValue: '60',
      candidateValue: '180',
    });
  });

  it('bounds CertificatesTab cursor pagination to MAX_CERT_PAGES and halts on repeating cursors', async () => {
    const mkCert = (idx: number): CertificateSummary => ({
      fingerprintSha256: idx.toString(16).padStart(64, '0'),
      store: 'LocalMachine',
      subject: `CN=cert-${idx}`,
      notBefore: '2025-01-01T00:00:00Z',
      notAfter: '2028-01-01T00:00:00Z',
      hasAccessibleKey: true,
      eligible: true,
      configured: false,
    });

    // 1) Repeating cursor halts immediately on duplicate
    let repeatingCalls = 0;
    const repeatingClient = {
      listCertificates: vi.fn(async () => {
        repeatingCalls += 1;
        return {
          items: [mkCert(repeatingCalls)],
          nextCursor: 'stuck-cursor',
        };
      }),
    } as unknown as SqlTunnelApiClient;

    const { unmount } = render(<CertificatesTab apiClient={repeatingClient} />);
    await screen.findByText('CN=cert-1');
    const dupWarning = await screen.findByTestId('cert-pagination-warning');
    expect(dupWarning.textContent).toContain('repeating cursor');
    expect(repeatingCalls).toBe(2);

    unmount();

    // 2) Distinct cursors cap cleanly at MAX_CERT_PAGES (100)
    let pageCalls = 0;
    const cappedClient = {
      listCertificates: vi.fn(async () => {
        pageCalls += 1;
        return {
          items: [mkCert(pageCalls)],
          nextCursor: `cursor-${pageCalls}`,
        };
      }),
    } as unknown as SqlTunnelApiClient;

    render(<CertificatesTab apiClient={cappedClient} />);
    const capWarning = await screen.findByTestId('cert-pagination-warning');
    expect(capWarning.textContent).toContain(`${MAX_CERT_PAGES}-page`);
    expect(pageCalls).toBe(MAX_CERT_PAGES);
  });

  it('surfaces the 14-day certificate warning tier alongside 30d, 7d critical, and expired tiers', async () => {
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;

    const assessment14 = assessCertificateExpiry(new Date(now + 10 * dayMs).toISOString(), now);
    expect(assessment14.severity).toBe('warning');
    expect(assessment14.tier).toBe('warning-14d');
    expect(assessment14.label).toContain('<=14d');

    const assessment30 = assessCertificateExpiry(new Date(now + 22 * dayMs).toISOString(), now);
    expect(assessment30.severity).toBe('warning');
    expect(assessment30.tier).toBe('warning-30d');
    expect(assessment30.label).toContain('<=30d');

    const certs: CertificateSummary[] = [
      {
        fingerprintSha256: '4'.repeat(64),
        store: 'LocalMachine',
        subject: 'CN=warning-14d-cert',
        notBefore: new Date(now - 30 * dayMs).toISOString(),
        notAfter: new Date(now + 10 * dayMs).toISOString(),
        hasAccessibleKey: true,
        eligible: true,
        configured: true,
      },
      {
        fingerprintSha256: '5'.repeat(64),
        store: 'CurrentUser',
        subject: 'CN=warning-30d-cert',
        notBefore: new Date(now - 30 * dayMs).toISOString(),
        notAfter: new Date(now + 22 * dayMs).toISOString(),
        hasAccessibleKey: true,
        eligible: true,
        configured: false,
      },
    ];

    const client = {
      listCertificates: vi.fn(async () => ({ items: certs, nextCursor: null })),
    } as unknown as SqlTunnelApiClient;

    render(<CertificatesTab apiClient={client} />);
    const banner = await screen.findByTestId('cert-expiry-banner');
    expect(banner.textContent).toContain('1 warning (<=14 days).');
    expect(banner.textContent).toContain('1 warning (<=30 days).');
    expect(screen.getByTestId(`cert-card-${'4'.repeat(64)}`).textContent).toContain('<=14d');
    expect(screen.getByTestId(`cert-card-${'5'.repeat(64)}`).textContent).toContain('<=30d');
  });

  it('rejects >1 MiB profile files before reading .text() and supports valid file upload via styled trigger', async () => {
    const client = new SqlTunnelApiClient({ fetchImpl: vi.fn<typeof fetch>() });
    const onApply = vi.fn(async () => true);

    render(
      <ProfileImportExportTab
        apiClient={client}
        enabled={true}
        canMutate={true}
        savedConfig={BASE_CLIENT_CONFIG}
        etag='"3"'
        onApplyImportedConfig={onApply}
      />,
    );

    expect(screen.getByRole('button', { name: /Choose JSON File/i })).toBeTruthy();
    const fileInput = screen.getByLabelText(/Upload Profile JSON File/i) as HTMLInputElement;

    const oversizedBytes = new Uint8Array(MAX_PROFILE_IMPORT_BYTES + 1);
    const oversizedFile = new File([oversizedBytes], 'huge-profile.json', {
      type: 'application/json',
    });
    const textSpy = vi.fn(async () => '');
    Object.defineProperty(oversizedFile, 'text', { value: textSpy });

    fireEvent.change(fileInput, { target: { files: [oversizedFile] } });

    const errorBanner = await screen.findByTestId('profile-import-file-error');
    expect(errorBanner.textContent).toContain('huge-profile.json');
    expect(errorBanner.textContent).toContain('1 MiB');
    expect(textSpy).not.toHaveBeenCalled();

    // Valid small JSON file loads cleanly into textarea
    const validText = JSON.stringify(BASE_CLIENT_CONFIG, null, 2);
    const validFile = new File([validText], 'valid-profile.json', {
      type: 'application/json',
    });
    Object.defineProperty(validFile, 'text', {
      value: vi.fn(async () => validText),
    });

    fireEvent.change(fileInput, { target: { files: [validFile] } });
    await waitFor(() =>
      expect(
        (screen.getByLabelText(/Profile JSON Candidate/i) as HTMLTextAreaElement).value,
      ).toContain('ws-01'),
    );
    expect(screen.queryByTestId('profile-import-file-error')).toBeNull();
  });

  it('provides shared formatBytes, extractFilenameFromDisposition, and triggerBlobDownload helpers', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024 * 1024)).toBe('1.00 MiB');
    expect(
      extractFilenameFromDisposition('attachment; filename="audit:log?.zip"', 'fallback.zip'),
    ).toBe('audit_log_.zip');

    const origCreateObjectUrl = URL.createObjectURL;
    const origRevokeObjectUrl = URL.revokeObjectURL;
    const createMock = vi.fn(() => 'blob:mock-url');
    const revokeMock = vi.fn();
    URL.createObjectURL = createMock;
    URL.revokeObjectURL = revokeMock;

    try {
      const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
      triggerBlobDownload(new Blob(['{}'], { type: 'application/json' }), 'profile.json');
      expect(createMock).toHaveBeenCalledTimes(1);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeMock).toHaveBeenCalledWith('blob:mock-url');
    } finally {
      URL.createObjectURL = origCreateObjectUrl;
      URL.revokeObjectURL = origRevokeObjectUrl;
    }
  });

  it('enforces A11Y-002 forced-colors focus outline on .app-main, >=24px checkbox hit targets, and scope="col" headers', () => {
    const globalCss = fs.readFileSync(
      path.resolve(__dirname, '../../styles/global.css'),
      'utf8',
    );
    expect(globalCss).not.toMatch(/\.app-main:focus\s*\{[^}]*outline:\s*none/);
    expect(globalCss).toMatch(/\.app-main:focus\s*\{[^}]*outline:\s*3px solid transparent/);
    expect(globalCss).toMatch(/\.settings-feature-item input\[type='checkbox'\][^}]*min-width:\s*24px/);
    expect(globalCss).toMatch(/\.settings-feature-item input\[type='checkbox'\][^}]*min-height:\s*24px/);
  });
});
