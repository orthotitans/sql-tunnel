import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SetupWizardView } from './SetupWizardView';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type {
  CertificatePage,
  ClientConfig,
  Features,
  GatewayConfig,
  Status,
} from '../../api/generated';

const FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: true,
  drain: false,
  routeQuota: false,
  productionProtection: true,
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

function makeStatus(role: 'client' | 'gateway', overrides: Partial<Status> = {}): Status {
  return {
    role,
    version: '2.0.0',
    instanceId: 'default',
    revision: 1,
    serviceState: 'running',
    readiness: 'ready',
    managementHealthy: true,
    auditHealthy: true,
    loggingHealthy: true,
    startedAt: '2026-11-24T09:00:00Z',
    observedAt: '2026-11-24T10:00:00Z',
    activeSessions: 0,
    pendingSessions: 0,
    bytesUp: 0,
    bytesDown: 0,
    features: { ...FEATURES },
    canMutate: true,
    ...overrides,
  };
}

const VALID_CERT_FP = 'C'.repeat(64);
const VALID_ROOT_FP = 'A'.repeat(64);

function makeNotFoundError(): ApiProblemError {
  return new ApiProblemError(
    {
      type: 'urn:sqltunnel:error:NOT_FOUND',
      title: 'Not found',
      status: 404,
      detail: 'No config yet',
      code: 'NOT_FOUND',
      correlationId: '00112233-4455-6677-8899-aabbccddeeff',
    },
    404,
  );
}

describe('SetupWizardView regressions & accessibility', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('preserves user draft edits across multiple 3s status poll object updates (>4s) (WEB-001)', async () => {
    vi.useFakeTimers();

    const client = new SqlTunnelApiClient();
    const getConfigSpy = vi.spyOn(client, 'getConfig').mockRejectedValue(makeNotFoundError());
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });

    const { rerender } = render(
      <SetupWizardView role="client" status={makeStatus('client')} client={client} />,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    expect(getConfigSpy).toHaveBeenCalledTimes(1);

    const instanceInput = screen.getByLabelText('Instance ID') as HTMLInputElement;
    const mgmtPortInput = screen.getByLabelText('Management Port') as HTMLInputElement;

    fireEvent.change(instanceInput, { target: { value: 'workstation-draft-99' } });
    fireEvent.change(mgmtPortInput, { target: { value: '' } });
    expect(mgmtPortInput.value).toBe('');
    fireEvent.change(mgmtPortInput, { target: { value: '9999' } });

    // Simulate 3s status poll delivering a fresh status + fresh status.features object
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    rerender(
      <SetupWizardView
        role="client"
        status={makeStatus('client', {
          observedAt: '2026-11-24T10:00:03Z',
          activeSessions: 2,
          features: { ...FEATURES },
        })}
        client={client}
      />,
    );

    // Advance past 4.5s and simulate a second poll with incremented revision while dirty
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_500);
    });
    rerender(
      <SetupWizardView
        role="client"
        status={makeStatus('client', {
          revision: 2,
          observedAt: '2026-11-24T10:00:06Z',
          activeSessions: 4,
          features: { ...FEATURES },
        })}
        client={client}
      />,
    );

    expect(getConfigSpy).toHaveBeenCalledTimes(1);
    expect((screen.getByLabelText('Instance ID') as HTMLInputElement).value).toBe(
      'workstation-draft-99',
    );
    expect((screen.getByLabelText('Management Port') as HTMLInputElement).value).toBe('9999');
  });

  it('allows clearing numeric inputs without coercing "" to 0 and blocks Next with aria-describedby error (WEB-001, A11Y-001)', async () => {
    const client = new SqlTunnelApiClient();
    vi.spyOn(client, 'getConfig').mockRejectedValue(makeNotFoundError());
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });

    render(<SetupWizardView role="gateway" status={makeStatus('gateway')} client={client} />);
    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });

    // Step 0: Management Port cleared to ""
    const mgmtPortInput = screen.getByLabelText('Management Port') as HTMLInputElement;
    fireEvent.change(mgmtPortInput, { target: { value: '' } });
    expect(mgmtPortInput.value).toBe('');

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    expect(mgmtPortInput.getAttribute('aria-invalid')).toBe('true');
    const mgmtErrId = mgmtPortInput.getAttribute('aria-describedby');
    expect(mgmtErrId).toBeTruthy();
    expect(document.getElementById(mgmtErrId!)?.textContent).toContain('Management port');

    // Typing new digits does not prefix "0"
    fireEvent.change(mgmtPortInput, { target: { value: '8888' } });
    expect(mgmtPortInput.value).toBe('8888');
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 1: check error linkage on certificate and trusted roots
    expect(screen.getByTestId('wizard-step-1')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    const certInput = screen.getByLabelText('mTLS Certificate SHA-256 Fingerprint');
    const rootsInput = screen.getByLabelText('Trusted Root SHA-256 Fingerprints');
    expect(certInput.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(certInput.getAttribute('aria-describedby')!)?.textContent).toContain(
      '64 hexadecimal',
    );
    expect(rootsInput.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(rootsInput.getAttribute('aria-describedby')!)?.textContent).toContain(
      'trusted root',
    );

    fireEvent.change(certInput, { target: { value: VALID_CERT_FP } });
    fireEvent.change(rootsInput, { target: { value: VALID_ROOT_FP } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 2 (gateway): Listener Port & Probe Interval cleared to ""
    expect(screen.getByTestId('wizard-step-2')).toBeTruthy();
    const listenerPortInput = screen.getByLabelText('Listener Port') as HTMLInputElement;
    const probeInput = screen.getByLabelText('Probe Interval (seconds)') as HTMLInputElement;
    fireEvent.change(listenerPortInput, { target: { value: '' } });
    fireEvent.change(probeInput, { target: { value: '' } });
    expect(listenerPortInput.value).toBe('');
    expect(probeInput.value).toBe('');

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByTestId('wizard-step-2')).toBeTruthy();
    expect(listenerPortInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(listenerPortInput.getAttribute('aria-describedby')!)?.textContent,
    ).toContain('Listener port');
    expect(probeInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(probeInput.getAttribute('aria-describedby')!)?.textContent,
    ).toContain('Probe interval');

    fireEvent.change(listenerPortInput, { target: { value: '7443' } });
    fireEvent.change(probeInput, { target: { value: '120' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 3 (gateway): Destination SQL Port cleared to ""
    expect(screen.getByTestId('wizard-step-3')).toBeTruthy();
    const routePortInput = screen.getByLabelText('Destination SQL Port') as HTMLInputElement;
    fireEvent.change(routePortInput, { target: { value: '' } });
    expect(routePortInput.value).toBe('');

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByTestId('wizard-step-3')).toBeTruthy();
    expect(routePortInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(routePortInput.getAttribute('aria-describedby')!)?.textContent,
    ).toContain('Destination SQL port');
  });

  it('uses <ol aria-label="Setup progress"> without empty <nav>, adds scope="col", and formats IPv6 SSMS endpoints as tcp:[::1],14331 (WEB-002, A11Y-002)', async () => {
    const client = new SqlTunnelApiClient();
    const ipv6ClientConfig: ClientConfig = {
      schemaVersion: 1,
      revision: 1,
      instanceId: 'client-v6',
      management: {
        enabled: true,
        bindAddress: '::1',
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
      features: FEATURES,
      role: 'client',
      localTrustAccepted: true,
      profiles: [
        {
          id: 'cloud-vm',
          label: 'Primary Gateway',
          host: 'gateway.internal.example',
          port: 7443,
          transport: 'TcpTls',
          expectedServerName: 'gateway.internal.example',
          certificate: { store: 'LocalMachine', fingerprintSha256: VALID_CERT_FP },
          trust: { trustedRootFingerprints: [VALID_ROOT_FP], revocationMode: 'Online' },
        },
      ],
      mappings: [
        {
          id: 'sql-v6',
          label: 'SQL IPv6',
          environment: 'dev',
          profileId: 'cloud-vm',
          routeId: 'sql-a',
          bindAddress: '::1',
          localPort: 14331,
          enabled: true,
          sqlExpectedServerName: 'sql-a.internal.example',
        },
      ],
    };

    vi.spyOn(client, 'getConfig').mockResolvedValue({ config: ipv6ClientConfig, etag: '"1"' });
    const certPage: CertificatePage = {
      items: [
        {
          fingerprintSha256: VALID_CERT_FP,
          store: 'LocalMachine',
          subject: 'CN=client-v6',
          notBefore: '2025-01-01T00:00:00Z',
          notAfter: '2027-01-01T00:00:00Z',
          hasAccessibleKey: true,
          eligible: true,
        },
      ],
      nextCursor: null,
    };
    vi.spyOn(client, 'listCertificates').mockResolvedValue(certPage);
    vi.spyOn(client, 'validateConfig').mockResolvedValue({
      valid: true,
      fieldErrors: [],
      candidate: null,
    });
    vi.spyOn(client, 'putConfig').mockResolvedValue({
      config: { ...ipv6ClientConfig, revision: 2 },
      etag: '"2"',
    });

    const { container } = render(
      <SetupWizardView role="client" status={makeStatus('client')} client={client} />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });

    // No empty <nav> landmark; semantic <ol aria-label="Setup progress">
    expect(screen.queryByRole('navigation')).toBeNull();
    expect(screen.getByRole('list', { name: 'Setup progress' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 1
    expect(screen.getByTestId('wizard-step-1')).toBeTruthy();
    const headerCells = Array.from(container.querySelectorAll('table th'));
    expect(headerCells.length).toBe(5);
    for (const th of headerCells) {
      expect(th.getAttribute('scope')).toBe('col');
    }

    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 2
    const gwPortInput = screen.getByLabelText('Gateway Port') as HTMLInputElement;
    fireEvent.change(gwPortInput, { target: { value: '' } });
    expect(gwPortInput.value).toBe('');
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(gwPortInput.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(gwPortInput.getAttribute('aria-describedby')!)?.textContent).toContain(
      'Gateway port',
    );
    fireEvent.change(gwPortInput, { target: { value: '7443' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 3
    expect(screen.getByTestId('wizard-step-3')).toBeTruthy();

    const localPortInput = screen.getByLabelText('Local Port') as HTMLInputElement;
    fireEvent.change(localPortInput, { target: { value: '' } });
    expect(localPortInput.value).toBe('');
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(localPortInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(localPortInput.getAttribute('aria-describedby')!)?.textContent,
    ).toContain('Local port');
    fireEvent.change(localPortInput, { target: { value: '14331' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 4

    expect(screen.getByTestId('wizard-step-4').textContent).toContain('[::1]:14331');
    // Uncheck localTrustAccepted to test Step 4 checkbox aria-describedby linkage
    const trustCheckbox = screen.getByRole('checkbox');
    fireEvent.click(trustCheckbox);
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(trustCheckbox.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(trustCheckbox.getAttribute('aria-describedby')!)?.textContent,
    ).toContain('SEC-08');
    fireEvent.click(trustCheckbox);
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 5

    const step5Text = screen.getByTestId('wizard-step-5').textContent ?? '';
    expect(step5Text).toContain('tcp:[::1],14331');
    expect(step5Text).not.toContain('tcp:::1,14331');
    expect(step5Text).toContain('[::1]:8788');

    fireEvent.click(screen.getByRole('button', { name: 'Validate Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-validation-result').textContent).toContain(
        'Validation Passed',
      );
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-success-panel')).toBeTruthy();
    });

    const successText = screen.getByTestId('wizard-success-panel').textContent ?? '';
    expect(successText).toContain('tcp:[::1],14331');
    expect(successText).not.toContain('tcp:::1,14331');
  });

  it('keeps success panel visible after onCompleted triggers status revision bump (WEB-001)', async () => {
    const client = new SqlTunnelApiClient();
    const gwConfig: GatewayConfig = {
      schemaVersion: 1,
      revision: 1,
      instanceId: 'gw-1',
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
      features: FEATURES,
      role: 'gateway',
      listener: {
        bindAddress: '10.20.0.10',
        port: 7443,
        transport: 'TcpTls',
        allowedSourceCidrs: ['10.30.0.0/24'],
        certificate: { store: 'LocalMachine', fingerprintSha256: VALID_CERT_FP },
        trust: { trustedRootFingerprints: [VALID_ROOT_FP], revocationMode: 'Online' },
      },
      routes: [
        {
          id: 'sql-a',
          label: 'SQL A',
          environment: 'dev',
          host: 'sql-a.internal',
          port: 1433,
          allowedCidrs: ['10.20.1.0/24'],
          enabled: true,
          protected: false,
        },
      ],
      identities: [
        {
          id: 'ws-01',
          enabled: true,
          fingerprints: [VALID_CERT_FP],
          allowedRouteIds: ['sql-a'],
        },
      ],
      probeIntervalSeconds: 60,
    };

    const getConfigSpy = vi
      .spyOn(client, 'getConfig')
      .mockResolvedValue({ config: gwConfig, etag: '"1"' });
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });
    vi.spyOn(client, 'validateConfig').mockResolvedValue({
      valid: true,
      fieldErrors: [],
      candidate: null,
    });
    vi.spyOn(client, 'putConfig').mockResolvedValue({
      config: { ...gwConfig, revision: 2 },
      etag: '"2"',
    });

    const { rerender } = render(
      <SetupWizardView role="gateway" status={makeStatus('gateway', { revision: 1 })} client={client} />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Validate Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-validation-result')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-success-panel')).toBeTruthy();
    });

    rerender(
      <SetupWizardView role="gateway" status={makeStatus('gateway', { revision: 2 })} client={client} />,
    );
    expect(screen.getByTestId('wizard-success-panel')).toBeTruthy();
    expect(getConfigSpy).toHaveBeenCalledTimes(1);
  });
});
