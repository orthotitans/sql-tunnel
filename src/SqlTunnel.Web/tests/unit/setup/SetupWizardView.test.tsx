import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SetupWizardView } from '../../../src/features/setup/SetupWizardView';
import { ApiProblemError, SqlTunnelApiClient } from '../../../src/api/client';
import type { CertificatePage, ClientConfig, Features, GatewayConfig, Status } from '../../../src/api/generated';

const FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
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

function makeStatus(role: 'client' | 'gateway'): Status {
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
    features: FEATURES,
    canMutate: true,
  };
}

const VALID_CERT_FP = 'C'.repeat(64);
const VALID_ROOT_FP = 'A'.repeat(64);

describe('SetupWizardView', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('completes 6-step client wizard with localTrustAccepted gating, validateConfig, and putConfig', async () => {
    const client = new SqlTunnelApiClient();

    vi.spyOn(client, 'getConfig').mockRejectedValue(
      new ApiProblemError(
        {
          type: 'urn:sqltunnel:error:NOT_FOUND',
          title: 'Not found',
          status: 404,
          detail: 'No config yet',
          code: 'NOT_FOUND',
          correlationId: '00112233-4455-6677-8899-aabbccddeeff',
        },
        404,
      ),
    );
    const certPage: CertificatePage = {
      items: [
        {
          fingerprintSha256: VALID_CERT_FP,
          store: 'LocalMachine',
          subject: 'CN=workstation-01',
          notBefore: '2025-01-01T00:00:00Z',
          notAfter: '2027-01-01T00:00:00Z',
          hasAccessibleKey: true,
          eligible: true,
        },
      ],
      nextCursor: null,
    };
    vi.spyOn(client, 'listCertificates').mockResolvedValue(certPage);

    const validateSpy = vi.spyOn(client, 'validateConfig').mockResolvedValue({
      valid: true,
      fieldErrors: [],
      candidate: null,
    });
    const putSpy = vi.spyOn(client, 'putConfig').mockImplementation(async (cfg) => ({
      config: { ...cfg, revision: 2 },
      etag: '"2"',
    }));

    const onCompleted = vi.fn();
    render(
      <SetupWizardView
        role="client"
        status={makeStatus('client')}
        client={client}
        onCompleted={onCompleted}
      />,
    );

    // Step 1: Instance & Role Basics
    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });
    const stepItems = screen.getAllByRole('listitem');
    expect(stepItems[0]!.getAttribute('aria-current')).toBe('step');

    const instanceInput = screen.getByLabelText('Instance ID');
    fireEvent.change(instanceInput, { target: { value: 'INVALID ID!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getByTestId('wizard-step-0')).toBeTruthy();

    fireEvent.change(instanceInput, { target: { value: 'workstation-01' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 2: Trust Roots & Certificates
    expect(screen.getByTestId('wizard-step-1')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Use Certificate' }));
    fireEvent.change(screen.getByLabelText('Trusted Root SHA-256 Fingerprints'), {
      target: { value: VALID_ROOT_FP },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 3: Gateway Profile
    expect(screen.getByTestId('wizard-step-2')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 4: Initial Local Mapping
    expect(screen.getByTestId('wizard-step-3')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 5: Local Trust Acceptance (SEC-08 gating)
    expect(screen.getByTestId('wizard-step-4')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    // Must stay on Step 5 with error when unchecked
    expect(screen.getByTestId('wizard-step-4')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('SEC-08');

    const trustCheckbox = screen.getByRole('checkbox');
    fireEvent.click(trustCheckbox);
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 6: Validate & Apply
    expect(screen.getByTestId('wizard-step-5')).toBeTruthy();
    const applyBtn = screen.getByRole('button', { name: 'Apply Configuration' }) as HTMLButtonElement;
    expect(applyBtn.disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Validate Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-validation-result').textContent).toContain('Validation Passed');
    });
    expect(validateSpy).toHaveBeenCalledTimes(1);
    expect(applyBtn.disabled).toBe(false);

    fireEvent.click(applyBtn);
    await waitFor(() => {
      expect(screen.getByTestId('wizard-success-panel')).toBeTruthy();
    });

    expect(putSpy).toHaveBeenCalledTimes(1);
    const [submittedCfg, submittedIfMatch] = putSpy.mock.calls[0]!;
    expect((submittedCfg as ClientConfig).localTrustAccepted).toBe(true);
    expect(submittedIfMatch).toBe('"1"');
    expect(screen.getByTestId('wizard-success-panel').textContent).toContain('tcp:127.0.0.1,14331');
    expect(onCompleted).toHaveBeenCalledTimes(1);
  });

  it('cancels without committing changes when user confirms discard (MGT-06-T01)', async () => {
    const client = new SqlTunnelApiClient();
    vi.spyOn(client, 'getConfig').mockRejectedValue(new Error('no config'));
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });
    const putSpy = vi.spyOn(client, 'putConfig');
    const onNavigate = vi.fn();

    render(
      <SetupWizardView
        role="gateway"
        status={makeStatus('gateway')}
        client={client}
        onNavigate={onNavigate}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Instance ID'), { target: { value: 'gw-lab' } });
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    expect(screen.getByRole('dialog')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Discard Draft' }));
    expect(putSpy).not.toHaveBeenCalled();
    expect(onNavigate).toHaveBeenCalledWith('overview');
  });

  it('handles 412 revision conflict in gateway Step 6 and preserves draft on reload', async () => {
    const client = new SqlTunnelApiClient();
    const gwConfig: GatewayConfig = {
      schemaVersion: 1,
      revision: 5,
      instanceId: 'gw-prod',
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
      .mockResolvedValueOnce({ config: gwConfig, etag: '"5"' })
      .mockResolvedValueOnce({ config: { ...gwConfig, revision: 6 }, etag: '"6"' });
    vi.spyOn(client, 'listCertificates').mockResolvedValue({ items: [], nextCursor: null });
    vi.spyOn(client, 'validateConfig').mockResolvedValue({
      valid: true,
      fieldErrors: [],
      candidate: null,
    });
    vi.spyOn(client, 'putConfig').mockRejectedValueOnce(
      new ApiProblemError(
        {
          type: 'urn:sqltunnel:error:REVISION_MISMATCH',
          title: 'Revision mismatch',
          status: 412,
          detail: 'Config was modified concurrently',
          code: 'REVISION_MISMATCH',
          correlationId: '11112222-3333-4444-5555-666677778888',
        },
        412,
      ),
    );

    render(<SetupWizardView role="gateway" status={makeStatus('gateway')} client={client} />);

    await waitFor(() => {
      expect(screen.getByTestId('wizard-step-0')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Instance ID'), { target: { value: 'gw-edited' } });
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 1
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 2
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 3
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 4 (Security Summary)

    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); // -> step 5 (Validate & Apply)

    fireEvent.click(screen.getByRole('button', { name: 'Validate Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('wizard-validation-result')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Apply Configuration' }));
    await waitFor(() => {
      expect(screen.getByTestId('error-banner').textContent).toContain('REVISION_MISMATCH');
    });

    fireEvent.click(screen.getByRole('button', { name: 'Reload Latest Revision (Keep Draft)' }));
    await waitFor(() => {
      expect(getConfigSpy).toHaveBeenCalledTimes(2);
    });
    expect(screen.getByTestId('wizard-step-5').textContent).toContain('gw-edited');
    expect(screen.getByTestId('wizard-step-5').textContent).toContain('"6"');
  });
});
