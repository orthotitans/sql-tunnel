import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type {
  CertificateSummary,
  ClientConfig,
  Config,
  GatewayConfig,
  ImportPreview,
  Status,
} from '../../api/generated';
import { ConfirmModal, ErrorBanner, StatusBadge } from '../../shared';
import { formatSsmsEndpoint } from '../routes/connectionStrings';
import {
  createDefaultClientConfig,
  createDefaultGatewayConfig,
  getWizardSteps,
  parseCsvOrLines,
  sanitizeCandidateForApi,
  validateWizardStep,
  type FieldErrorMap,
  type WizardStepIndex,
} from './wizardSchema';

function formatHostPort(host: string, port: number): string {
  const trimmed = host.trim();
  const bare = trimmed.replace(/^\[|\]$/g, '');
  const hostLiteral = bare.includes(':') ? `[${bare}]` : trimmed;
  return `${hostLiteral}:${port}`;
}

export interface SetupWizardViewProps {
  role: 'gateway' | 'client';
  status: Status | null;
  client?: SqlTunnelApiClient;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  onCompleted?: (config: Config) => void;
}

export function SetupWizardView({
  role,
  status,
  client: providedClient,
  onNavigate,
  onCompleted,
}: SetupWizardViewProps) {
  const client = useMemo(() => providedClient ?? new SqlTunnelApiClient(), [providedClient]);
  const canMutate = status ? status.canMutate : true;
  const statusRevision = status?.revision ?? null;
  const steps = useMemo(() => getWizardSteps(role), [role]);

  const [step, setStep] = useState<WizardStepIndex>(0);
  const [draft, setDraft] = useState<Config>(() =>
    role === 'gateway'
      ? createDefaultGatewayConfig(status?.features)
      : createDefaultClientConfig(status?.features),
  );
  const [numericText, setNumericText] = useState<Record<string, string>>({});
  const [etag, setEtag] = useState<string>('"1"');
  const [certificates, setCertificates] = useState<readonly CertificateSummary[]>([]);
  const [loadingInit, setLoadingInit] = useState<boolean>(true);
  const [initError, setInitError] = useState<unknown>(null);

  const [trustedRootsText, setTrustedRootsText] = useState<string>('');
  const [sourceCidrsText, setSourceCidrsText] = useState<string>('10.30.0.0/24');
  const [routeCidrsText, setRouteCidrsText] = useState<string>('10.20.1.0/24');
  const [identityFingerprintsText, setIdentityFingerprintsText] = useState<string>('');

  const [gatewaySecurityReviewed, setGatewaySecurityReviewed] = useState<boolean>(false);
  const [confirmProduction, setConfirmProduction] = useState<boolean>(false);
  const [fieldErrors, setFieldErrors] = useState<FieldErrorMap>({});
  const [dirty, setDirty] = useState<boolean>(false);

  const [validating, setValidating] = useState<boolean>(false);
  const [validationResult, setValidationResult] = useState<ImportPreview | null>(null);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [submitError, setSubmitError] = useState<unknown>(null);
  const [appliedConfig, setAppliedConfig] = useState<Config | null>(null);
  const [cancelModalOpen, setCancelModalOpen] = useState<boolean>(false);

  const statusFeaturesRef = useRef(status?.features);
  statusFeaturesRef.current = status?.features;
  const dirtyRef = useRef<boolean>(false);
  const appliedConfigRef = useRef<Config | null>(null);
  const initializedRef = useRef<{
    client: SqlTunnelApiClient;
    role: 'gateway' | 'client';
    canMutate: boolean;
    revision: number | null;
  } | null>(null);

  const setDirtyFlag = useCallback((next: boolean) => {
    dirtyRef.current = next;
    setDirty(next);
  }, []);

  const setAppliedState = useCallback((next: Config | null) => {
    appliedConfigRef.current = next;
    setAppliedConfig(next);
  }, []);

  const syncTextBuffersFromConfig = useCallback((cfg: Config) => {
    if (cfg.role === 'gateway') {
      setTrustedRootsText(cfg.listener.trust.trustedRootFingerprints.join('\n'));
      setSourceCidrsText(cfg.listener.allowedSourceCidrs.join(', '));
      setRouteCidrsText(cfg.routes[0]?.allowedCidrs.join(', ') ?? '10.20.1.0/24');
      setIdentityFingerprintsText(cfg.identities[0]?.fingerprints.join('\n') ?? '');
    } else {
      const profile = cfg.profiles[0];
      setTrustedRootsText(profile?.trust.trustedRootFingerprints.join('\n') ?? '');
    }
  }, []);

  const loadInitialState = useCallback(
    async (signal?: AbortSignal) => {
      setLoadingInit(true);
      setInitError(null);
      try {
        const certPromise = client
          .listCertificates({ limit: 200, signal })
          .then((res) => res.items)
          .catch(() => [] as readonly CertificateSummary[]);

        let loadedConfig: Config | null = null;
        let loadedEtag = '"1"';

        if (canMutate) {
          try {
            const res = await client.getConfig(signal);
            loadedConfig = res.config;
            loadedEtag = res.etag ?? `"${res.config.revision}"`;
          } catch (err) {
            if (
              err instanceof ApiProblemError &&
              (err.httpStatus === 404 || err.problem.code === 'NOT_FOUND' || err.httpStatus === 403)
            ) {
              loadedConfig = null;
            } else {
              throw err;
            }
          }
        }

        const certs = await certPromise;
        if (signal?.aborted) return;

        const fallbackFeatures = statusFeaturesRef.current;
        setCertificates(certs);
        setNumericText({});
        setFieldErrors({});
        setValidationResult(null);
        setSubmitError(null);

        if (loadedConfig && loadedConfig.role === role) {
          const normalized =
            loadedConfig.role === 'gateway'
              ? {
                  ...loadedConfig,
                  routes:
                    loadedConfig.routes.length > 0
                      ? loadedConfig.routes
                      : createDefaultGatewayConfig(fallbackFeatures).routes,
                  identities:
                    loadedConfig.identities.length > 0
                      ? loadedConfig.identities
                      : createDefaultGatewayConfig(fallbackFeatures).identities,
                }
              : {
                  ...loadedConfig,
                  profiles:
                    loadedConfig.profiles.length > 0
                      ? loadedConfig.profiles
                      : createDefaultClientConfig(fallbackFeatures).profiles,
                  mappings:
                    loadedConfig.mappings.length > 0
                      ? loadedConfig.mappings
                      : createDefaultClientConfig(fallbackFeatures).mappings,
                };
          setDraft(normalized);
          setEtag(loadedEtag);
          syncTextBuffersFromConfig(normalized);
        } else {
          const fallback =
            role === 'gateway'
              ? createDefaultGatewayConfig(fallbackFeatures)
              : createDefaultClientConfig(fallbackFeatures);
          setDraft(fallback);
          setEtag('"1"');
          syncTextBuffersFromConfig(fallback);
        }
        initializedRef.current = {
          client,
          role,
          canMutate,
          revision: statusRevision,
        };
        setDirtyFlag(false);
      } catch (err) {
        if (!signal?.aborted) {
          setInitError(err);
        }
      } finally {
        if (!signal?.aborted) {
          setLoadingInit(false);
        }
      }
    },
    [canMutate, client, role, setDirtyFlag, statusRevision, syncTextBuffersFromConfig],
  );

  useEffect(() => {
    if (appliedConfigRef.current !== null || dirtyRef.current) {
      return undefined;
    }
    const prevInit = initializedRef.current;
    if (
      prevInit &&
      prevInit.client === client &&
      prevInit.role === role &&
      prevInit.canMutate === canMutate &&
      prevInit.revision === statusRevision
    ) {
      return undefined;
    }
    const controller = new AbortController();
    void loadInitialState(controller.signal);
    return () => controller.abort();
  }, [canMutate, client, loadInitialState, role, statusRevision]);

  const clearFieldError = useCallback((fieldKey: string) => {
    setFieldErrors((prev) => {
      if (!(fieldKey in prev)) return prev;
      const next = { ...prev };
      delete next[fieldKey];
      return next;
    });
  }, []);

  const updateDraft = useCallback(
    (updater: (prev: Config) => Config) => {
      setDraft((prev) => updater(prev));
      setDirtyFlag(true);
      setValidationResult(null);
      setSubmitError(null);
    },
    [setDirtyFlag],
  );

  const handleNumericFieldChange = useCallback(
    (fieldKey: string, rawVal: string, applyParsed: (parsed: number) => void) => {
      setNumericText((prev) => ({ ...prev, [fieldKey]: rawVal }));
      clearFieldError(fieldKey);
      setDirtyFlag(true);
      setValidationResult(null);
      setSubmitError(null);
      const trimmed = rawVal.trim();
      if (trimmed === '' || !/^-?\d+$/.test(trimmed)) {
        return;
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isNaN(parsed)) {
        applyParsed(parsed);
      }
    },
    [clearFieldError, setDirtyFlag],
  );

  const handleRetryInit = () => {
    initializedRef.current = null;
    setDirtyFlag(false);
    setAppliedState(null);
    void loadInitialState();
  };

  const handleNext = () => {
    const errors = validateWizardStep(step, draft, { gatewaySecurityReviewed, numericText });
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) {
      return;
    }
    setStep((prev) => (prev < 5 ? ((prev + 1) as WizardStepIndex) : prev));
  };

  const handleBack = () => {
    setFieldErrors({});
    setStep((prev) => (prev > 0 ? ((prev - 1) as WizardStepIndex) : prev));
  };

  const handleCancelRequest = () => {
    if (dirty && !appliedConfig) {
      setCancelModalOpen(true);
    } else {
      onNavigate?.('overview');
    }
  };

  const handleConfirmDiscard = () => {
    setCancelModalOpen(false);
    setNumericText({});
    setFieldErrors({});
    setDirtyFlag(false);
    setAppliedState(null);
    onNavigate?.('overview');
  };

  const requiresProdConfirm = useMemo(() => {
    if (draft.role === 'gateway') {
      return draft.routes.some((r) => r.environment === 'prod' || r.protected);
    }
    return draft.mappings.some((m) => m.environment === 'prod');
  }, [draft]);

  const handleValidate = async () => {
    setSubmitError(null);
    const allErrors: FieldErrorMap = {};
    for (const idx of [0, 1, 2, 3, 4] as WizardStepIndex[]) {
      Object.assign(
        allErrors,
        validateWizardStep(idx, draft, { gatewaySecurityReviewed, numericText }),
      );
    }
    setFieldErrors(allErrors);
    if (Object.keys(allErrors).length > 0) {
      return;
    }

    setValidating(true);
    try {
      const candidate = sanitizeCandidateForApi(draft);
      const preview = await client.validateConfig(candidate);
      setValidationResult(preview);
    } catch (err) {
      setValidationResult(null);
      setSubmitError(err);
    } finally {
      setValidating(false);
    }
  };

  const handleApply = async () => {
    if (!canMutate) return;
    if (draft.role === 'client' && !draft.localTrustAccepted) {
      setFieldErrors({
        localTrustAccepted: 'Local trust acceptance (SEC-08) is required before applying.',
      });
      return;
    }
    if (requiresProdConfirm && !confirmProduction) {
      setFieldErrors({
        confirmProduction: 'Confirm production route/mapping changes before committing.',
      });
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    try {
      const candidate = sanitizeCandidateForApi(draft);
      const { config: saved, etag: nextEtag } = await client.putConfig(candidate, etag, {
        confirmProduction: requiresProdConfirm ? confirmProduction : undefined,
      });
      setAppliedState(saved);
      setDraft(saved);
      setNumericText({});
      if (nextEtag) {
        setEtag(nextEtag);
      }
      setDirtyFlag(false);
      onCompleted?.(saved);
    } catch (err) {
      setSubmitError(err);
    } finally {
      setSubmitting(false);
    }
  };

  const handleReloadRevision = async () => {
    setSubmitError(null);
    try {
      const { config: latest, etag: latestEtag } = await client.getConfig();
      const resolvedEtag = latestEtag ?? `"${latest.revision}"`;
      setEtag(resolvedEtag);
      setDraft((prev) => ({
        ...prev,
        revision: latest.revision,
      }));
      setValidationResult(null);
    } catch (err) {
      setSubmitError(err);
    }
  };

  const currentCertificate =
    draft.role === 'gateway' ? draft.listener.certificate : draft.profiles[0]?.certificate;
  const currentTrust =
    draft.role === 'gateway' ? draft.listener.trust : draft.profiles[0]?.trust;

  const isRevisionConflict =
    submitError instanceof ApiProblemError &&
    (submitError.httpStatus === 412 ||
      submitError.httpStatus === 409 ||
      submitError.problem.code === 'REVISION_MISMATCH' ||
      submitError.problem.code === 'CONFLICT');

  const getErrorProps = (fieldKey: string, errorId: string) => {
    const hasError = Boolean(fieldErrors[fieldKey]);
    return {
      'aria-invalid': hasError,
      'aria-describedby': hasError ? errorId : undefined,
    } as const;
  };

  return (
    <section aria-label="Setup Wizard" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
      <div className="panel">
        <div className="panel__header">
          <div>
            <h2 className="panel__title">
              {role === 'gateway' ? 'Gateway Setup Wizard' : 'Client Setup Wizard'}
            </h2>
            <p className="panel__subtitle">
              Guided 6-step configuration for trust roots, TLS certificates, endpoints, and validated commit.
            </p>
          </div>
          <div className="banner__actions">
            {dirty && !appliedConfig && <StatusBadge variant="warn" label="Unsaved Draft" />}
            {!canMutate && <StatusBadge variant="neutral" label="Read-Only Operator" />}
            <button type="button" className="btn btn--sm" onClick={handleCancelRequest}>
              Cancel
            </button>
          </div>
        </div>

        <ol className="wizard-steps" aria-label="Setup progress">
          {steps.map((s) => {
            const isActive = step === s.index;
            const isDone = appliedConfig !== null || step > s.index;
            return (
              <li
                key={s.index}
                className={`wizard-step ${isDone && !isActive ? 'wizard-step--complete' : ''}`.trim()}
                aria-current={isActive ? 'step' : undefined}
              >
                <span className="tabular">{s.index + 1}.</span>
                <span>{s.shortTitle}</span>
                {isDone && !isActive && <span className="sr-only">(completed)</span>}
              </li>
            );
          })}
        </ol>
      </div>

      {!canMutate && (
        <div className="banner banner--info" role="status" data-testid="wizard-readonly-banner">
          <div className="banner__content">
            <div className="banner__title-row">
              <StatusBadge variant="info" label="Read-Only" />
              <span>Administrator permissions required to commit configuration</span>
            </div>
            <p style={{ fontSize: 'var(--text-sm)' }}>
              You can inspect wizard steps, but committing changes requires membership in the configured Windows admin group.
            </p>
          </div>
        </div>
      )}

      {initError !== null && (
        <ErrorBanner error={initError} onRetry={handleRetryInit} />
      )}

      {loadingInit ? (
        <div className="panel" aria-busy="true">
          <p>Loading current configuration and certificate store metadata...</p>
        </div>
      ) : appliedConfig ? (
        <div className="panel" data-testid="wizard-success-panel">
          <div className="banner banner--ok" role="status">
            <div className="banner__content">
              <div className="banner__title-row">
                <StatusBadge variant="ok" label="Configuration Applied" size="md" />
                <span>Revision {appliedConfig.revision} committed cleanly</span>
              </div>
              <p style={{ fontSize: 'var(--text-sm)' }}>
                Instance <span className="mono">{appliedConfig.instanceId}</span> ({appliedConfig.role}) is now active.
              </p>
            </div>
          </div>

          {appliedConfig.role === 'client' && appliedConfig.mappings.length > 0 && (
            <div style={{ marginTop: 'var(--space-4)' }}>
              <h3 style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2)' }}>
                SSMS Local Endpoints
              </h3>
              <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
                {appliedConfig.mappings.map((m) => (
                  <li key={m.id} className="mono" style={{ fontSize: 'var(--text-sm)' }}>
                    {m.label}: {formatSsmsEndpoint(m.bindAddress, m.localPort)}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="wizard-footer" style={{ marginTop: 'var(--space-4)' }}>
            <button type="button" className="btn" onClick={() => onNavigate?.('diagnostics')}>
              Run Diagnostics
            </button>
            <button type="button" className="btn btn--primary" onClick={() => onNavigate?.('overview')}>
              Go to Overview
            </button>
          </div>
        </div>
      ) : (
        <div className="panel">
          <h3 className="panel__title" style={{ marginBottom: 'var(--space-4)' }}>
            Step {step + 1} of 6: {steps[step]!.title}
          </h3>

          {step === 0 && (
            <div className="form-grid" data-testid="wizard-step-0">
              <div className="field">
                <label className="field__label" htmlFor="wizard-role">
                  Host Role
                </label>
                <input
                  id="wizard-role"
                  className="input"
                  value={draft.role === 'gateway' ? 'Gateway (Server)' : 'Client (Workstation)'}
                  readOnly
                />
                <span className="field__hint">Role is fixed by the installed host executable.</span>
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-instance-id">
                  Instance ID
                </label>
                <input
                  id="wizard-instance-id"
                  className="input mono"
                  value={draft.instanceId}
                  {...getErrorProps('instanceId', 'wizard-instance-id-error')}
                  onChange={(e) => {
                    clearFieldError('instanceId');
                    updateDraft((prev) => ({ ...prev, instanceId: e.target.value }));
                  }}
                />
                {fieldErrors.instanceId && (
                  <span id="wizard-instance-id-error" className="field__error">
                    {fieldErrors.instanceId}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mgmt-bind">
                  Management Bind Address
                </label>
                <select
                  id="wizard-mgmt-bind"
                  className="select mono"
                  value={draft.management.bindAddress}
                  onChange={(e) =>
                    updateDraft((prev) => ({
                      ...prev,
                      management: {
                        ...prev.management,
                        bindAddress: e.target.value as '127.0.0.1' | '::1',
                      },
                    }))
                  }
                >
                  <option value="127.0.0.1">127.0.0.1 (IPv4 Loopback)</option>
                  <option value="::1">::1 (IPv6 Loopback)</option>
                </select>
                <span className="field__hint">Management API is strictly local loopback only.</span>
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mgmt-port">
                  Management Port
                </label>
                <input
                  id="wizard-mgmt-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="input mono"
                  value={numericText['management.port'] ?? String(draft.management.port)}
                  {...getErrorProps('management.port', 'wizard-mgmt-port-error')}
                  onChange={(e) =>
                    handleNumericFieldChange('management.port', e.target.value, (port) =>
                      updateDraft((prev) => ({
                        ...prev,
                        management: {
                          ...prev.management,
                          port,
                        },
                      })),
                    )
                  }
                />
                {fieldErrors['management.port'] && (
                  <span id="wizard-mgmt-port-error" className="field__error">
                    {fieldErrors['management.port']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-admin-group">
                  Windows Admin Group
                </label>
                <input
                  id="wizard-admin-group"
                  className="input"
                  value={draft.management.adminGroup}
                  {...getErrorProps('management.adminGroup', 'wizard-admin-group-error')}
                  onChange={(e) => {
                    clearFieldError('management.adminGroup');
                    updateDraft((prev) => ({
                      ...prev,
                      management: { ...prev.management, adminGroup: e.target.value },
                    }));
                  }}
                />
                {fieldErrors['management.adminGroup'] && (
                  <span id="wizard-admin-group-error" className="field__error">
                    {fieldErrors['management.adminGroup']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-operator-group">
                  Windows Operator Group
                </label>
                <input
                  id="wizard-operator-group"
                  className="input"
                  value={draft.management.operatorGroup}
                  {...getErrorProps('management.operatorGroup', 'wizard-operator-group-error')}
                  onChange={(e) => {
                    clearFieldError('management.operatorGroup');
                    updateDraft((prev) => ({
                      ...prev,
                      management: { ...prev.management, operatorGroup: e.target.value },
                    }));
                  }}
                />
                {fieldErrors['management.operatorGroup'] && (
                  <span id="wizard-operator-group-error" className="field__error">
                    {fieldErrors['management.operatorGroup']}
                  </span>
                )}
              </div>
            </div>
          )}

          {step === 1 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }} data-testid="wizard-step-1">
              {certificates.length > 0 && (
                <div>
                  <h4 style={{ fontSize: 'var(--text-sm)', marginBottom: 'var(--space-2)' }}>
                    Discovered Windows Certificate Store Entries
                  </h4>
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th scope="col">Subject</th>
                          <th scope="col">Store</th>
                          <th scope="col">Fingerprint</th>
                          <th scope="col">Eligibility</th>
                          <th scope="col">Select</th>
                        </tr>
                      </thead>
                      <tbody>
                        {certificates.map((cert) => (
                          <tr key={`${cert.store}-${cert.fingerprintSha256}`}>
                            <td>{cert.subject || '(No subject)'}</td>
                            <td>{cert.store}</td>
                            <td className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                              {cert.fingerprintSha256}
                            </td>
                            <td>
                              <StatusBadge
                                variant={cert.eligible && cert.hasAccessibleKey ? 'ok' : 'danger'}
                                label={
                                  cert.eligible && cert.hasAccessibleKey ? 'Eligible' : 'Ineligible'
                                }
                              />
                            </td>
                            <td>
                              <button
                                type="button"
                                className="btn btn--sm"
                                disabled={!cert.eligible || !cert.hasAccessibleKey}
                                onClick={() => {
                                  updateDraft((prev) => {
                                    if (prev.role === 'gateway') {
                                      return {
                                        ...prev,
                                        listener: {
                                          ...prev.listener,
                                          certificate: {
                                            store: cert.store,
                                            fingerprintSha256: cert.fingerprintSha256,
                                          },
                                        },
                                      };
                                    }
                                    const firstProfile = prev.profiles[0]!;
                                    return {
                                      ...prev,
                                      profiles: [
                                        {
                                          ...firstProfile,
                                          certificate: {
                                            store: cert.store,
                                            fingerprintSha256: cert.fingerprintSha256,
                                          },
                                        },
                                        ...prev.profiles.slice(1),
                                      ],
                                    };
                                  });
                                }}
                              >
                                Use Certificate
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="form-grid">
                <div className="field">
                  <label className="field__label" htmlFor="wizard-cert-store">
                    Certificate Store
                  </label>
                  <select
                    id="wizard-cert-store"
                    className="select"
                    value={currentCertificate?.store ?? 'LocalMachine'}
                    onChange={(e) => {
                      const nextStore = e.target.value as 'LocalMachine' | 'CurrentUser';
                      updateDraft((prev) => {
                        if (prev.role === 'gateway') {
                          return {
                            ...prev,
                            listener: {
                              ...prev.listener,
                              certificate: { ...prev.listener.certificate, store: nextStore },
                            },
                          };
                        }
                        const first = prev.profiles[0]!;
                        return {
                          ...prev,
                          profiles: [
                            { ...first, certificate: { ...first.certificate, store: nextStore } },
                            ...prev.profiles.slice(1),
                          ],
                        };
                      });
                    }}
                  >
                    <option value="LocalMachine">LocalMachine</option>
                    <option value="CurrentUser">CurrentUser</option>
                  </select>
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-cert-fp">
                    mTLS Certificate SHA-256 Fingerprint
                  </label>
                  <input
                    id="wizard-cert-fp"
                    className="input mono"
                    placeholder="64-character hex SHA-256 fingerprint"
                    value={currentCertificate?.fingerprintSha256 ?? ''}
                    {...getErrorProps('certificate.fingerprintSha256', 'wizard-cert-fp-error')}
                    onChange={(e) => {
                      const fp = e.target.value;
                      clearFieldError('certificate.fingerprintSha256');
                      updateDraft((prev) => {
                        if (prev.role === 'gateway') {
                          return {
                            ...prev,
                            listener: {
                              ...prev.listener,
                              certificate: { ...prev.listener.certificate, fingerprintSha256: fp },
                            },
                          };
                        }
                        const first = prev.profiles[0]!;
                        return {
                          ...prev,
                          profiles: [
                            { ...first, certificate: { ...first.certificate, fingerprintSha256: fp } },
                            ...prev.profiles.slice(1),
                          ],
                        };
                      });
                    }}
                  />
                  {fieldErrors['certificate.fingerprintSha256'] && (
                    <span id="wizard-cert-fp-error" className="field__error">
                      {fieldErrors['certificate.fingerprintSha256']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-trusted-roots">
                    Trusted Root SHA-256 Fingerprints
                  </label>
                  <textarea
                    id="wizard-trusted-roots"
                    className="textarea mono"
                    rows={3}
                    placeholder="One or more 64-character hex fingerprints (comma or newline separated)"
                    value={trustedRootsText}
                    {...getErrorProps('trust.trustedRootFingerprints', 'wizard-trusted-roots-error')}
                    onChange={(e) => {
                      const text = e.target.value;
                      setTrustedRootsText(text);
                      clearFieldError('trust.trustedRootFingerprints');
                      const roots = parseCsvOrLines(text);
                      updateDraft((prev) => {
                        if (prev.role === 'gateway') {
                          return {
                            ...prev,
                            listener: {
                              ...prev.listener,
                              trust: { ...prev.listener.trust, trustedRootFingerprints: roots },
                            },
                          };
                        }
                        const first = prev.profiles[0]!;
                        return {
                          ...prev,
                          profiles: [
                            { ...first, trust: { ...first.trust, trustedRootFingerprints: roots } },
                            ...prev.profiles.slice(1),
                          ],
                        };
                      });
                    }}
                  />
                  {fieldErrors['trust.trustedRootFingerprints'] && (
                    <span id="wizard-trusted-roots-error" className="field__error">
                      {fieldErrors['trust.trustedRootFingerprints']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-revocation">
                    Certificate Revocation Mode
                  </label>
                  <input
                    id="wizard-revocation"
                    className="input"
                    value={currentTrust?.revocationMode ?? 'Online'}
                    readOnly
                  />
                  <span className="field__hint">
                    Online CRL/OCSP checking is mandatory per TLS security policy.
                  </span>
                </div>
              </div>
            </div>
          )}

          {step === 2 && draft.role === 'gateway' && (
            <div className="form-grid" data-testid="wizard-step-2">
              <div className="field">
                <label className="field__label" htmlFor="wizard-gw-bind">
                  Listener Bind Address
                </label>
                <input
                  id="wizard-gw-bind"
                  className="input mono"
                  value={(draft as GatewayConfig).listener.bindAddress}
                  {...getErrorProps('listener.bindAddress', 'wizard-gw-bind-error')}
                  onChange={(e) => {
                    clearFieldError('listener.bindAddress');
                    updateDraft((prev) =>
                      prev.role === 'gateway'
                        ? { ...prev, listener: { ...prev.listener, bindAddress: e.target.value } }
                        : prev,
                    );
                  }}
                />
                {fieldErrors['listener.bindAddress'] && (
                  <span id="wizard-gw-bind-error" className="field__error">
                    {fieldErrors['listener.bindAddress']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-gw-port">
                  Listener Port
                </label>
                <input
                  id="wizard-gw-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="input mono"
                  value={numericText['listener.port'] ?? String(draft.listener.port)}
                  {...getErrorProps('listener.port', 'wizard-gw-port-error')}
                  onChange={(e) =>
                    handleNumericFieldChange('listener.port', e.target.value, (port) =>
                      updateDraft((prev) =>
                        prev.role === 'gateway'
                          ? { ...prev, listener: { ...prev.listener, port } }
                          : prev,
                      ),
                    )
                  }
                />
                {fieldErrors['listener.port'] && (
                  <span id="wizard-gw-port-error" className="field__error">
                    {fieldErrors['listener.port']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-gw-transport">
                  Transport Protocol
                </label>
                <select
                  id="wizard-gw-transport"
                  className="select"
                  value={draft.listener.transport}
                  onChange={(e) =>
                    updateDraft((prev) =>
                      prev.role === 'gateway'
                        ? {
                            ...prev,
                            listener: {
                              ...prev.listener,
                              transport: e.target.value as 'TcpTls' | 'WebSocket',
                            },
                          }
                        : prev,
                    )
                  }
                >
                  <option value="TcpTls">TcpTls (Direct mTLS)</option>
                  <option value="WebSocket" disabled={!draft.features.webSocket}>
                    WebSocket (/tunnel/v1){!draft.features.webSocket ? ' — Feature disabled' : ''}
                  </option>
                </select>
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-gw-cidrs">
                  Allowed Source CIDRs
                </label>
                <input
                  id="wizard-gw-cidrs"
                  className="input mono"
                  value={sourceCidrsText}
                  {...getErrorProps('listener.allowedSourceCidrs', 'wizard-gw-cidrs-error')}
                  onChange={(e) => {
                    setSourceCidrsText(e.target.value);
                    clearFieldError('listener.allowedSourceCidrs');
                    const cidrs = parseCsvOrLines(e.target.value);
                    updateDraft((prev) =>
                      prev.role === 'gateway'
                        ? { ...prev, listener: { ...prev.listener, allowedSourceCidrs: cidrs } }
                        : prev,
                    );
                  }}
                />
                {fieldErrors['listener.allowedSourceCidrs'] && (
                  <span id="wizard-gw-cidrs-error" className="field__error">
                    {fieldErrors['listener.allowedSourceCidrs']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-gw-probe-interval">
                  Probe Interval (seconds)
                </label>
                <input
                  id="wizard-gw-probe-interval"
                  type="number"
                  min={60}
                  max={3600}
                  className="input mono"
                  value={numericText.probeIntervalSeconds ?? String(draft.probeIntervalSeconds)}
                  {...getErrorProps('probeIntervalSeconds', 'wizard-gw-probe-interval-error')}
                  onChange={(e) =>
                    handleNumericFieldChange(
                      'probeIntervalSeconds',
                      e.target.value,
                      (probeIntervalSeconds) =>
                        updateDraft((prev) =>
                          prev.role === 'gateway' ? { ...prev, probeIntervalSeconds } : prev,
                        ),
                    )
                  }
                />
                {fieldErrors.probeIntervalSeconds && (
                  <span id="wizard-gw-probe-interval-error" className="field__error">
                    {fieldErrors.probeIntervalSeconds}
                  </span>
                )}
              </div>
            </div>
          )}

          {step === 2 && draft.role === 'client' && (
            <div className="form-grid" data-testid="wizard-step-2">
              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-id">
                  Gateway Profile ID
                </label>
                <input
                  id="wizard-profile-id"
                  className="input mono"
                  value={draft.profiles[0]?.id ?? ''}
                  {...getErrorProps('profile.id', 'wizard-profile-id-error')}
                  onChange={(e) => {
                    const id = e.target.value;
                    clearFieldError('profile.id');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.profiles[0]!;
                      const firstMapping = prev.mappings[0];
                      return {
                        ...prev,
                        profiles: [{ ...first, id }, ...prev.profiles.slice(1)],
                        mappings: firstMapping
                          ? [{ ...firstMapping, profileId: id }, ...prev.mappings.slice(1)]
                          : prev.mappings,
                      };
                    });
                  }}
                />
                {fieldErrors['profile.id'] && (
                  <span id="wizard-profile-id-error" className="field__error">
                    {fieldErrors['profile.id']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-label">
                  Profile Label
                </label>
                <input
                  id="wizard-profile-label"
                  className="input"
                  value={draft.profiles[0]?.label ?? ''}
                  {...getErrorProps('profile.label', 'wizard-profile-label-error')}
                  onChange={(e) => {
                    clearFieldError('profile.label');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.profiles[0]!;
                      return {
                        ...prev,
                        profiles: [{ ...first, label: e.target.value }, ...prev.profiles.slice(1)],
                      };
                    });
                  }}
                />
                {fieldErrors['profile.label'] && (
                  <span id="wizard-profile-label-error" className="field__error">
                    {fieldErrors['profile.label']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-host">
                  Gateway Host (DNS or IP)
                </label>
                <input
                  id="wizard-profile-host"
                  className="input mono"
                  value={draft.profiles[0]?.host ?? ''}
                  {...getErrorProps('profile.host', 'wizard-profile-host-error')}
                  onChange={(e) => {
                    clearFieldError('profile.host');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.profiles[0]!;
                      return {
                        ...prev,
                        profiles: [{ ...first, host: e.target.value }, ...prev.profiles.slice(1)],
                      };
                    });
                  }}
                />
                {fieldErrors['profile.host'] && (
                  <span id="wizard-profile-host-error" className="field__error">
                    {fieldErrors['profile.host']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-port">
                  Gateway Port
                </label>
                <input
                  id="wizard-profile-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="input mono"
                  value={numericText['profile.port'] ?? String(draft.profiles[0]?.port ?? 7443)}
                  {...getErrorProps('profile.port', 'wizard-profile-port-error')}
                  onChange={(e) =>
                    handleNumericFieldChange('profile.port', e.target.value, (port) =>
                      updateDraft((prev) => {
                        if (prev.role !== 'client') return prev;
                        const first = prev.profiles[0]!;
                        return {
                          ...prev,
                          profiles: [
                            { ...first, port },
                            ...prev.profiles.slice(1),
                          ],
                        };
                      }),
                    )
                  }
                />
                {fieldErrors['profile.port'] && (
                  <span id="wizard-profile-port-error" className="field__error">
                    {fieldErrors['profile.port']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-sni">
                  Expected TLS Server Name
                </label>
                <input
                  id="wizard-profile-sni"
                  className="input mono"
                  value={draft.profiles[0]?.expectedServerName ?? ''}
                  {...getErrorProps('profile.expectedServerName', 'wizard-profile-sni-error')}
                  onChange={(e) => {
                    clearFieldError('profile.expectedServerName');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.profiles[0]!;
                      return {
                        ...prev,
                        profiles: [
                          { ...first, expectedServerName: e.target.value },
                          ...prev.profiles.slice(1),
                        ],
                      };
                    });
                  }}
                />
                {fieldErrors['profile.expectedServerName'] && (
                  <span id="wizard-profile-sni-error" className="field__error">
                    {fieldErrors['profile.expectedServerName']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-profile-transport">
                  Transport Protocol
                </label>
                <select
                  id="wizard-profile-transport"
                  className="select"
                  value={draft.profiles[0]?.transport ?? 'TcpTls'}
                  onChange={(e) =>
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.profiles[0]!;
                      return {
                        ...prev,
                        profiles: [
                          { ...first, transport: e.target.value as 'TcpTls' | 'WebSocket' },
                          ...prev.profiles.slice(1),
                        ],
                      };
                    })
                  }
                >
                  <option value="TcpTls">TcpTls (Direct mTLS)</option>
                  <option value="WebSocket" disabled={!draft.features.webSocket}>
                    WebSocket (/tunnel/v1){!draft.features.webSocket ? ' — Feature disabled' : ''}
                  </option>
                </select>
              </div>
            </div>
          )}

          {step === 3 && draft.role === 'gateway' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }} data-testid="wizard-step-3">
              <div className="form-grid">
                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-id">
                    Initial Route ID
                  </label>
                  <input
                    id="wizard-route-id"
                    className="input mono"
                    value={draft.routes[0]?.id ?? ''}
                    {...getErrorProps('route.id', 'wizard-route-id-error')}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      clearFieldError('route.id');
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.routes[0]!;
                        const firstIdentity = prev.identities[0];
                        return {
                          ...prev,
                          routes: [{ ...first, id: nextId }, ...prev.routes.slice(1)],
                          identities: firstIdentity
                            ? [{ ...firstIdentity, allowedRouteIds: [nextId] }, ...prev.identities.slice(1)]
                            : prev.identities,
                        };
                      });
                    }}
                  />
                  {fieldErrors['route.id'] && (
                    <span id="wizard-route-id-error" className="field__error">
                      {fieldErrors['route.id']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-label">
                    Route Label
                  </label>
                  <input
                    id="wizard-route-label"
                    className="input"
                    value={draft.routes[0]?.label ?? ''}
                    {...getErrorProps('route.label', 'wizard-route-label-error')}
                    onChange={(e) => {
                      clearFieldError('route.label');
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.routes[0]!;
                        return {
                          ...prev,
                          routes: [{ ...first, label: e.target.value }, ...prev.routes.slice(1)],
                        };
                      });
                    }}
                  />
                  {fieldErrors['route.label'] && (
                    <span id="wizard-route-label-error" className="field__error">
                      {fieldErrors['route.label']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-env">
                    Environment
                  </label>
                  <select
                    id="wizard-route-env"
                    className="select"
                    value={draft.routes[0]?.environment ?? 'dev'}
                    onChange={(e) =>
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.routes[0]!;
                        const env = e.target.value as 'dev' | 'test' | 'staging' | 'prod' | 'other';
                        return {
                          ...prev,
                          routes: [
                            { ...first, environment: env, protected: env === 'prod' ? true : first.protected },
                            ...prev.routes.slice(1),
                          ],
                        };
                      })
                    }
                  >
                    <option value="dev">dev</option>
                    <option value="test">test</option>
                    <option value="staging">staging</option>
                    <option value="prod">prod</option>
                    <option value="other">other</option>
                  </select>
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-host">
                    Destination SQL Host
                  </label>
                  <input
                    id="wizard-route-host"
                    className="input mono"
                    value={draft.routes[0]?.host ?? ''}
                    {...getErrorProps('route.host', 'wizard-route-host-error')}
                    onChange={(e) => {
                      clearFieldError('route.host');
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.routes[0]!;
                        return {
                          ...prev,
                          routes: [{ ...first, host: e.target.value }, ...prev.routes.slice(1)],
                        };
                      });
                    }}
                  />
                  {fieldErrors['route.host'] && (
                    <span id="wizard-route-host-error" className="field__error">
                      {fieldErrors['route.host']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-port">
                    Destination SQL Port
                  </label>
                  <input
                    id="wizard-route-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="input mono"
                    value={numericText['route.port'] ?? String(draft.routes[0]?.port ?? 1433)}
                    {...getErrorProps('route.port', 'wizard-route-port-error')}
                    onChange={(e) =>
                      handleNumericFieldChange('route.port', e.target.value, (port) =>
                        updateDraft((prev) => {
                          if (prev.role !== 'gateway') return prev;
                          const first = prev.routes[0]!;
                          return {
                            ...prev,
                            routes: [
                              { ...first, port },
                              ...prev.routes.slice(1),
                            ],
                          };
                        }),
                      )
                    }
                  />
                  {fieldErrors['route.port'] && (
                    <span id="wizard-route-port-error" className="field__error">
                      {fieldErrors['route.port']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-route-cidrs">
                    Allowed Destination CIDRs
                  </label>
                  <input
                    id="wizard-route-cidrs"
                    className="input mono"
                    value={routeCidrsText}
                    {...getErrorProps('route.allowedCidrs', 'wizard-route-cidrs-error')}
                    onChange={(e) => {
                      setRouteCidrsText(e.target.value);
                      clearFieldError('route.allowedCidrs');
                      const cidrs = parseCsvOrLines(e.target.value);
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.routes[0]!;
                        return {
                          ...prev,
                          routes: [{ ...first, allowedCidrs: cidrs }, ...prev.routes.slice(1)],
                        };
                      });
                    }}
                  />
                  {fieldErrors['route.allowedCidrs'] && (
                    <span id="wizard-route-cidrs-error" className="field__error">
                      {fieldErrors['route.allowedCidrs']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-identity-id">
                    Authorized Client Identity ID
                  </label>
                  <input
                    id="wizard-identity-id"
                    className="input mono"
                    value={draft.identities[0]?.id ?? ''}
                    {...getErrorProps('identity.id', 'wizard-identity-id-error')}
                    onChange={(e) => {
                      clearFieldError('identity.id');
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.identities[0]!;
                        return {
                          ...prev,
                          identities: [{ ...first, id: e.target.value }, ...prev.identities.slice(1)],
                        };
                      });
                    }}
                  />
                  {fieldErrors['identity.id'] && (
                    <span id="wizard-identity-id-error" className="field__error">
                      {fieldErrors['identity.id']}
                    </span>
                  )}
                </div>

                <div className="field">
                  <label className="field__label" htmlFor="wizard-identity-fps">
                    Authorized Client Fingerprints (SHA-256)
                  </label>
                  <textarea
                    id="wizard-identity-fps"
                    className="textarea mono"
                    rows={2}
                    placeholder="64-character hex SHA-256 fingerprint(s)"
                    value={identityFingerprintsText}
                    {...getErrorProps('identity.fingerprints', 'wizard-identity-fps-error')}
                    onChange={(e) => {
                      setIdentityFingerprintsText(e.target.value);
                      clearFieldError('identity.fingerprints');
                      const fps = parseCsvOrLines(e.target.value);
                      updateDraft((prev) => {
                        if (prev.role !== 'gateway') return prev;
                        const first = prev.identities[0]!;
                        return {
                          ...prev,
                          identities: [{ ...first, fingerprints: fps }, ...prev.identities.slice(1)],
                        };
                      });
                    }}
                  />
                  {fieldErrors['identity.fingerprints'] && (
                    <span id="wizard-identity-fps-error" className="field__error">
                      {fieldErrors['identity.fingerprints']}
                    </span>
                  )}
                </div>
              </div>
            </div>
          )}

          {step === 3 && draft.role === 'client' && (
            <div className="form-grid" data-testid="wizard-step-3">
              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-id">
                  Local Mapping ID
                </label>
                <input
                  id="wizard-mapping-id"
                  className="input mono"
                  value={draft.mappings[0]?.id ?? ''}
                  {...getErrorProps('mapping.id', 'wizard-mapping-id-error')}
                  onChange={(e) => {
                    clearFieldError('mapping.id');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [{ ...first, id: e.target.value }, ...prev.mappings.slice(1)],
                      };
                    });
                  }}
                />
                {fieldErrors['mapping.id'] && (
                  <span id="wizard-mapping-id-error" className="field__error">
                    {fieldErrors['mapping.id']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-label">
                  Mapping Label
                </label>
                <input
                  id="wizard-mapping-label"
                  className="input"
                  value={draft.mappings[0]?.label ?? ''}
                  {...getErrorProps('mapping.label', 'wizard-mapping-label-error')}
                  onChange={(e) => {
                    clearFieldError('mapping.label');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [{ ...first, label: e.target.value }, ...prev.mappings.slice(1)],
                      };
                    });
                  }}
                />
                {fieldErrors['mapping.label'] && (
                  <span id="wizard-mapping-label-error" className="field__error">
                    {fieldErrors['mapping.label']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-env">
                  Environment
                </label>
                <select
                  id="wizard-mapping-env"
                  className="select"
                  value={draft.mappings[0]?.environment ?? 'dev'}
                  onChange={(e) =>
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [
                          {
                            ...first,
                            environment: e.target.value as 'dev' | 'test' | 'staging' | 'prod' | 'other',
                          },
                          ...prev.mappings.slice(1),
                        ],
                      };
                    })
                  }
                >
                  <option value="dev">dev</option>
                  <option value="test">test</option>
                  <option value="staging">staging</option>
                  <option value="prod">prod</option>
                  <option value="other">other</option>
                </select>
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-route-id">
                  Remote Gateway Route ID
                </label>
                <input
                  id="wizard-mapping-route-id"
                  className="input mono"
                  value={draft.mappings[0]?.routeId ?? ''}
                  {...getErrorProps('mapping.routeId', 'wizard-mapping-route-id-error')}
                  onChange={(e) => {
                    clearFieldError('mapping.routeId');
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [{ ...first, routeId: e.target.value }, ...prev.mappings.slice(1)],
                      };
                    });
                  }}
                />
                {fieldErrors['mapping.routeId'] && (
                  <span id="wizard-mapping-route-id-error" className="field__error">
                    {fieldErrors['mapping.routeId']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-bind">
                  Local Loopback Bind Address
                </label>
                <select
                  id="wizard-mapping-bind"
                  className="select mono"
                  value={draft.mappings[0]?.bindAddress ?? '127.0.0.1'}
                  onChange={(e) =>
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [
                          { ...first, bindAddress: e.target.value as '127.0.0.1' | '::1' },
                          ...prev.mappings.slice(1),
                        ],
                      };
                    })
                  }
                >
                  <option value="127.0.0.1">127.0.0.1</option>
                  <option value="::1">::1</option>
                </select>
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-port">
                  Local Port
                </label>
                <input
                  id="wizard-mapping-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="input mono"
                  value={numericText['mapping.localPort'] ?? String(draft.mappings[0]?.localPort ?? 14331)}
                  {...getErrorProps('mapping.localPort', 'wizard-mapping-port-error')}
                  onChange={(e) =>
                    handleNumericFieldChange('mapping.localPort', e.target.value, (localPort) =>
                      updateDraft((prev) => {
                        if (prev.role !== 'client') return prev;
                        const first = prev.mappings[0]!;
                        return {
                          ...prev,
                          mappings: [
                            { ...first, localPort },
                            ...prev.mappings.slice(1),
                          ],
                        };
                      }),
                    )
                  }
                />
                {fieldErrors['mapping.localPort'] && (
                  <span id="wizard-mapping-port-error" className="field__error">
                    {fieldErrors['mapping.localPort']}
                  </span>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-sql-name">
                  SQL Expected Server Name (optional)
                </label>
                <input
                  id="wizard-mapping-sql-name"
                  className="input mono"
                  value={draft.mappings[0]?.sqlExpectedServerName ?? ''}
                  onChange={(e) =>
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [
                          { ...first, sqlExpectedServerName: e.target.value },
                          ...prev.mappings.slice(1),
                        ],
                      };
                    })
                  }
                />
              </div>

              <div className="field">
                <label className="field__label" htmlFor="wizard-mapping-spn">
                  SQL Server SPN Hint (optional)
                </label>
                <input
                  id="wizard-mapping-spn"
                  className="input mono"
                  value={draft.mappings[0]?.sqlServerSpn ?? ''}
                  onChange={(e) =>
                    updateDraft((prev) => {
                      if (prev.role !== 'client') return prev;
                      const first = prev.mappings[0]!;
                      return {
                        ...prev,
                        mappings: [
                          { ...first, sqlServerSpn: e.target.value },
                          ...prev.mappings.slice(1),
                        ],
                      };
                    })
                  }
                />
              </div>
            </div>
          )}

          {step === 4 && draft.role === 'client' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }} data-testid="wizard-step-4">
              <div className="banner banner--warn" role="region" aria-label="Loopback trust disclosure">
                <div className="banner__content">
                  <div className="banner__title-row">
                    <StatusBadge variant="warn" label="SEC-08 Local Trust Boundary" />
                    <span>Loopback Ports Do Not Provide OS-User Isolation</span>
                  </div>
                  <p style={{ fontSize: 'var(--text-sm)' }}>
                    Enabled local mappings bind exclusively to loopback (
                    <span className="mono">
                      {formatHostPort(
                        draft.mappings[0]?.bindAddress ?? '127.0.0.1',
                        draft.mappings[0]?.localPort ?? 14331,
                      )}
                    </span>
                    ). On a shared or multi-user Windows host, any local process running on the machine can reach an open loopback port. Do not enable this configuration on untrusted shared machines without formal risk acceptance.
                  </p>
                </div>
              </div>

              <label className="checkbox-row">
                <input
                  id="wizard-local-trust-accepted"
                  type="checkbox"
                  checked={(draft as ClientConfig).localTrustAccepted}
                  {...getErrorProps('localTrustAccepted', 'wizard-local-trust-accepted-error')}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    clearFieldError('localTrustAccepted');
                    updateDraft((prev) =>
                      prev.role === 'client' ? { ...prev, localTrustAccepted: checked } : prev,
                    );
                  }}
                />
                <span>
                  <strong>I accept the local loopback trust boundary (SEC-08).</strong> This workstation is dedicated or formally approved for local SQL Tunnel loopback forwarding, and I understand SQL authentication remains enforced end-to-end by SQL Server.
                </span>
              </label>
              {fieldErrors.localTrustAccepted && (
                <span id="wizard-local-trust-accepted-error" className="field__error" role="alert">
                  {fieldErrors.localTrustAccepted}
                </span>
              )}
            </div>
          )}

          {step === 4 && draft.role === 'gateway' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }} data-testid="wizard-step-4">
              <div className="banner banner--info">
                <div className="banner__content">
                  <div className="banner__title-row">
                    <StatusBadge variant="info" label="Gateway Security Summary" />
                    <span>Default-Deny mTLS & Destination Policy</span>
                  </div>
                  <ul style={{ margin: '0.25rem 0 0 1.25rem', padding: 0, fontSize: 'var(--text-sm)' }}>
                    <li>Mutual TLS enforced with Online certificate revocation checking.</li>
                    <li>
                      Allowed source CIDRs:{' '}
                      <span className="mono">{draft.listener.allowedSourceCidrs.join(', ')}</span>
                    </li>
                    <li>
                      Route <span className="mono">{draft.routes[0]?.id}</span> restricted to{' '}
                      <span className="mono">{draft.routes[0]?.allowedCidrs.join(', ')}</span>
                    </li>
                    <li>
                      Authorized client identities: <span className="mono">{draft.identities.length}</span>
                    </li>
                  </ul>
                </div>
              </div>

              <label className="checkbox-row">
                <input
                  id="wizard-gateway-security-reviewed"
                  type="checkbox"
                  checked={gatewaySecurityReviewed}
                  {...getErrorProps('gatewaySecurityReviewed', 'wizard-gateway-security-reviewed-error')}
                  onChange={(e) => {
                    setGatewaySecurityReviewed(e.target.checked);
                    clearFieldError('gatewaySecurityReviewed');
                  }}
                />
                <span>
                  I have reviewed the gateway trust roots, source CIDRs, and identity allowlists and am ready to validate and commit.
                </span>
              </label>
              {fieldErrors.gatewaySecurityReviewed && (
                <span id="wizard-gateway-security-reviewed-error" className="field__error" role="alert">
                  {fieldErrors.gatewaySecurityReviewed}
                </span>
              )}
            </div>
          )}

          {step === 5 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }} data-testid="wizard-step-5">
              <div className="panel" style={{ backgroundColor: 'var(--bg-surface-muted)' }}>
                <h4 style={{ fontSize: 'var(--text-base)', marginBottom: 'var(--space-2)' }}>
                  Configuration Preview (If-Match: <span className="mono">{etag}</span>)
                </h4>
                <dl
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(14rem, 1fr))',
                    gap: 'var(--space-3)',
                    margin: 0,
                    fontSize: 'var(--text-sm)',
                  }}
                >
                  <div>
                    <dt style={{ color: 'var(--text-muted)' }}>Instance & Role</dt>
                    <dd className="mono" style={{ margin: 0 }}>
                      {draft.instanceId} ({draft.role})
                    </dd>
                  </div>
                  <div>
                    <dt style={{ color: 'var(--text-muted)' }}>Management Endpoint</dt>
                    <dd className="mono" style={{ margin: 0 }}>
                      {formatHostPort(draft.management.bindAddress, draft.management.port)}
                    </dd>
                  </div>
                  <div>
                    <dt style={{ color: 'var(--text-muted)' }}>Certificate</dt>
                    <dd className="mono" style={{ margin: 0 }}>
                      {currentCertificate?.store}: {currentCertificate?.fingerprintSha256.slice(0, 16)}…
                    </dd>
                  </div>
                  {draft.role === 'gateway' ? (
                    <div>
                      <dt style={{ color: 'var(--text-muted)' }}>Gateway Listener & Route</dt>
                      <dd className="mono" style={{ margin: 0 }}>
                        {formatHostPort(draft.listener.bindAddress, draft.listener.port)} → {draft.routes[0]?.id} ({formatHostPort(draft.routes[0]?.host ?? '', draft.routes[0]?.port ?? 1433)})
                      </dd>
                    </div>
                  ) : (
                    <div>
                      <dt style={{ color: 'var(--text-muted)' }}>Profile & Local Mapping</dt>
                      <dd className="mono" style={{ margin: 0 }}>
                        {formatHostPort(draft.profiles[0]?.host ?? '', draft.profiles[0]?.port ?? 7443)} ·{' '}
                        {formatSsmsEndpoint(
                          draft.mappings[0]?.bindAddress ?? '127.0.0.1',
                          draft.mappings[0]?.localPort ?? 14331,
                        )}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>

              {requiresProdConfirm && (
                <div>
                  <label className="checkbox-row">
                    <input
                      id="wizard-confirm-production"
                      type="checkbox"
                      checked={confirmProduction}
                      {...getErrorProps('confirmProduction', 'wizard-confirm-production-error')}
                      onChange={(e) => {
                        setConfirmProduction(e.target.checked);
                        clearFieldError('confirmProduction');
                      }}
                    />
                    <span>
                      <strong>Production Change Confirmation (SEC-12):</strong> This configuration includes a <span className="mono">prod</span> or protected route. Confirm committing production settings.
                    </span>
                  </label>
                  {fieldErrors.confirmProduction && (
                    <span id="wizard-confirm-production-error" className="field__error" role="alert">
                      {fieldErrors.confirmProduction}
                    </span>
                  )}
                </div>
              )}

              {validationResult && (
                <div
                  className={`banner ${validationResult.valid ? 'banner--ok' : 'banner--danger'}`}
                  role="status"
                  data-testid="wizard-validation-result"
                >
                  <div className="banner__content">
                    <div className="banner__title-row">
                      <StatusBadge
                        variant={validationResult.valid ? 'ok' : 'danger'}
                        label={validationResult.valid ? 'Validation Passed' : 'Validation Failed'}
                      />
                      <span>
                        {validationResult.valid
                          ? 'Candidate configuration satisfies schema and policy checks.'
                          : 'Fix the reported field errors before applying.'}
                      </span>
                    </div>
                    {validationResult.fieldErrors.length > 0 && (
                      <ul style={{ margin: '0.25rem 0 0 1.25rem', padding: 0, fontSize: 'var(--text-xs)' }}>
                        {validationResult.fieldErrors.map((fe, idx) => (
                          <li key={`${fe.field}-${idx}`}>
                            <span className="mono">{fe.field}</span>: {fe.message}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}

              {submitError !== null && (
                <div>
                  <ErrorBanner error={submitError} />
                  {isRevisionConflict && (
                    <div style={{ marginTop: 'var(--space-2)' }}>
                      <button
                        type="button"
                        className="btn btn--sm"
                        onClick={() => void handleReloadRevision()}
                      >
                        Reload Latest Revision (Keep Draft)
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3)', alignItems: 'center' }}>
                <button
                  type="button"
                  className="btn"
                  disabled={!canMutate || validating || submitting}
                  onClick={() => void handleValidate()}
                >
                  {validating ? 'Validating...' : 'Validate Configuration'}
                </button>
                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={
                    !canMutate ||
                    submitting ||
                    validating ||
                    !validationResult?.valid ||
                    (draft.role === 'client' && !draft.localTrustAccepted)
                  }
                  onClick={() => void handleApply()}
                >
                  {submitting ? 'Applying...' : 'Apply Configuration'}
                </button>
              </div>
            </div>
          )}

          <div className="wizard-footer" style={{ marginTop: 'var(--space-5)' }}>
            <button
              type="button"
              className="btn"
              onClick={handleBack}
              disabled={step === 0 || submitting}
            >
              Back
            </button>
            {step < 5 && (
              <button
                type="button"
                className="btn btn--primary"
                onClick={handleNext}
              >
                Next
              </button>
            )}
          </div>
        </div>
      )}

      <ConfirmModal
        open={cancelModalOpen}
        title="Discard setup draft?"
        description="Canceling the setup wizard discards your in-memory draft. No live configuration or trust changes have been made."
        confirmLabel="Discard Draft"
        cancelLabel="Continue Setup"
        variant="danger"
        onConfirm={handleConfirmDiscard}
        onCancel={() => setCancelModalOpen(false)}
      />
    </section>
  );
}
