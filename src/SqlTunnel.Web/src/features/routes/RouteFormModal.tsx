import { useEffect, useMemo, useRef, useState } from 'react';
import type { ClientConfig, Config, GatewayConfig } from '../../api/generated';
import type { ClientMappingConfig, GatewayRouteConfig, RouteEnvironment } from './types';

const ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ENVIRONMENTS: readonly RouteEnvironment[] = ['dev', 'test', 'staging', 'prod', 'other'];

export interface RouteFormModalProps {
  open: boolean;
  mode: 'create' | 'edit';
  config: Config;
  initialGatewayRoute?: GatewayRouteConfig | null;
  initialClientMapping?: ClientMappingConfig | null;
  activeSessions?: number;
  submitting: boolean;
  serverError: string | null;
  serverFieldErrors: readonly { field: string; message: string }[];
  conflict412: boolean;
  onRefreshConflict: () => Promise<void>;
  onSubmitCandidate: (
    candidate: Config,
    options: { confirmProduction: boolean; targetId: string },
  ) => Promise<void>;
  onClose: () => void;
}

interface DraftState {
  id: string;
  label: string;
  environment: RouteEnvironment;
  enabled: boolean;
  // Gateway fields
  host: string;
  port: string;
  allowedCidrs: string;
  isProtected: boolean;
  quota: string;
  // Client fields
  profileId: string;
  routeId: string;
  bindAddress: '127.0.0.1' | '::1';
  localPort: string;
  sqlExpectedServerName: string;
  sqlServerSpn: string;
  secondaryProfileId: string;
}

function buildInitialDraft(
  config: Config,
  mode: 'create' | 'edit',
  gwRoute?: GatewayRouteConfig | null,
  clMapping?: ClientMappingConfig | null,
): DraftState {
  if (config.role === 'gateway') {
    if (mode === 'edit' && gwRoute) {
      return {
        id: gwRoute.id,
        label: gwRoute.label,
        environment: gwRoute.environment,
        enabled: gwRoute.enabled,
        host: gwRoute.host,
        port: String(gwRoute.port),
        allowedCidrs: gwRoute.allowedCidrs.join(', '),
        isProtected: gwRoute.protected,
        quota: gwRoute.quota !== undefined ? String(gwRoute.quota) : '',
        profileId: '',
        routeId: '',
        bindAddress: '127.0.0.1',
        localPort: '14331',
        sqlExpectedServerName: '',
        sqlServerSpn: '',
        secondaryProfileId: '',
      };
    }
    return {
      id: '',
      label: '',
      environment: 'dev',
      enabled: true,
      host: '',
      port: '1433',
      allowedCidrs: '10.20.1.0/24',
      isProtected: false,
      quota: '',
      profileId: '',
      routeId: '',
      bindAddress: '127.0.0.1',
      localPort: '14331',
      sqlExpectedServerName: '',
      sqlServerSpn: '',
      secondaryProfileId: '',
    };
  }

  const defaultProfileId = config.profiles[0]?.id ?? '';
  if (mode === 'edit' && clMapping) {
    return {
      id: clMapping.id,
      label: clMapping.label,
      environment: clMapping.environment,
      enabled: clMapping.enabled,
      host: '',
      port: '1433',
      allowedCidrs: '',
      isProtected: false,
      quota: '',
      profileId: clMapping.profileId,
      routeId: clMapping.routeId,
      bindAddress: clMapping.bindAddress,
      localPort: String(clMapping.localPort),
      sqlExpectedServerName: clMapping.sqlExpectedServerName ?? '',
      sqlServerSpn: clMapping.sqlServerSpn ?? '',
      secondaryProfileId: clMapping.secondaryProfileId ?? '',
    };
  }

  return {
    id: '',
    label: '',
    environment: 'dev',
    enabled: true,
    host: '',
    port: '1433',
    allowedCidrs: '',
    isProtected: false,
    quota: '',
    profileId: defaultProfileId,
    routeId: '',
    bindAddress: '127.0.0.1',
    localPort: '14331',
    sqlExpectedServerName: '',
    sqlServerSpn: '',
    secondaryProfileId: '',
  };
}

function validateDraft(
  draft: DraftState,
  config: Config,
  mode: 'create' | 'edit',
): Record<string, string> {
  const errors: Record<string, string> = {};
  const idTrimmed = draft.id.trim();

  if (!idTrimmed) {
    errors.id = 'Identifier is required.';
  } else if (!ID_PATTERN.test(idTrimmed)) {
    errors.id = 'Use 1–64 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit.';
  } else if (mode === 'create') {
    const existingIds =
      config.role === 'gateway'
        ? config.routes.map((r) => r.id)
        : config.mappings.map((m) => m.id);
    if (existingIds.includes(idTrimmed)) {
      errors.id = `Identifier "${idTrimmed}" already exists.`;
    }
  }

  const labelTrimmed = draft.label.trim();
  if (!labelTrimmed) {
    errors.label = 'Label is required.';
  } else if (labelTrimmed.length > 120) {
    errors.label = 'Label must be 120 characters or fewer.';
  }

  if (config.role === 'gateway') {
    if (!draft.host.trim()) {
      errors.host = 'Destination host is required.';
    }
    const portNum = Number(draft.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      errors.port = 'Port must be an integer between 1 and 65535.';
    }
    const cidrs = draft.allowedCidrs
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (cidrs.length === 0) {
      errors.allowedCidrs = 'Provide at least one allowed CIDR (e.g. 10.20.1.0/24).';
    } else if (cidrs.some((c) => !c.includes('/') || c.length < 3)) {
      errors.allowedCidrs = 'Each CIDR entry must include a prefix length (e.g. 10.20.1.0/24).';
    }
    if (draft.quota.trim() !== '') {
      const q = Number(draft.quota);
      if (!Number.isInteger(q) || q < 1 || q > 1000) {
        errors.quota = 'Quota must be an integer between 1 and 1000.';
      }
    }
  } else {
    if (!draft.profileId.trim()) {
      errors.profileId = 'Gateway profile is required.';
    }
    const routeTrimmed = draft.routeId.trim();
    if (!routeTrimmed) {
      errors.routeId = 'Remote route ID is required.';
    } else if (!ID_PATTERN.test(routeTrimmed)) {
      errors.routeId = 'Route ID must be 1–64 lowercase alphanumeric, hyphen, or underscore characters.';
    }
    const localPortNum = Number(draft.localPort);
    if (!Number.isInteger(localPortNum) || localPortNum < 1 || localPortNum > 65535) {
      errors.localPort = 'Local port must be an integer between 1 and 65535.';
    } else {
      const collision = config.mappings.find(
        (m) =>
          m.id !== idTrimmed &&
          m.bindAddress === draft.bindAddress &&
          m.localPort === localPortNum,
      );
      if (collision) {
        errors.localPort = `Local endpoint ${draft.bindAddress}:${localPortNum} is already used by "${collision.id}".`;
      }
    }
  }

  return errors;
}

export function RouteFormModal({
  open,
  mode,
  config,
  initialGatewayRoute,
  initialClientMapping,
  activeSessions = 0,
  submitting,
  serverError,
  serverFieldErrors,
  conflict412,
  onRefreshConflict,
  onSubmitCandidate,
  onClose,
}: RouteFormModalProps) {
  const [draft, setDraft] = useState<DraftState>(() =>
    buildInitialDraft(config, mode, initialGatewayRoute, initialClientMapping),
  );
  const [initialSnapshot, setInitialSnapshot] = useState<string>('');
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [submitAttempted, setSubmitAttempted] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [needsProtectedTyping, setNeedsProtectedTyping] = useState(false);
  const [typedConfirmId, setTypedConfirmId] = useState('');
  const firstInputRef = useRef<HTMLInputElement | null>(null);
  const labelInputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    const next = buildInitialDraft(config, mode, initialGatewayRoute, initialClientMapping);
    setDraft(next);
    setInitialSnapshot(JSON.stringify(next));
    setTouched({});
    setSubmitAttempted(false);
    setConfirmDiscard(false);
    setNeedsProtectedTyping(false);
    setTypedConfirmId('');
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const timer = window.setTimeout(() => {
      if (mode === 'create') {
        firstInputRef.current?.focus();
      } else {
        labelInputRef.current?.focus();
      }
    }, 0);

    return () => {
      window.clearTimeout(timer);
      previousFocusRef.current?.focus();
    };
    // Intentionally reset only when modal opens or target item changes; keep draft across config 412 refresh!
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mode, initialGatewayRoute?.id, initialClientMapping?.id]);

  const isDirty = useMemo(() => JSON.stringify(draft) !== initialSnapshot, [draft, initialSnapshot]);
  const clientErrors = useMemo(() => validateDraft(draft, config, mode), [draft, config, mode]);
  const hasErrors = Object.keys(clientErrors).length > 0;

  const isProtectedModification =
    mode === 'edit' &&
    ((config.role === 'gateway' && Boolean(initialGatewayRoute?.protected || draft.isProtected)) ||
      (config.features.productionProtection && draft.environment === 'prod'));

  const requestClose = () => {
    if (submitting) {
      return;
    }
    if (isDirty && !confirmDiscard) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  };

  useEffect(() => {
    if (!open) {
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        e.preventDefault();
        requestClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, submitting, isDirty, confirmDiscard]);

  if (!open) {
    return null;
  }

  const getFieldError = (key: string): string | null => {
    if (submitAttempted || touched[key]) {
      if (clientErrors[key]) {
        return clientErrors[key];
      }
    }
    const matched = serverFieldErrors.find((fe) => fe.field === key || fe.field.endsWith(`.${key}`));
    return matched ? matched.message : null;
  };

  const buildCandidateConfig = (): Config => {
    const id = draft.id.trim();
    const label = draft.label.trim();
    if (config.role === 'gateway') {
      const cidrs = Array.from(
        new Set(
          draft.allowedCidrs
            .split(/[,\n]/)
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      );
      const nextRoute: GatewayRouteConfig = {
        id,
        label,
        environment: draft.environment,
        host: draft.host.trim(),
        port: Number(draft.port),
        allowedCidrs: cidrs,
        enabled: draft.enabled,
        protected: draft.isProtected,
        ...(draft.quota.trim() !== '' ? { quota: Number(draft.quota) } : {}),
      };
      const existing = config.routes;
      const updatedRoutes =
        mode === 'create'
          ? [...existing, nextRoute]
          : existing.map((r) => (r.id === id ? nextRoute : r));
      const nextConfig: GatewayConfig = {
        ...config,
        routes: updatedRoutes,
      };
      return nextConfig;
    }

    const nextMapping: ClientMappingConfig = {
      id,
      label,
      environment: draft.environment,
      profileId: draft.profileId.trim(),
      routeId: draft.routeId.trim(),
      bindAddress: draft.bindAddress,
      localPort: Number(draft.localPort),
      enabled: draft.enabled,
      ...(draft.sqlExpectedServerName.trim()
        ? { sqlExpectedServerName: draft.sqlExpectedServerName.trim() }
        : {}),
      ...(draft.sqlServerSpn.trim() ? { sqlServerSpn: draft.sqlServerSpn.trim() } : {}),
      ...(draft.secondaryProfileId.trim()
        ? { secondaryProfileId: draft.secondaryProfileId.trim() }
        : {}),
    };
    const existingMappings = config.mappings;
    const updatedMappings =
      mode === 'create'
        ? [...existingMappings, nextMapping]
        : existingMappings.map((m) => (m.id === id ? nextMapping : m));
    const nextClientConfig: ClientConfig = {
      ...config,
      mappings: updatedMappings,
    };
    return nextClientConfig;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitAttempted(true);
    if (hasErrors) {
      return;
    }

    if (isProtectedModification && !needsProtectedTyping) {
      setNeedsProtectedTyping(true);
      setTypedConfirmId('');
      return;
    }

    if (isProtectedModification && typedConfirmId.trim() !== draft.id.trim()) {
      return;
    }

    const candidate = buildCandidateConfig();
    await onSubmitCandidate(candidate, {
      confirmProduction: isProtectedModification || draft.environment === 'prod',
      targetId: draft.id.trim(),
    });
  };

  const roleNoun = config.role === 'gateway' ? 'Route' : 'Mapping';

  return (
    <div
      className="st-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          requestClose();
        }
      }}
    >
      <div
        className="st-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="route-form-title"
      >
        <div className="st-modal-header">
          <h2 id="route-form-title" className="st-modal-title">
            {mode === 'create' ? `Add ${roleNoun}` : `Edit ${roleNoun}: ${draft.id}`}
          </h2>
          <button type="button" className="st-btn st-btn-sm" onClick={requestClose} disabled={submitting}>
            Close
          </button>
        </div>

        {conflict412 && (
          <div className="st-banner st-banner-warning" role="alert">
            <span>
              <strong>Revision conflict (412):</strong> Configuration was modified elsewhere. Your unsaved edits are
              preserved below. Refresh the latest revision and reapply your save.
            </span>
            <button
              type="button"
              className="st-btn st-btn-sm"
              onClick={() => void onRefreshConflict()}
              disabled={submitting}
            >
              Refresh Latest Revision
            </button>
          </div>
        )}

        {serverError && !conflict412 && (
          <div className="st-banner st-banner-danger" role="alert">
            <span>{serverError}</span>
          </div>
        )}

        {serverFieldErrors.length > 0 && (
          <div className="st-banner st-banner-danger" role="alert">
            <div>
              <strong>Validation errors:</strong>
              <ul style={{ margin: '0.25rem 0 0 1rem', padding: 0 }}>
                {serverFieldErrors.map((fe, idx) => (
                  <li key={`${fe.field}-${idx}`}>
                    <code className="st-code">{fe.field}</code>: {fe.message}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {confirmDiscard && (
          <div className="st-banner st-banner-warning" role="alert">
            <span>You have unsaved changes. Discard edits and close?</span>
            <div className="st-routes-actions">
              <button type="button" className="st-btn st-btn-sm" onClick={() => setConfirmDiscard(false)}>
                Keep Editing
              </button>
              <button type="button" className="st-btn st-btn-sm st-btn-danger" onClick={onClose}>
                Discard Changes
              </button>
            </div>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} noValidate>
          <div className="st-form-grid">
            <div className="st-field">
              <label htmlFor="rf-id" className="st-label">
                {roleNoun} ID
              </label>
              <input
                ref={firstInputRef}
                id="rf-id"
                type="text"
                className="st-input"
                value={draft.id}
                disabled={mode === 'edit' || submitting}
                onChange={(e) => setDraft((d) => ({ ...d, id: e.target.value }))}
                onBlur={() => setTouched((t) => ({ ...t, id: true }))}
                placeholder="sql-prod-01"
              />
              {mode === 'edit' && (
                <span className="st-routes-subtitle">ID is immutable after create; rename via delete and add.</span>
              )}
              {getFieldError('id') && <span className="st-field-error">{getFieldError('id')}</span>}
            </div>

            <div className="st-field">
              <label htmlFor="rf-label" className="st-label">
                Label
              </label>
              <input
                ref={labelInputRef}
                id="rf-label"
                type="text"
                className="st-input"
                value={draft.label}
                disabled={submitting}
                onChange={(e) => setDraft((d) => ({ ...d, label: e.target.value }))}
                onBlur={() => setTouched((t) => ({ ...t, label: true }))}
                placeholder="SQL Server Primary"
              />
              {getFieldError('label') && <span className="st-field-error">{getFieldError('label')}</span>}
            </div>

            <div className="st-field">
              <label htmlFor="rf-env" className="st-label">
                Environment
              </label>
              <select
                id="rf-env"
                className="st-select"
                value={draft.environment}
                disabled={submitting}
                onChange={(e) => setDraft((d) => ({ ...d, environment: e.target.value as RouteEnvironment }))}
              >
                {ENVIRONMENTS.map((env) => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
            </div>

            {config.role === 'gateway' ? (
              <>
                <div className="st-field">
                  <label htmlFor="rf-host" className="st-label">
                    Destination Host
                  </label>
                  <input
                    id="rf-host"
                    type="text"
                    className="st-input"
                    value={draft.host}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, host: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, host: true }))}
                    placeholder="sql-a.internal.example"
                  />
                  {getFieldError('host') && <span className="st-field-error">{getFieldError('host')}</span>}
                </div>

                <div className="st-field">
                  <label htmlFor="rf-port" className="st-label">
                    Destination Fixed TCP Port
                  </label>
                  <input
                    id="rf-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="st-input"
                    value={draft.port}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, port: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, port: true }))}
                  />
                  {getFieldError('port') && <span className="st-field-error">{getFieldError('port')}</span>}
                </div>

                <div className="st-field">
                  <label htmlFor="rf-cidrs" className="st-label">
                    Allowed Destination CIDRs
                  </label>
                  <input
                    id="rf-cidrs"
                    type="text"
                    className="st-input"
                    value={draft.allowedCidrs}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, allowedCidrs: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, allowedCidrs: true }))}
                    placeholder="10.20.1.0/24"
                  />
                  {getFieldError('allowedCidrs') && (
                    <span className="st-field-error">{getFieldError('allowedCidrs')}</span>
                  )}
                </div>

                {(config.features.routeQuota || draft.quota !== '') && (
                  <div className="st-field">
                    <label htmlFor="rf-quota" className="st-label">
                      Route Quota (optional, 1–1000)
                    </label>
                    <input
                      id="rf-quota"
                      type="number"
                      min={1}
                      max={1000}
                      className="st-input"
                      value={draft.quota}
                      disabled={submitting}
                      onChange={(e) => setDraft((d) => ({ ...d, quota: e.target.value }))}
                      onBlur={() => setTouched((t) => ({ ...t, quota: true }))}
                    />
                    {getFieldError('quota') && <span className="st-field-error">{getFieldError('quota')}</span>}
                  </div>
                )}

                <div className="st-field" style={{ justifyContent: 'center' }}>
                  <label className="st-checkbox-row">
                    <input
                      type="checkbox"
                      checked={draft.enabled}
                      disabled={submitting}
                      onChange={(e) => setDraft((d) => ({ ...d, enabled: e.target.checked }))}
                    />
                    <span>Enabled</span>
                  </label>
                  <label className="st-checkbox-row">
                    <input
                      type="checkbox"
                      checked={draft.isProtected}
                      disabled={submitting}
                      onChange={(e) => setDraft((d) => ({ ...d, isProtected: e.target.checked }))}
                    />
                    <span>Protected route (requires typed ID confirmation)</span>
                  </label>
                </div>
              </>
            ) : (
              <>
                <div className="st-field">
                  <label htmlFor="rf-profile" className="st-label">
                    Gateway Profile
                  </label>
                  <select
                    id="rf-profile"
                    className="st-select"
                    value={draft.profileId}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, profileId: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, profileId: true }))}
                  >
                    {config.profiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.label} ({p.id})
                      </option>
                    ))}
                  </select>
                  {getFieldError('profileId') && <span className="st-field-error">{getFieldError('profileId')}</span>}
                </div>

                <div className="st-field">
                  <label htmlFor="rf-route-id" className="st-label">
                    Remote Route ID
                  </label>
                  <input
                    id="rf-route-id"
                    type="text"
                    className="st-input"
                    value={draft.routeId}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, routeId: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, routeId: true }))}
                    placeholder="sql-a"
                  />
                  {getFieldError('routeId') && <span className="st-field-error">{getFieldError('routeId')}</span>}
                </div>

                <div className="st-field">
                  <label htmlFor="rf-bind" className="st-label">
                    Local Bind Address
                  </label>
                  <select
                    id="rf-bind"
                    className="st-select"
                    value={draft.bindAddress}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, bindAddress: e.target.value as '127.0.0.1' | '::1' }))}
                  >
                    <option value="127.0.0.1">127.0.0.1 (IPv4 loopback)</option>
                    <option value="::1" disabled={!config.features.ipv6 && draft.bindAddress !== '::1'}>
                      ::1 (IPv6 loopback{!config.features.ipv6 ? ' — ipv6 feature disabled' : ''})
                    </option>
                  </select>
                </div>

                <div className="st-field">
                  <label htmlFor="rf-local-port" className="st-label">
                    Local Port
                  </label>
                  <input
                    id="rf-local-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="st-input"
                    value={draft.localPort}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, localPort: e.target.value }))}
                    onBlur={() => setTouched((t) => ({ ...t, localPort: true }))}
                  />
                  {getFieldError('localPort') && <span className="st-field-error">{getFieldError('localPort')}</span>}
                </div>

                <div className="st-field">
                  <label htmlFor="rf-sql-name" className="st-label">
                    SQL Expected Server Name (optional)
                  </label>
                  <input
                    id="rf-sql-name"
                    type="text"
                    className="st-input"
                    value={draft.sqlExpectedServerName}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, sqlExpectedServerName: e.target.value }))}
                    placeholder="sql-a.internal.example"
                  />
                </div>

                <div className="st-field">
                  <label htmlFor="rf-sql-spn" className="st-label">
                    SQL Server SPN Hint (optional)
                  </label>
                  <input
                    id="rf-sql-spn"
                    type="text"
                    className="st-input"
                    value={draft.sqlServerSpn}
                    disabled={submitting}
                    onChange={(e) => setDraft((d) => ({ ...d, sqlServerSpn: e.target.value }))}
                    placeholder="MSSQLSvc/sql-a.internal.example:1433"
                  />
                </div>

                {(config.features.secondaryGateway || draft.secondaryProfileId !== '') && (
                  <div className="st-field">
                    <label htmlFor="rf-secondary-profile" className="st-label">
                      Secondary Gateway Profile (optional)
                    </label>
                    <select
                      id="rf-secondary-profile"
                      className="st-select"
                      value={draft.secondaryProfileId}
                      disabled={submitting}
                      onChange={(e) => setDraft((d) => ({ ...d, secondaryProfileId: e.target.value }))}
                    >
                      <option value="">None</option>
                      {config.profiles
                        .filter((p) => p.id !== draft.profileId)
                        .map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label} ({p.id})
                          </option>
                        ))}
                    </select>
                  </div>
                )}

                <div className="st-field" style={{ justifyContent: 'center' }}>
                  <label className="st-checkbox-row">
                    <input
                      type="checkbox"
                      checked={draft.enabled}
                      disabled={submitting}
                      onChange={(e) => setDraft((d) => ({ ...d, enabled: e.target.checked }))}
                    />
                    <span>Enabled</span>
                  </label>
                </div>
              </>
            )}
          </div>

          {mode === 'edit' && !draft.enabled && activeSessions > 0 && (
            <div className="st-banner st-banner-warning" style={{ marginTop: '0.75rem' }}>
              <span>
                Disabling this item immediately terminates <strong>{activeSessions}</strong> active session(s) on commit.
              </span>
            </div>
          )}

          {needsProtectedTyping && (
            <div className="st-banner st-banner-danger" style={{ marginTop: '0.75rem' }}>
              <div className="st-field" style={{ width: '100%' }}>
                <label htmlFor="rf-protected-confirm" className="st-label">
                  Protected route change confirmation — type <code className="st-code">{draft.id.trim()}</code> to
                  commit changes:
                </label>
                <input
                  id="rf-protected-confirm"
                  type="text"
                  className="st-input"
                  value={typedConfirmId}
                  onChange={(e) => setTypedConfirmId(e.target.value)}
                  placeholder={draft.id.trim()}
                  autoComplete="off"
                />
              </div>
            </div>
          )}

          <div className="st-modal-footer" style={{ marginTop: '1rem' }}>
            <button type="button" className="st-btn" onClick={requestClose} disabled={submitting}>
              Cancel
            </button>
            <button
              type="submit"
              className="st-btn st-btn-primary"
              disabled={
                submitting ||
                hasErrors ||
                (mode === 'edit' && !isDirty && !needsProtectedTyping) ||
                (needsProtectedTyping && typedConfirmId.trim() !== draft.id.trim())
              }
            >
              {submitting
                ? 'Saving...'
                : needsProtectedTyping
                  ? 'Confirm & Save Protected Route'
                  : mode === 'create'
                    ? `Create ${roleNoun}`
                    : `Save ${roleNoun}`}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
