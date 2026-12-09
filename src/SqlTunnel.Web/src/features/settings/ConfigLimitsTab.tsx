import { useEffect, useState } from 'react';
import type {
  Config,
  ConfigSummary,
  Features,
  ImportPreview,
  Limits,
  Logging,
  Management,
  Problem,
} from '../../api/generated';
import {
  FEATURE_FLAG_META,
  LIMITS_FIELD_META,
  LOGGING_FIELD_META,
  UNIMPLEMENTED_P2_CAPABILITIES,
  hasProtectedRouteChanges,
  hasProtectedRoutesInConfig,
} from './configMetadata';

export interface ConfigLimitsTabProps {
  role: 'gateway' | 'client';
  canMutate: boolean;
  savedConfig: Config | null;
  configSummary: ConfigSummary | null;
  etag: string | null;
  loading: boolean;
  loadError: Problem | string | null;
  saving: boolean;
  validating: boolean;
  validationResult: ImportPreview | null;
  saveError: Problem | string | null;
  saveSuccess: string | null;
  conflictProblem: Problem | null;
  onReload: () => Promise<void>;
  onValidate: (candidate: Config) => Promise<void>;
  onSave: (candidate: Config, confirmProduction: boolean) => Promise<boolean>;
  onDismissConflict: () => void;
}

export function ConfigLimitsTab({
  role,
  canMutate,
  savedConfig,
  configSummary,
  etag,
  loading,
  loadError,
  saving,
  validating,
  validationResult,
  saveError,
  saveSuccess,
  conflictProblem,
  onReload,
  onValidate,
  onSave,
  onDismissConflict,
}: ConfigLimitsTabProps) {
  const [editorMode, setEditorMode] = useState<'structured' | 'json'>('structured');
  const [draft, setDraft] = useState<Config | null>(savedConfig);
  const [rawJson, setRawJson] = useState<string>('');
  const [jsonParseError, setJsonParseError] = useState<string | null>(null);
  const [confirmProduction, setConfirmProduction] = useState<boolean>(false);
  const [numericText, setNumericText] = useState<Record<string, string>>({});

  useEffect(() => {
    if (savedConfig && !conflictProblem) {
      setDraft(savedConfig);
      setRawJson(JSON.stringify(savedConfig, null, 2));
      setJsonParseError(null);
      setNumericText({});
    }
  }, [savedConfig, conflictProblem]);

  const isDirty =
    Boolean(savedConfig && draft) &&
    JSON.stringify(savedConfig) !== JSON.stringify(draft);

  const hasInvalidNumericInput = Object.values(numericText).some(
    (val) => !/^-?\d+$/.test(val.trim()),
  );

  const updateDraft = (updater: (prev: Config) => Config) => {
    setDraft((prev) => {
      if (!prev) return prev;
      const next = updater(prev);
      setRawJson(JSON.stringify(next, null, 2));
      setJsonParseError(null);
      return next;
    });
  };

  const handleNumericFieldChange = (
    fieldId: string,
    rawVal: string,
    applyParsed: (parsed: number) => void,
  ) => {
    setNumericText((prev) => ({ ...prev, [fieldId]: rawVal }));
    const trimmed = rawVal.trim();
    if (trimmed === '' || !/^-?\d+$/.test(trimmed)) {
      return;
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isNaN(parsed)) {
      applyParsed(parsed);
    }
  };

  const handleLimitChange = (key: keyof Limits, rawVal: string) => {
    handleNumericFieldChange(`limits.${key}`, rawVal, (parsed) => {
      updateDraft((prev) => ({
        ...prev,
        limits: {
          ...prev.limits,
          [key]: parsed,
        },
      }));
    });
  };

  const handleLoggingChange = (key: keyof Logging, rawVal: string) => {
    handleNumericFieldChange(`logging.${key}`, rawVal, (parsed) => {
      updateDraft((prev) => ({
        ...prev,
        logging: {
          ...prev.logging,
          [key]: parsed,
        },
      }));
    });
  };

  const handleManagementChange = <K extends keyof Management>(key: K, value: Management[K]) => {
    updateDraft((prev) => ({
      ...prev,
      management: {
        ...prev.management,
        [key]: value,
      },
    }));
  };

  const handleFeatureToggle = (key: keyof Features, checked: boolean) => {
    if (key === 'secondaryGateway') return;
    updateDraft((prev) => ({
      ...prev,
      features: {
        ...prev.features,
        [key]: checked,
      },
    }));
  };

  const handleRawJsonChange = (text: string) => {
    setRawJson(text);
    try {
      const parsed = JSON.parse(text) as Config;
      if (!parsed || typeof parsed !== 'object' || !('role' in parsed)) {
        setJsonParseError('JSON must represent a valid GatewayConfig or ClientConfig object.');
        return;
      }
      setJsonParseError(null);
      setNumericText({});
      setDraft(parsed);
    } catch (err) {
      setJsonParseError(err instanceof Error ? err.message : 'Invalid JSON syntax.');
    }
  };

  const handleDiscard = () => {
    if (!savedConfig) return;
    setDraft(savedConfig);
    setRawJson(JSON.stringify(savedConfig, null, 2));
    setJsonParseError(null);
    setNumericText({});
    onDismissConflict();
  };

  if (loading && !savedConfig && !configSummary) {
    return <div className="settings-skeleton" role="status" aria-label="Loading configuration" />;
  }

  if (!canMutate && !savedConfig) {
    return (
      <div className="settings-panel">
        <div className="settings-banner settings-banner-warn" role="status">
          <strong>[READ-ONLY OPERATOR VIEW]</strong> Full configuration editing requires Windows
          administrator group membership. Showing redacted summary.
        </div>
        {configSummary && (
          <div className="settings-card">
            <h3 className="settings-card-title">Configuration Summary</h3>
            <p>
              Role: <strong>{configSummary.role}</strong> · Revision:{' '}
              <strong>{configSummary.revision}</strong> · Configured Routes:{' '}
              <strong>{configSummary.routes.length}</strong>
            </p>
            <div className="settings-features-grid">
              {FEATURE_FLAG_META.map((meta) => {
                const enabled = configSummary.features[meta.key];
                const isP2 = meta.tier === 'P2';
                return (
                  <div
                    key={meta.key}
                    className={`settings-feature-item ${isP2 ? 'settings-feature-locked' : ''}`}
                  >
                    <input
                      type="checkbox"
                      checked={isP2 ? false : enabled}
                      disabled
                      readOnly
                      aria-label={meta.label}
                    />
                    <div>
                      <div>
                        <strong>{meta.label}</strong>{' '}
                        <span className={`settings-badge settings-badge-${isP2 ? 'p2' : 'p1'}`}>
                          {isP2 ? 'P2 — NOT AUTHORIZED' : 'P1'}
                        </span>
                      </div>
                      <div className="settings-hint">{meta.description}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    );
  }

  if (loadError && !draft) {
    return (
      <div className="settings-banner settings-banner-error" role="alert">
        <strong>Unable to load configuration:</strong>{' '}
        {typeof loadError === 'string'
          ? loadError
          : `${loadError.code}: ${loadError.detail} (Correlation ID: ${loadError.correlationId})`}
        <div>
          <button type="button" className="settings-btn" onClick={() => void onReload()}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!draft) {
    return (
      <div className="settings-banner" role="status">
        No configuration document loaded.
      </div>
    );
  }

  const hasProtectedRouteModification = hasProtectedRouteChanges(savedConfig, draft);
  const hasProtectedRoutes =
    hasProtectedRoutesInConfig(savedConfig) ||
    hasProtectedRoutesInConfig(draft) ||
    hasProtectedRouteModification;
  const showProductionConfirm = Boolean(
    savedConfig?.features?.productionProtection ||
      draft.features?.productionProtection ||
      hasProtectedRoutes,
  );

  return (
    <div className="settings-panel">
      <div className="settings-toolbar">
        <div className="settings-toolbar-group">
          <span>
            Role: <strong>{role}</strong>
          </span>
          <span>
            Revision: <strong>{savedConfig?.revision ?? draft.revision}</strong>
          </span>
          <span>
            ETag: <code className="settings-mono">{etag ?? `"${draft.revision}"`}</code>
          </span>
          {isDirty && (
            <span className="settings-badge settings-badge-warn">[UNSAVED CHANGES]</span>
          )}
        </div>

        <div className="settings-toolbar-group">
          <button
            type="button"
            className={`settings-btn ${editorMode === 'structured' ? 'settings-btn-primary' : ''}`}
            onClick={() => setEditorMode('structured')}
            aria-pressed={editorMode === 'structured'}
          >
            Structured Editor
          </button>
          <button
            type="button"
            className={`settings-btn ${editorMode === 'json' ? 'settings-btn-primary' : ''}`}
            onClick={() => setEditorMode('json')}
            aria-pressed={editorMode === 'json'}
          >
            Raw JSON
          </button>
          <button
            type="button"
            className="settings-btn"
            onClick={() => void onValidate(draft)}
            disabled={validating || saving || Boolean(jsonParseError) || hasInvalidNumericInput}
          >
            {validating ? 'Validating...' : 'Validate (Dry Run)'}
          </button>
          <button
            type="button"
            className="settings-btn"
            onClick={handleDiscard}
            disabled={!isDirty || saving}
          >
            Discard Changes
          </button>
          <button
            type="button"
            className="settings-btn settings-btn-primary"
            onClick={() => void onSave(draft, confirmProduction)}
            disabled={
              !canMutate ||
              !isDirty ||
              saving ||
              validating ||
              Boolean(jsonParseError) ||
              hasInvalidNumericInput
            }
          >
            {saving ? 'Saving...' : 'Save Configuration'}
          </button>
        </div>
      </div>

      {conflictProblem && (
        <div className="settings-banner settings-banner-error" role="alert">
          <div>
            <strong>[CONFLICT / REVISION MISMATCH]</strong> {conflictProblem.code} (
            {conflictProblem.status}): {conflictProblem.detail} (Correlation ID:{' '}
            {conflictProblem.correlationId})
          </div>
          <p className="settings-hint">
            Your unsaved edits are preserved in memory. Reload the latest configuration to reconcile
            before saving again.
          </p>
          <div className="settings-toolbar-group">
            <button
              type="button"
              className="settings-btn settings-btn-primary"
              onClick={async () => {
                onDismissConflict();
                await onReload();
              }}
            >
              Reload Latest Config
            </button>
            <button type="button" className="settings-btn" onClick={onDismissConflict}>
              Keep Editing Draft
            </button>
          </div>
        </div>
      )}

      {saveError && !conflictProblem && (
        <div className="settings-banner settings-banner-error" role="alert">
          {typeof saveError === 'string' ? (
            <span>{saveError}</span>
          ) : (
            <div>
              <strong>
                {saveError.code} ({saveError.status}):
              </strong>{' '}
              {saveError.detail} (Correlation ID: {saveError.correlationId})
              {saveError.fieldErrors && saveError.fieldErrors.length > 0 && (
                <ul>
                  {saveError.fieldErrors.map((fe, idx) => (
                    <li key={`${fe.field}-${idx}`}>
                      <code>{fe.field}</code>: {fe.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}

      {saveSuccess && (
        <div className="settings-banner settings-banner-success" role="status">
          {saveSuccess}
        </div>
      )}

      {validationResult && (
        <div
          className={`settings-banner ${
            validationResult.valid ? 'settings-banner-success' : 'settings-banner-error'
          }`}
          role={validationResult.valid ? 'status' : 'alert'}
        >
          <strong>
            {validationResult.valid
              ? '[VALID] Dry-run validation passed with 0 errors.'
              : `[INVALID] Dry-run validation failed (${validationResult.fieldErrors.length} error(s)):`}
          </strong>
          {!validationResult.valid && validationResult.fieldErrors.length > 0 && (
            <ul>
              {validationResult.fieldErrors.map((fe, idx) => (
                <li key={`${fe.field}-${idx}`}>
                  <code>{fe.field}</code>: {fe.message}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {showProductionConfirm && (
        <div className="settings-card" data-testid="config-confirm-production-card">
          <label className="settings-feature-item">
            <input
              type="checkbox"
              checked={confirmProduction}
              onChange={(e) => setConfirmProduction(e.target.checked)}
            />
            <span>
              <strong>Confirm production-protected changes</strong> (sends{' '}
              <code>X-Confirm-Production: true</code> header for protected routes).
            </span>
          </label>
          {hasProtectedRouteModification && (
            <div className="settings-hint" data-testid="protected-route-change-notice">
              Protected route addition, modification, or deletion detected against saved
              configuration.
            </div>
          )}
        </div>
      )}

      {editorMode === 'json' ? (
        <div className="settings-card">
          <label htmlFor="settings-raw-json" className="settings-card-title">
            Raw Configuration JSON
          </label>
          {jsonParseError && (
            <div className="settings-banner settings-banner-error" role="alert">
              JSON Parse Error: {jsonParseError}
            </div>
          )}
          <textarea
            id="settings-raw-json"
            className="settings-textarea"
            value={rawJson}
            onChange={(e) => handleRawJsonChange(e.target.value)}
            spellCheck={false}
          />
        </div>
      ) : (
        <>
          <div className="settings-card">
            <h3 className="settings-card-title">Management Endpoint &amp; Roles</h3>
            <div className="settings-grid">
              <label className="settings-feature-item">
                <input
                  type="checkbox"
                  checked={draft.management.enabled}
                  onChange={(e) => handleManagementChange('enabled', e.target.checked)}
                />
                <span>
                  <strong>Management API Enabled</strong>
                </span>
              </label>

              <div className="settings-field">
                <label htmlFor="mgmt-bind" className="settings-label">
                  Bind Address
                </label>
                <select
                  id="mgmt-bind"
                  className="settings-select"
                  value={draft.management.bindAddress}
                  onChange={(e) =>
                    handleManagementChange(
                      'bindAddress',
                      e.target.value as Management['bindAddress'],
                    )
                  }
                >
                  <option value="127.0.0.1">127.0.0.1</option>
                  <option value="::1">::1</option>
                </select>
              </div>

              <div className="settings-field">
                <label htmlFor="mgmt-port" className="settings-label">
                  Management Port
                </label>
                <input
                  id="mgmt-port"
                  type="number"
                  min={1}
                  max={65535}
                  className="settings-input"
                  value={numericText['management.port'] ?? String(draft.management.port)}
                  onChange={(e) =>
                    handleNumericFieldChange('management.port', e.target.value, (port) =>
                      handleManagementChange('port', port),
                    )
                  }
                />
              </div>

              <div className="settings-field">
                <label htmlFor="mgmt-admin-group" className="settings-label">
                  Admin Group
                </label>
                <input
                  id="mgmt-admin-group"
                  type="text"
                  className="settings-input"
                  value={draft.management.adminGroup}
                  onChange={(e) => handleManagementChange('adminGroup', e.target.value)}
                />
              </div>

              <div className="settings-field">
                <label htmlFor="mgmt-operator-group" className="settings-label">
                  Operator Group
                </label>
                <input
                  id="mgmt-operator-group"
                  type="text"
                  className="settings-input"
                  value={draft.management.operatorGroup}
                  onChange={(e) => handleManagementChange('operatorGroup', e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="settings-card">
            <h3 className="settings-card-title">Connection &amp; Timeout Limits</h3>
            <div className="settings-grid">
              {LIMITS_FIELD_META.map((field) => (
                <div key={field.key} className="settings-field">
                  <label htmlFor={`limit-${field.key}`} className="settings-label">
                    {field.label}
                  </label>
                  <input
                    id={`limit-${field.key}`}
                    type="number"
                    min={field.min}
                    max={field.max}
                    className="settings-input"
                    value={numericText[`limits.${field.key}`] ?? String(draft.limits[field.key])}
                    onChange={(e) => handleLimitChange(field.key, e.target.value)}
                  />
                  <span className="settings-hint">
                    Range: {field.min}–{field.max} {field.unit}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="settings-card">
            <h3 className="settings-card-title">Logging &amp; Audit Retention</h3>
            <div className="settings-grid">
              {LOGGING_FIELD_META.map((field) => (
                <div key={field.key} className="settings-field">
                  <label htmlFor={`logging-${field.key}`} className="settings-label">
                    {field.label}
                  </label>
                  <input
                    id={`logging-${field.key}`}
                    type="number"
                    min={field.min}
                    max={field.max}
                    className="settings-input"
                    value={numericText[`logging.${field.key}`] ?? String(draft.logging[field.key])}
                    onChange={(e) => handleLoggingChange(field.key, e.target.value)}
                  />
                  <span className="settings-hint">
                    Range: {field.min}–{field.max} {field.unit}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="settings-card">
            <h3 className="settings-card-title">Feature Flags (P1 Toggles &amp; Locked P2 Scope)</h3>
            <div className="settings-features-grid">
              {FEATURE_FLAG_META.map((meta) => {
                const isP2 = meta.tier === 'P2';
                const checked = isP2 ? false : draft.features[meta.key];
                return (
                  <label
                    key={meta.key}
                    className={`settings-feature-item ${isP2 ? 'settings-feature-locked' : ''}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={isP2}
                      onChange={(e) => handleFeatureToggle(meta.key, e.target.checked)}
                    />
                    <div>
                      <div>
                        <strong>{meta.label}</strong>{' '}
                        <span className={`settings-badge settings-badge-${isP2 ? 'p2' : 'p1'}`}>
                          {isP2 ? 'P2 — NOT AUTHORIZED' : 'P1'}
                        </span>
                      </div>
                      <div className="settings-hint">{meta.description}</div>
                    </div>
                  </label>
                );
              })}

              {UNIMPLEMENTED_P2_CAPABILITIES.map((cap) => (
                <div
                  key={cap.id}
                  className="settings-feature-item settings-feature-locked"
                  aria-disabled="true"
                >
                  <input
                    type="checkbox"
                    checked={false}
                    disabled
                    readOnly
                    aria-label={`${cap.label} (${cap.id})`}
                  />
                  <div>
                    <div>
                      <strong>
                        {cap.label} ({cap.id})
                      </strong>{' '}
                      <span className="settings-badge settings-badge-p2">P2 — NOT AUTHORIZED</span>
                    </div>
                    <div className="settings-hint">{cap.reason}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
