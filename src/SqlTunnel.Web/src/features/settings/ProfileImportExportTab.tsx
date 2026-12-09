import { useRef, useState } from 'react';
import { ApiProblemError, type SqlTunnelApiClient } from '../../api/client';
import type { Config, ImportPreview, Problem } from '../../api/generated';
import { formatBytes, triggerBlobDownload } from '../../shared/formatters';
import { computeConfigDiff, hasProtectedRouteChanges } from './configMetadata';

export const MAX_PROFILE_IMPORT_BYTES = 1024 * 1024; // 1 MiB

export interface ProfileImportExportTabProps {
  apiClient: SqlTunnelApiClient;
  enabled: boolean;
  canMutate: boolean;
  savedConfig: Config | null;
  etag: string | null;
  saving?: boolean;
  saveError?: Problem | string | null;
  conflictProblem?: Problem | null;
  onReload?: () => Promise<void>;
  onDismissConflict?: () => void;
  onApplyImportedConfig: (candidate: Config, confirmProduction: boolean) => Promise<boolean>;
}

export function ProfileImportExportTab({
  apiClient,
  enabled,
  canMutate,
  savedConfig,
  etag,
  saving = false,
  saveError = null,
  conflictProblem = null,
  onReload,
  onDismissConflict,
  onApplyImportedConfig,
}: ProfileImportExportTabProps) {
  const [exporting, setExporting] = useState<boolean>(false);
  const [exportedJson, setExportedJson] = useState<string | null>(null);
  const [exportError, setExportError] = useState<Problem | string | null>(null);

  const [importText, setImportText] = useState<string>('');
  const [selectedFileMeta, setSelectedFileMeta] = useState<{ name: string; size: number } | null>(
    null,
  );
  const [fileError, setFileError] = useState<string | null>(null);
  const [isDragActive, setIsDragActive] = useState<boolean>(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [previewing, setPreviewing] = useState<boolean>(false);
  const [previewResult, setPreviewResult] = useState<ImportPreview | null>(null);
  const [previewError, setPreviewError] = useState<Problem | string | null>(null);
  const [confirmedImport, setConfirmedImport] = useState<boolean>(false);
  const [confirmProduction, setConfirmProduction] = useState<boolean>(false);
  const [applying, setApplying] = useState<boolean>(false);
  const [applyNotice, setApplyNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleExport = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const exported = await apiClient.exportProfiles();
      const formatted = JSON.stringify(exported, null, 2);
      setExportedJson(formatted);

      const blob = new Blob([formatted], { type: 'application/json' });
      triggerBlobDownload(blob, `sqltunnel-${exported.role}-profile-export.json`);
    } catch (err) {
      if (err instanceof ApiProblemError) {
        setExportError(err.problem);
      } else {
        setExportError(err instanceof Error ? err.message : 'Export failed.');
      }
    } finally {
      setExporting(false);
    }
  };

  const processImportFile = async (file: File) => {
    if (file.size > MAX_PROFILE_IMPORT_BYTES) {
      setSelectedFileMeta(null);
      setFileError(
        `File "${file.name}" (${formatBytes(file.size)}) exceeds the ${formatBytes(MAX_PROFILE_IMPORT_BYTES)} (1 MiB) maximum file size limit.`,
      );
      setParseError(null);
      setPreviewResult(null);
      setPreviewError(null);
      setConfirmedImport(false);
      setApplyNotice(null);
      return;
    }

    const text = await file.text();
    setSelectedFileMeta({ name: file.name, size: file.size });
    setFileError(null);
    setImportText(text);
    setParseError(null);
    setPreviewResult(null);
    setPreviewError(null);
    setConfirmedImport(false);
    setApplyNotice(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await processImportFile(file);
    e.target.value = '';
  };

  const handlePreviewImport = async () => {
    setParseError(null);
    setPreviewError(null);
    setPreviewResult(null);
    setConfirmedImport(false);
    setApplyNotice(null);

    let parsed: Config;
    try {
      parsed = JSON.parse(importText) as Config;
      if (!parsed || typeof parsed !== 'object' || !('role' in parsed)) {
        setParseError('Imported JSON must be a valid GatewayConfig or ClientConfig object.');
        return;
      }
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Invalid JSON syntax.');
      return;
    }

    setPreviewing(true);
    try {
      const preview = await apiClient.previewImport(parsed);
      setPreviewResult(preview);
    } catch (err) {
      if (err instanceof ApiProblemError) {
        setPreviewError(err.problem);
      } else {
        setPreviewError(err instanceof Error ? err.message : 'Import preview failed.');
      }
    } finally {
      setPreviewing(false);
    }
  };

  const handleApply = async () => {
    if (!previewResult?.valid || !previewResult.candidate || !confirmedImport) return;
    setApplying(true);
    setApplyNotice(null);
    try {
      const candidateToCommit: Config = savedConfig
        ? { ...previewResult.candidate, revision: savedConfig.revision }
        : previewResult.candidate;
      const ok = await onApplyImportedConfig(candidateToCommit, confirmProduction);
      if (ok) {
        setApplyNotice('Imported configuration committed successfully.');
        setConfirmedImport(false);
        setConfirmProduction(false);
      }
    } finally {
      setApplying(false);
    }
  };

  if (!enabled) {
    return (
      <div className="settings-banner settings-banner-warn" role="status">
        <strong>[FEATURE DISABLED]</strong> Profile Import / Export (<code>CFG-07</code>) is
        currently disabled because the <code>profileImportExport</code> feature flag is off.
      </div>
    );
  }

  if (!canMutate) {
    return (
      <div className="settings-banner settings-banner-warn" role="status">
        <strong>[ADMIN REQUIRED]</strong> Profile Import / Export requires Windows administrator
        privileges.
      </div>
    );
  }

  const diffRows =
    previewResult?.valid && previewResult.candidate
      ? computeConfigDiff(savedConfig, previewResult.candidate)
      : [];

  const candidateNeedsProductionConfirm = Boolean(
    previewResult?.valid &&
      previewResult.candidate &&
      (savedConfig?.features.productionProtection ||
        previewResult.candidate.features.productionProtection ||
        hasProtectedRouteChanges(savedConfig, previewResult.candidate) ||
        (savedConfig?.role === 'gateway' &&
          savedConfig.routes.some((r) => r.protected || r.environment === 'prod')) ||
        (previewResult.candidate.role === 'gateway' &&
          previewResult.candidate.routes.some((r) => r.protected || r.environment === 'prod')) ||
        (previewResult.candidate.role === 'client' &&
          previewResult.candidate.mappings.some((m) => m.environment === 'prod'))),
  );

  return (
    <div className="settings-panel">
      <div className="settings-card">
        <div className="settings-toolbar">
          <div>
            <h3 className="settings-card-title">Export Sanitized Configuration (CFG-07)</h3>
            <p className="settings-hint">
              Exports nonsecret configuration and certificate references only. Private keys and
              database passwords are never included.
            </p>
          </div>
          <button
            type="button"
            className="settings-btn"
            onClick={() => void handleExport()}
            disabled={exporting}
          >
            {exporting ? 'Exporting...' : 'Export Profile'}
          </button>
        </div>

        {exportError && (
          <div className="settings-banner settings-banner-error" role="alert">
            {typeof exportError === 'string'
              ? exportError
              : `${exportError.code}: ${exportError.detail} (Correlation ID: ${exportError.correlationId})`}
          </div>
        )}

        {exportedJson && (
          <pre className="settings-pre" aria-label="Exported sanitized profile JSON">
            <code>{exportedJson}</code>
          </pre>
        )}
      </div>

      <div className="settings-card">
        <h3 className="settings-card-title">Import Profile with Mandatory Diff Preview (CFG-07)</h3>
        <p className="settings-hint">
          Upload or paste a sanitized JSON profile, run <strong>Preview Import</strong> to validate
          and inspect changes, then explicitly confirm before committing via <code>If-Match</code>{' '}
          ({etag ?? `"${savedConfig?.revision ?? 1}"`}).
        </p>

        <div className="settings-field">
          <label htmlFor="profile-import-file" className="settings-label">
            Upload Profile JSON File
          </label>
          <div
            className={`settings-dropzone ${isDragActive ? 'settings-dropzone-active' : ''}`}
            onDragEnter={(e) => {
              e.preventDefault();
              setIsDragActive(true);
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragActive(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              setIsDragActive(false);
            }}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragActive(false);
              const droppedFile = e.dataTransfer.files?.[0];
              if (droppedFile) {
                void processImportFile(droppedFile);
              }
            }}
          >
            <input
              ref={fileInputRef}
              id="profile-import-file"
              type="file"
              accept=".json,application/json"
              className="settings-file-input"
              tabIndex={-1}
              onChange={(e) => void handleFileUpload(e)}
            />
            <button
              type="button"
              className="settings-btn"
              onClick={() => fileInputRef.current?.click()}
            >
              Choose JSON File
            </button>
            <span className="settings-hint">
              {selectedFileMeta
                ? `Loaded: ${selectedFileMeta.name} (${formatBytes(selectedFileMeta.size)})`
                : `Select or drop a .json profile (max ${formatBytes(MAX_PROFILE_IMPORT_BYTES)}).`}
            </span>
          </div>
          {fileError && (
            <div
              className="settings-banner settings-banner-error"
              role="alert"
              data-testid="profile-import-file-error"
            >
              {fileError}
            </div>
          )}
        </div>

        <div className="settings-field">
          <label htmlFor="profile-import-json" className="settings-label">
            Profile JSON Candidate
          </label>
          <textarea
            id="profile-import-json"
            className="settings-textarea"
            value={importText}
            onChange={(e) => {
              setImportText(e.target.value);
              setParseError(null);
              setPreviewResult(null);
              setConfirmedImport(false);
            }}
            placeholder='Paste exported JSON configuration here...'
            spellCheck={false}
          />
        </div>

        <div className="settings-toolbar-group">
          <button
            type="button"
            className="settings-btn settings-btn-primary"
            onClick={() => void handlePreviewImport()}
            disabled={!importText.trim() || previewing}
          >
            {previewing ? 'Previewing...' : 'Preview Import'}
          </button>
        </div>

        {parseError && (
          <div className="settings-banner settings-banner-error" role="alert">
            JSON Parse Error: {parseError}
          </div>
        )}

        {previewError && (
          <div className="settings-banner settings-banner-error" role="alert">
            {typeof previewError === 'string'
              ? previewError
              : `${previewError.code} (${previewError.status}): ${previewError.detail} (Correlation ID: ${previewError.correlationId})`}
          </div>
        )}

        {previewResult && !previewResult.valid && (
          <div className="settings-banner settings-banner-error" role="alert">
            <strong>
              [IMPORT REJECTED] Validation failed ({previewResult.fieldErrors.length} error(s)):
            </strong>
            <ul>
              {previewResult.fieldErrors.map((fe, idx) => (
                <li key={`${fe.field}-${idx}`}>
                  <code>{fe.field}</code>: {fe.message}
                </li>
              ))}
            </ul>
          </div>
        )}

        {previewResult?.valid && previewResult.candidate && (
          <div className="settings-panel" data-testid="import-diff-section">
            <div className="settings-banner settings-banner-success" role="status">
              <strong>[PREVIEW VALID]</strong> Review the configuration diff below before applying.
            </div>

            {diffRows.length === 0 ? (
              <div className="settings-banner" role="status">
                No differences detected between the current configuration and the imported candidate.
              </div>
            ) : (
              <div className="settings-table-wrap">
                <table className="settings-table" aria-label="Import configuration diff">
                  <thead>
                    <tr>
                      <th scope="col">Change</th>
                      <th scope="col">Field / Path</th>
                      <th scope="col">Current Value</th>
                      <th scope="col">Imported Candidate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diffRows.map((row) => (
                      <tr key={row.path}>
                        <td>
                          <span
                            className={`settings-badge ${
                              row.change === 'added'
                                ? 'settings-badge-ok'
                                : row.change === 'removed'
                                  ? 'settings-badge-critical'
                                  : 'settings-badge-warn'
                            }`}
                          >
                            {row.change.toUpperCase()}
                          </span>
                        </td>
                        <td className="settings-mono">{row.path}</td>
                        <td className="settings-mono">{row.currentValue}</td>
                        <td className="settings-mono">{row.candidateValue}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <label className="settings-feature-item">
              <input
                type="checkbox"
                checked={confirmedImport}
                onChange={(e) => setConfirmedImport(e.target.checked)}
              />
              <span>
                I have reviewed the diff and trust references and confirm applying this imported
                configuration.
              </span>
            </label>

            <div>
              <button
                type="button"
                className="settings-btn settings-btn-primary"
                disabled={!confirmedImport || applying || saving}
                onClick={() => void handleApply()}
              >
                {applying || saving ? 'Applying...' : 'Apply Imported Configuration'}
              </button>
            </div>
          </div>
        )}

        {candidateNeedsProductionConfirm && (
          <label className="settings-feature-item" data-testid="import-confirm-production-row">
            <input
              type="checkbox"
              checked={confirmProduction}
              onChange={(e) => setConfirmProduction(e.target.checked)}
            />
            <span>
              <strong>Confirm production-protected changes</strong> (sends{' '}
              <code>X-Confirm-Production: true</code> header when committing protected or production
              routes).
            </span>
          </label>
        )}

        {conflictProblem && (
          <div className="settings-banner settings-banner-error" role="alert" data-testid="import-conflict-banner">
            <div>
              <strong>[CONFLICT / REVISION MISMATCH]</strong> {conflictProblem.code} (
              {conflictProblem.status}): {conflictProblem.detail} (Correlation ID:{' '}
              {conflictProblem.correlationId})
            </div>
            <p className="settings-hint">
              Your imported candidate is preserved above. Reload the latest configuration to update the
              revision and ETag before applying again.
            </p>
            <div className="settings-toolbar-group">
              {onReload && (
                <button
                  type="button"
                  className="settings-btn settings-btn-primary"
                  onClick={async () => {
                    onDismissConflict?.();
                    await onReload();
                  }}
                >
                  Reload Latest Config
                </button>
              )}
              {onDismissConflict && (
                <button type="button" className="settings-btn" onClick={onDismissConflict}>
                  Dismiss
                </button>
              )}
            </div>
          </div>
        )}

        {saveError && !conflictProblem && (
          <div className="settings-banner settings-banner-error" role="alert" data-testid="import-save-error-banner">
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

        {applyNotice && (
          <div className="settings-banner settings-banner-success" role="status">
            {applyNotice}
          </div>
        )}
      </div>
    </div>
  );
}
