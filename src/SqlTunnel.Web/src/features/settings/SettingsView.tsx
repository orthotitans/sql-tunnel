import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { Config, ConfigSummary, ImportPreview, Problem, Status } from '../../api/generated';
import { CertificatesTab } from './CertificatesTab';
import { ConfigLimitsTab } from './ConfigLimitsTab';
import { ProfileImportExportTab } from './ProfileImportExportTab';
import './settings.css';

export type StatusResponse = Status;

export interface SettingsViewProps {
  role: 'gateway' | 'client';
  status: StatusResponse | null;
  initialParams?: Record<string, string>;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  apiClient?: SqlTunnelApiClient;
}

type SettingsTabId = 'config' | 'certificates' | 'profiles';

const TABS: readonly { readonly id: SettingsTabId; readonly label: string }[] = [
  { id: 'config', label: 'Configuration & Limits' },
  { id: 'certificates', label: 'Certificates' },
  { id: 'profiles', label: 'Profile Import / Export' },
];

function resolveInitialTab(param?: string): SettingsTabId {
  if (param === 'certificates' || param === 'profiles' || param === 'config') {
    return param;
  }
  return 'config';
}

export function SettingsView({
  role,
  status,
  initialParams,
  apiClient,
}: SettingsViewProps) {
  const client = useMemo(() => apiClient ?? new SqlTunnelApiClient(), [apiClient]);
  const [activeTab, setActiveTab] = useState<SettingsTabId>(() =>
    resolveInitialTab(initialParams?.tab),
  );

  const [savedConfig, setSavedConfig] = useState<Config | null>(null);
  const [configSummary, setConfigSummary] = useState<ConfigSummary | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<Problem | string | null>(null);

  const [validating, setValidating] = useState<boolean>(false);
  const [validationResult, setValidationResult] = useState<ImportPreview | null>(null);
  const [saving, setSaving] = useState<boolean>(false);
  const [saveError, setSaveError] = useState<Problem | string | null>(null);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);
  const [conflictProblem, setConflictProblem] = useState<Problem | null>(null);

  const tabRefs = useRef<Record<SettingsTabId, HTMLButtonElement | null>>({
    config: null,
    certificates: null,
    profiles: null,
  });

  const canMutate = status?.canMutate ?? true;

  const loadConfig = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadError(null);
      try {
        if (!canMutate) {
          const summary = await client.getConfigSummary(signal);
          if (signal?.aborted) return;
          setConfigSummary(summary);
          setSavedConfig(null);
          setEtag(null);
          return;
        }
        const res = await client.getConfig(signal);
        if (signal?.aborted) return;
        setSavedConfig(res.config);
        setEtag(res.etag ?? `"${res.config.revision}"`);
        setConfigSummary(null);
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof ApiProblemError) {
          if (err.httpStatus === 403 || err.problem.code === 'ACCESS_DENIED') {
            try {
              const summary = await client.getConfigSummary(signal);
              if (signal?.aborted) return;
              setConfigSummary(summary);
              setSavedConfig(null);
              return;
            } catch {
              // fall through to show original error
            }
          }
          setLoadError(err.problem);
        } else {
          setLoadError(err instanceof Error ? err.message : 'Failed to load configuration.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [client, canMutate],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadConfig(controller.signal);
    return () => controller.abort();
  }, [loadConfig]);

  useEffect(() => {
    if (initialParams?.tab) {
      setActiveTab(resolveInitialTab(initialParams.tab));
    }
  }, [initialParams?.tab]);

  const handleValidate = async (candidate: Config) => {
    setValidating(true);
    setValidationResult(null);
    setSaveError(null);
    setSaveSuccess(null);
    try {
      const result = await client.validateConfig(candidate);
      setValidationResult(result);
    } catch (err) {
      if (err instanceof ApiProblemError) {
        setSaveError(err.problem);
      } else {
        setSaveError(err instanceof Error ? err.message : 'Validation failed.');
      }
    } finally {
      setValidating(false);
    }
  };

  const handleSave = async (candidate: Config, confirmProduction: boolean): Promise<boolean> => {
    const ifMatch = etag ?? `"${savedConfig?.revision ?? candidate.revision}"`;
    setSaving(true);
    setSaveError(null);
    setSaveSuccess(null);
    setConflictProblem(null);

    try {
      const result = await client.putConfig(candidate, ifMatch, {
        confirmProduction: confirmProduction ? true : undefined,
      });
      setSavedConfig(result.config);
      setEtag(result.etag ?? `"${result.config.revision}"`);
      setValidationResult(null);
      setSaveSuccess(`Configuration saved at revision ${result.config.revision}.`);
      return true;
    } catch (err) {
      if (err instanceof ApiProblemError) {
        if (
          err.httpStatus === 409 ||
          err.httpStatus === 412 ||
          err.problem.code === 'CONFLICT' ||
          err.problem.code === 'REVISION_MISMATCH'
        ) {
          setConflictProblem(err.problem);
        } else {
          setSaveError(err.problem);
        }
      } else {
        setSaveError(err instanceof Error ? err.message : 'Failed to save configuration.');
      }
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent, index: number) => {
    let nextIdx = index;
    if (e.key === 'ArrowRight') {
      nextIdx = (index + 1) % TABS.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (index - 1 + TABS.length) % TABS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = TABS.length - 1;
    } else {
      return;
    }
    e.preventDefault();
    const targetTab = TABS[nextIdx];
    if (targetTab) {
      setActiveTab(targetTab.id);
      tabRefs.current[targetTab.id]?.focus();
    }
  };

  const profileImportExportEnabled = Boolean(
    status?.features?.profileImportExport ??
      savedConfig?.features?.profileImportExport ??
      configSummary?.features?.profileImportExport,
  );

  return (
    <section className="settings-view" aria-labelledby="settings-heading">
      <header className="settings-header">
        <div>
          <h2 id="settings-heading" className="settings-title">
            Settings, Certificates &amp; Profiles
          </h2>
          <p className="settings-subtitle">
            Manage {role} limits, logging retention, P1 feature toggles, certificate inventory, and
            validated profile imports.
          </p>
        </div>
      </header>

      <div className="settings-tabs" role="tablist" aria-label="Settings sections">
        {TABS.map((tab, idx) => {
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[tab.id] = el;
              }}
              type="button"
              role="tab"
              id={`settings-tab-${tab.id}`}
              aria-selected={isSelected}
              aria-controls={`settings-panel-${tab.id}`}
              tabIndex={isSelected ? 0 : -1}
              className="settings-tab"
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'config' && (
        <div
          role="tabpanel"
          id="settings-panel-config"
          aria-labelledby="settings-tab-config"
        >
          <ConfigLimitsTab
            role={role}
            canMutate={canMutate && (savedConfig !== null || loading || loadError !== null)}
            savedConfig={savedConfig}
            configSummary={configSummary}
            etag={etag}
            loading={loading}
            loadError={loadError}
            saving={saving}
            validating={validating}
            validationResult={validationResult}
            saveError={saveError}
            saveSuccess={saveSuccess}
            conflictProblem={conflictProblem}
            onReload={async () => {
              await loadConfig();
            }}
            onValidate={handleValidate}
            onSave={handleSave}
            onDismissConflict={() => setConflictProblem(null)}
          />
        </div>
      )}

      {activeTab === 'certificates' && (
        <div
          role="tabpanel"
          id="settings-panel-certificates"
          aria-labelledby="settings-tab-certificates"
        >
          <CertificatesTab apiClient={client} />
        </div>
      )}

      {activeTab === 'profiles' && (
        <div
          role="tabpanel"
          id="settings-panel-profiles"
          aria-labelledby="settings-tab-profiles"
        >
          <ProfileImportExportTab
            apiClient={client}
            enabled={profileImportExportEnabled}
            canMutate={canMutate && savedConfig !== null}
            savedConfig={savedConfig}
            etag={etag}
            saving={saving}
            saveError={saveError}
            conflictProblem={conflictProblem}
            onReload={async () => {
              await loadConfig();
            }}
            onDismissConflict={() => setConflictProblem(null)}
            onApplyImportedConfig={(candidate, confirmProduction) =>
              handleSave(candidate, confirmProduction)
            }
          />
        </div>
      )}
    </section>
  );
}
