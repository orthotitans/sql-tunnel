import {
  useCallback,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import { SqlTunnelApiClient } from '../api/client';
import type { Status } from '../api/generated';
import {
  ErrorBanner,
  StatusBadge,
  ThemeProvider,
  mapReadinessVariant,
  mapServiceStateVariant,
  useAdaptivePolling,
  useOptionalTheme,
  useTheme,
} from '../shared';

export type NavTabId =
  | 'overview'
  | 'routes'
  | 'sessions'
  | 'diagnostics'
  | 'logs'
  | 'settings'
  | 'setup';

const VALID_TABS: readonly NavTabId[] = [
  'overview',
  'routes',
  'sessions',
  'diagnostics',
  'logs',
  'settings',
  'setup',
];

export interface AppShellContext {
  role: 'gateway' | 'client';
  status: Status | null;
  canMutate: boolean;
  isStale: boolean;
  isOffline: boolean;
  lastUpdatedAt: Date | null;
  activeTab: NavTabId;
  initialParams: Record<string, string>;
  navigate: (tab: NavTabId | string, params?: Record<string, string>) => void;
  refreshStatus: () => Promise<void>;
  client: SqlTunnelApiClient;
}

export interface AppShellProps {
  client?: SqlTunnelApiClient;
  initialTab?: NavTabId;
  statusOverride?: Status | null;
  renderView: (activeTab: NavTabId, ctx: AppShellContext) => ReactNode;
}

interface NavItem {
  id: NavTabId;
  label: string;
}

function formatTimestamp(date: Date | null): string {
  if (!date) {
    return 'never';
  }
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function AppShellInner({
  client: providedClient,
  initialTab = 'overview',
  statusOverride,
  renderView,
}: AppShellProps) {
  const client = useMemo(() => providedClient ?? new SqlTunnelApiClient(), [providedClient]);
  const { resolvedTheme, toggleTheme } = useTheme();

  const [activeTab, setActiveTab] = useState<NavTabId>(initialTab);
  const [initialParams, setInitialParams] = useState<Record<string, string>>({});
  const navRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const pollingEnabled = statusOverride === undefined;
  const statusFetcher = useCallback((signal: AbortSignal) => client.getStatus(signal), [client]);
  const poll = useAdaptivePolling<Status>({
    fetcher: statusFetcher,
    enabled: pollingEnabled,
    pauseWhenHidden: true,
  });

  const effectiveStatus = statusOverride !== undefined ? statusOverride : poll.data;
  const role: 'gateway' | 'client' = effectiveStatus?.role ?? 'client';
  const canMutate = effectiveStatus?.canMutate ?? false;
  const isStale = pollingEnabled && poll.isStale;
  const isOffline = pollingEnabled && poll.isOffline;
  const lastUpdatedAt = pollingEnabled ? poll.lastUpdatedAt : null;

  const navItems = useMemo<NavItem[]>(
    () => [
      { id: 'overview', label: 'Overview' },
      { id: 'routes', label: role === 'gateway' ? 'Routes' : 'Mappings' },
      { id: 'sessions', label: 'Sessions' },
      { id: 'diagnostics', label: 'Diagnostics' },
      { id: 'logs', label: 'Logs' },
      { id: 'settings', label: 'Settings' },
      { id: 'setup', label: 'Setup Wizard' },
    ],
    [role],
  );

  const navigate = useCallback((tab: NavTabId | string, params?: Record<string, string>) => {
    const normalized = VALID_TABS.includes(tab as NavTabId) ? (tab as NavTabId) : 'overview';
    setActiveTab(normalized);
    setInitialParams(params ?? {});
  }, []);

  const handleNavKeyDown = (index: number, event: KeyboardEvent<HTMLButtonElement>) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
      nextIndex = (index + 1) % navItems.length;
    } else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + navItems.length) % navItems.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = navItems.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const target = navRefs.current[nextIndex];
      target?.focus();
    }
  };

  const connectionBadge = (() => {
    if (isOffline) {
      return { variant: 'danger' as const, label: 'Offline' };
    }
    if (isStale) {
      return { variant: 'warn' as const, label: 'Stale' };
    }
    if (!effectiveStatus) {
      return { variant: 'neutral' as const, label: 'Connecting' };
    }
    return mapReadinessVariant(effectiveStatus.readiness);
  })();

  const serviceBadge = effectiveStatus
    ? mapServiceStateVariant(effectiveStatus.serviceState)
    : null;

  const hasSubsystemAlert =
    effectiveStatus !== null &&
    (effectiveStatus.serviceState === 'degraded' ||
      effectiveStatus.serviceState === 'stopped' ||
      effectiveStatus.readiness !== 'ready' ||
      !effectiveStatus.auditHealthy ||
      !effectiveStatus.loggingHealthy ||
      !effectiveStatus.managementHealthy);

  const shellContext: AppShellContext = useMemo(
    () => ({
      role,
      status: effectiveStatus,
      canMutate,
      isStale,
      isOffline,
      lastUpdatedAt,
      activeTab,
      initialParams,
      navigate,
      refreshStatus: poll.refresh,
      client,
    }),
    [
      role,
      effectiveStatus,
      canMutate,
      isStale,
      isOffline,
      lastUpdatedAt,
      activeTab,
      initialParams,
      navigate,
      poll.refresh,
      client,
    ],
  );

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>

      <header className="app-header">
        <div className="app-header__brand">
          <h1 className="app-header__title">SQL Tunnel</h1>
          <StatusBadge
            variant="info"
            label={role === 'gateway' ? 'Gateway' : 'Client'}
            testId="role-badge"
          />
          {effectiveStatus && (
            <span className="app-header__instance mono">
              {effectiveStatus.instanceId} · rev {effectiveStatus.revision} · v{effectiveStatus.version}
            </span>
          )}
        </div>

        <div className="app-header__meta">
          {effectiveStatus && !effectiveStatus.canMutate && (
            <StatusBadge variant="neutral" label="Read-Only Operator" testId="access-mode-badge" />
          )}
          {serviceBadge && !isStale && (
            <StatusBadge
              variant={serviceBadge.variant}
              label={`Service: ${serviceBadge.label}`}
              testId="service-pill"
            />
          )}
          <StatusBadge
            variant={connectionBadge.variant}
            label={connectionBadge.label}
            testId="connection-pill"
          />
          <button
            type="button"
            className="btn btn--sm"
            onClick={toggleTheme}
            aria-pressed={resolvedTheme === 'dark'}
            aria-label={`Switch theme (current: ${resolvedTheme})`}
            data-testid="theme-toggle"
          >
            {resolvedTheme === 'dark' ? '☾ Dark' : '☀ Light'}
          </button>
        </div>
      </header>

      <div className="app-body">
        <nav className="app-nav" aria-label="Primary navigation">
          <ul className="app-nav__list">
            {navItems.map((item, idx) => {
              const isCurrent = activeTab === item.id;
              return (
                <li key={item.id}>
                  <button
                    ref={(el) => {
                      navRefs.current[idx] = el;
                    }}
                    type="button"
                    className="app-nav__button"
                    aria-current={isCurrent ? 'page' : undefined}
                    data-nav-tab={item.id}
                    onClick={() => navigate(item.id)}
                    onKeyDown={(e) => handleNavKeyDown(idx, e)}
                  >
                    <span>{item.label}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="app-content-wrap">
          {pollingEnabled && poll.error !== null && (
            <section aria-label="Connection status alert" data-testid="offline-banner">
              <div className={`banner ${isOffline ? 'banner--danger' : 'banner--warn'}`} role="status">
                <div className="banner__content">
                  <div className="banner__title-row">
                    <StatusBadge
                      variant={isOffline ? 'danger' : 'warn'}
                      label={isOffline ? 'API Unreachable' : 'Stale Snapshot'}
                    />
                    <span>
                      {effectiveStatus
                        ? `Showing stale status snapshot from ${formatTimestamp(lastUpdatedAt)}`
                        : 'Waiting to connect to local management API'}
                    </span>
                  </div>
                  <p style={{ fontSize: 'var(--text-sm)' }}>
                    Polling automatically retries every 30s while disconnected. No live actions should be assumed committed until reconnected.
                  </p>
                </div>
                <div className="banner__actions">
                  <button
                    type="button"
                    className="btn btn--sm"
                    onClick={() => void poll.refresh()}
                  >
                    Reconnect
                  </button>
                </div>
              </div>
              <div style={{ marginTop: 'var(--space-2)' }}>
                <ErrorBanner error={poll.error} onRetry={() => void poll.refresh()} />
              </div>
            </section>
          )}

          {!isStale && hasSubsystemAlert && effectiveStatus && (
            <div
              className={`banner ${
                effectiveStatus.readiness === 'not-ready' || effectiveStatus.serviceState === 'stopped'
                  ? 'banner--danger'
                  : 'banner--warn'
              }`}
              role="status"
              data-testid="service-status-banner"
            >
              <div className="banner__content">
                <div className="banner__title-row">
                  <StatusBadge
                    variant={
                      effectiveStatus.readiness === 'not-ready' || effectiveStatus.serviceState === 'stopped'
                        ? 'danger'
                        : 'warn'
                    }
                    label={`Service ${effectiveStatus.serviceState}`}
                  />
                  <span>Readiness: {effectiveStatus.readiness}</span>
                </div>
                <p style={{ fontSize: 'var(--text-sm)' }}>
                  Audit: {effectiveStatus.auditHealthy ? 'Healthy' : 'Unhealthy'} · Logging:{' '}
                  {effectiveStatus.loggingHealthy ? 'Healthy' : 'Unhealthy'} · Management:{' '}
                  {effectiveStatus.managementHealthy ? 'Healthy' : 'Unhealthy'}
                </p>
              </div>
            </div>
          )}

          <main id="main-content" className="app-main" tabIndex={-1}>
            {renderView(activeTab, shellContext)}
          </main>
        </div>
      </div>
    </div>
  );
}

/**
 * Role-aware application shell providing theme persistence, keyboard-accessible navigation,
 * adaptive status polling, stale/offline banners, and view slot rendering.
 */
export function AppShell(props: AppShellProps) {
  const existingTheme = useOptionalTheme();
  if (existingTheme) {
    return <AppShellInner {...props} />;
  }
  return (
    <ThemeProvider>
      <AppShellInner {...props} />
    </ThemeProvider>
  );
}
