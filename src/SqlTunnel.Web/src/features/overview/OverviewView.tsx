import { useCallback, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type {
  CertificateSummary,
  ConfigSummary,
  RouteSummary,
  Status,
} from '../../api/generated';
import {
  ErrorBanner,
  StatusBadge,
  mapListenerVariant,
  mapReachabilityVariant,
  mapReadinessVariant,
  mapServiceStateVariant,
  useAdaptivePolling,
  type StatusVariant,
} from '../../shared';
import { formatRawSsmsEndpoint } from '../routes/connectionStrings';

export interface OverviewViewProps {
  role: 'gateway' | 'client';
  status: Status | null;
  isStale?: boolean;
  lastUpdatedAt?: Date | null;
  client?: SqlTunnelApiClient;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  onRefreshStatus?: () => void;
}

interface OverviewSnapshot {
  status: Status | null;
  summary: ConfigSummary;
  routes: readonly RouteSummary[];
  certificates: readonly CertificateSummary[];
  maxSessions: number | null;
}

export interface CertificateAlertItem {
  certificate: CertificateSummary;
  daysRemaining: number;
  variant: StatusVariant;
  badgeLabel: string;
  reason: string;
}

export function evaluateCertificateAlerts(
  certificates: readonly CertificateSummary[],
  nowMs: number = Date.now(),
): CertificateAlertItem[] {
  const alerts: CertificateAlertItem[] = [];
  for (const cert of certificates) {
    const expiresMs = Date.parse(cert.notAfter);
    const daysRemaining = Number.isFinite(expiresMs)
      ? Math.ceil((expiresMs - nowMs) / 86_400_000)
      : Number.POSITIVE_INFINITY;

    if (!cert.hasAccessibleKey || !cert.eligible) {
      alerts.push({
        certificate: cert,
        daysRemaining,
        variant: 'danger',
        badgeLabel: !cert.hasAccessibleKey ? 'Key Inaccessible' : 'Ineligible',
        reason: !cert.hasAccessibleKey
          ? 'Private key is not accessible to the service account.'
          : 'Certificate is missing required EKU/SAN or validity constraints.',
      });
      continue;
    }

    if (daysRemaining <= 0) {
      alerts.push({
        certificate: cert,
        daysRemaining,
        variant: 'danger',
        badgeLabel: 'Expired',
        reason: `Certificate expired ${Math.abs(daysRemaining)} day(s) ago.`,
      });
    } else if (daysRemaining <= 7) {
      alerts.push({
        certificate: cert,
        daysRemaining,
        variant: 'danger',
        badgeLabel: `Expires in ${daysRemaining}d (Critical <=7d)`,
        reason: 'Immediate certificate rotation required.',
      });
    } else if (daysRemaining <= 14) {
      alerts.push({
        certificate: cert,
        daysRemaining,
        variant: 'warn',
        badgeLabel: `Expires in ${daysRemaining}d (Warning <=14d)`,
        reason: 'Schedule certificate renewal before 7-day threshold.',
      });
    } else if (daysRemaining <= 30) {
      alerts.push({
        certificate: cert,
        daysRemaining,
        variant: 'warn',
        badgeLabel: `Expires in ${daysRemaining}d (Notice <=30d)`,
        reason: 'Certificate expires within 30 days.',
      });
    }
  }
  return alerts;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function OverviewView({
  role,
  status: statusProp,
  isStale: shellStale = false,
  lastUpdatedAt: shellLastUpdatedAt = null,
  client: providedClient,
  onNavigate,
  onRefreshStatus,
}: OverviewViewProps) {
  const client = useMemo(() => providedClient ?? new SqlTunnelApiClient(), [providedClient]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const configCacheRef = useRef<{
    client: SqlTunnelApiClient;
    revision: number;
    canMutate: boolean;
    maxSessions: number | null;
  } | null>(null);
  const statusPropRef = useRef(statusProp);
  statusPropRef.current = statusProp;

  const fetcher = useCallback(
    async (signal: AbortSignal): Promise<OverviewSnapshot> => {
      const currentStatusProp = statusPropRef.current;
      const [fetchedStatus, summary, routePage, certPage] = await Promise.all([
        currentStatusProp ? Promise.resolve(currentStatusProp) : client.getStatus(signal),
        client.getConfigSummary(signal),
        client.listRoutes({ limit: 200, signal }),
        client.listCertificates({ limit: 200, signal }),
      ]);

      const canMutate = Boolean(fetchedStatus?.canMutate);
      const effectiveRevision =
        fetchedStatus && fetchedStatus.revision !== summary.revision
          ? Math.max(summary.revision, fetchedStatus.revision)
          : summary.revision;

      let maxSessions: number | null = null;
      if (canMutate) {
        const cached = configCacheRef.current;
        if (
          cached &&
          cached.client === client &&
          cached.canMutate &&
          cached.revision === effectiveRevision
        ) {
          maxSessions = cached.maxSessions;
        } else {
          try {
            const { config } = await client.getConfig(signal);
            maxSessions = config.limits.maxSessions;
            configCacheRef.current = {
              client,
              revision: effectiveRevision,
              canMutate: true,
              maxSessions,
            };
          } catch (err) {
            if (signal.aborted) {
              throw err;
            }
            if (
              err instanceof ApiProblemError &&
              (err.httpStatus === 404 || err.httpStatus === 403 || err.problem.code === 'NOT_FOUND')
            ) {
              configCacheRef.current = {
                client,
                revision: effectiveRevision,
                canMutate: true,
                maxSessions: null,
              };
            }
            maxSessions = cached && cached.client === client ? cached.maxSessions : null;
          }
        }
      } else {
        configCacheRef.current = {
          client,
          revision: effectiveRevision,
          canMutate: false,
          maxSessions: null,
        };
      }

      return {
        status: fetchedStatus,
        summary,
        routes: routePage.items.length > 0 ? routePage.items : summary.routes,
        certificates: certPage.items,
        maxSessions,
      };
    },
    [client],
  );

  const poll = useAdaptivePolling<OverviewSnapshot>({
    fetcher,
  });

  const effectiveStatus = statusProp ?? poll.data?.status ?? null;
  const routes = poll.data?.routes ?? [];
  const certificates = poll.data?.certificates ?? [];
  const maxSessions = poll.data?.maxSessions ?? null;
  const isStale = shellStale || poll.isStale;
  const lastUpdated = poll.lastUpdatedAt ?? shellLastUpdatedAt;

  const reachabilityCounts = useMemo(() => {
    const counts = {
      total: routes.length,
      reachable: 0,
      unhealthy: 0,
      disabled: 0,
      unknown: 0,
      bindFailed: 0,
    };
    for (const r of routes) {
      if (!r.enabled || r.listenerState === 'disabled') {
        counts.disabled += 1;
      }
      if (r.listenerState === 'bind-failed') {
        counts.bindFailed += 1;
      }
      if (r.reachability === 'reachable') {
        counts.reachable += 1;
      } else if (
        r.reachability === 'unavailable' ||
        r.reachability === 'denied' ||
        r.reachability === 'circuit-open' ||
        r.reachability === 'stale'
      ) {
        counts.unhealthy += 1;
      } else {
        counts.unknown += 1;
      }
    }
    return counts;
  }, [routes]);

  const certAlerts = useMemo(() => evaluateCertificateAlerts(certificates), [certificates]);

  const handleCopyEndpoint = async (id: string, endpoint: string) => {
    const formatted = formatRawSsmsEndpoint(endpoint);
    try {
      await navigator.clipboard.writeText(formatted);
      setCopiedId(id);
    } catch {
      // Ignore clipboard rejection in non-browser/restricted tests.
    }
  };

  const handleRefreshAll = () => {
    void poll.refresh();
    onRefreshStatus?.();
  };

  const itemNoun = role === 'gateway' ? 'Routes' : 'Mappings';

  return (
    <section aria-label="Overview dashboard" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
      <div className="panel">
        <div className="panel__header" style={{ marginBottom: 0 }}>
          <div>
            <h2 className="panel__title">
              {role === 'gateway' ? 'Gateway Overview' : 'Workstation Overview'}
            </h2>
            <p className="panel__subtitle">
              Real-time readiness, session utilization, {itemNoun.toLowerCase()} reachability, and certificate health.
            </p>
          </div>
          <div className="banner__actions">
            <button type="button" className="btn btn--sm" onClick={handleRefreshAll}>
              Refresh
            </button>
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => onNavigate?.('diagnostics')}
            >
              Run Diagnostics
            </button>
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => onNavigate?.('routes')}
            >
              Manage {itemNoun}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              onClick={() => onNavigate?.('setup')}
            >
              Setup Wizard
            </button>
          </div>
        </div>
      </div>

      {isStale && (
        <div className="banner banner--warn" role="status" data-testid="overview-stale-banner">
          <div className="banner__content">
            <div className="banner__title-row">
              <StatusBadge variant="warn" label="Stale Snapshot" />
              <span>
                Last updated:{' '}
                {lastUpdated ? lastUpdated.toLocaleTimeString() : 'unavailable'}
              </span>
            </div>
            <p style={{ fontSize: 'var(--text-sm)' }}>
              Displaying the last known overview snapshot because a live poll failed.
            </p>
          </div>
          <div className="banner__actions">
            <button type="button" className="btn btn--sm" onClick={handleRefreshAll}>
              Retry
            </button>
          </div>
        </div>
      )}

      {poll.error !== null && <ErrorBanner error={poll.error} onRetry={handleRefreshAll} />}

      {poll.loading && !poll.data ? (
        <div className="panel" aria-busy="true" data-testid="overview-loading">
          <p style={{ marginBottom: 'var(--space-3)' }}>Loading overview metrics...</p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
            <div className="skeleton" style={{ width: '60%' }} />
            <div className="skeleton" style={{ width: '85%' }} />
            <div className="skeleton" style={{ width: '45%' }} />
          </div>
        </div>
      ) : (
        <>
          <div className="kpi-grid">
            <article className="kpi-card" data-testid="kpi-health">
              <span className="kpi-card__label">Service Health</span>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)', alignItems: 'center' }}>
                {isStale ? (
                  <StatusBadge variant="warn" label="Stale" size="md" />
                ) : effectiveStatus ? (
                  <>
                    <StatusBadge {...mapServiceStateVariant(effectiveStatus.serviceState)} size="md" />
                    <StatusBadge {...mapReadinessVariant(effectiveStatus.readiness)} size="sm" />
                  </>
                ) : (
                  <StatusBadge variant="neutral" label="Unknown" size="md" />
                )}
              </div>
              <span className="kpi-card__meta">
                Revision {poll.data?.summary.revision ?? effectiveStatus?.revision ?? '—'} · Audit{' '}
                {effectiveStatus?.auditHealthy ? 'OK' : 'Check'} · Logs{' '}
                {effectiveStatus?.loggingHealthy ? 'OK' : 'Check'}
              </span>
            </article>

            <article className="kpi-card" data-testid="kpi-sessions">
              <span className="kpi-card__label">Active Sessions</span>
              <div className="kpi-card__value">
                {effectiveStatus ? (
                  maxSessions !== null ? (
                    `${effectiveStatus.activeSessions} / ${maxSessions}`
                  ) : (
                    String(effectiveStatus.activeSessions)
                  )
                ) : (
                  '—'
                )}
              </div>
              {effectiveStatus && maxSessions !== null && (
                <progress
                  max={maxSessions}
                  value={effectiveStatus.activeSessions}
                  aria-label="Active session utilization"
                  style={{ width: '100%' }}
                />
              )}
              <span className="kpi-card__meta">
                Pending: {effectiveStatus?.pendingSessions ?? 0} · Up{' '}
                {formatBytes(effectiveStatus?.bytesUp ?? 0)} · Down{' '}
                {formatBytes(effectiveStatus?.bytesDown ?? 0)}
              </span>
            </article>

            <article className="kpi-card" data-testid="kpi-routes">
              <span className="kpi-card__label">{itemNoun} Reachability</span>
              <div className="kpi-card__value">
                {reachabilityCounts.reachable} / {reachabilityCounts.total}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)' }}>
                <StatusBadge variant="ok" label={`${reachabilityCounts.reachable} Reachable`} />
                {reachabilityCounts.unhealthy > 0 && (
                  <StatusBadge variant="danger" label={`${reachabilityCounts.unhealthy} Degraded`} />
                )}
                {reachabilityCounts.bindFailed > 0 && (
                  <StatusBadge variant="danger" label={`${reachabilityCounts.bindFailed} Bind Failed`} />
                )}
                {reachabilityCounts.disabled > 0 && (
                  <StatusBadge variant="neutral" label={`${reachabilityCounts.disabled} Disabled`} />
                )}
              </div>
            </article>

            <article className="kpi-card" data-testid="kpi-certs">
              <span className="kpi-card__label">Certificates</span>
              <div className="kpi-card__value">{certificates.length}</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)' }}>
                {certAlerts.length > 0 ? (
                  <StatusBadge variant="warn" label={`${certAlerts.length} Alert(s)`} />
                ) : (
                  <StatusBadge variant="ok" label="All Valid (>30d)" />
                )}
              </div>
              <span className="kpi-card__meta">
                {certificates.filter((c) => c.configured).length} configured for active TLS
              </span>
            </article>
          </div>

          {certAlerts.length > 0 && (
            <section className="panel" aria-label="Certificate expiry alerts" data-testid="cert-alerts-panel">
              <div className="panel__header">
                <div>
                  <h3 className="panel__title">Certificate Alerts</h3>
                  <p className="panel__subtitle">
                    Certificates expiring within 30/14/7 days or ineligible for mTLS.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn--sm"
                  onClick={() => onNavigate?.('settings', { tab: 'certificates' })}
                >
                  Inspect Certificates
                </button>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                {certAlerts.map((alert) => (
                  <div
                    key={`${alert.certificate.store}-${alert.certificate.fingerprintSha256}`}
                    className={`banner ${alert.variant === 'danger' ? 'banner--danger' : 'banner--warn'}`}
                    role="status"
                  >
                    <div className="banner__content">
                      <div className="banner__title-row">
                        <StatusBadge variant={alert.variant} label={alert.badgeLabel} />
                        <span>{alert.certificate.subject || '(No subject)'}</span>
                      </div>
                      <p style={{ fontSize: 'var(--text-xs)' }}>
                        {alert.reason} Store: {alert.certificate.store} · Fingerprint:{' '}
                        <span className="mono">{alert.certificate.fingerprintSha256.slice(0, 16)}…</span>
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="panel" aria-label={`${itemNoun} summary`}>
            <div className="panel__header">
              <div>
                <h3 className="panel__title">{itemNoun} Status</h3>
                <p className="panel__subtitle">
                  Zero active sessions indicates idle traffic, not a disabled {role === 'gateway' ? 'route' : 'mapping'}.
                </p>
              </div>
              <button type="button" className="btn btn--sm" onClick={() => onNavigate?.('routes')}>
                Open {itemNoun}
              </button>
            </div>

            {routes.length === 0 ? (
              <div className="banner banner--info" data-testid="overview-empty-routes">
                <div className="banner__content">
                  <div className="banner__title-row">
                    <StatusBadge variant="info" label="Not Configured" />
                    <span>No {itemNoun.toLowerCase()} configured yet</span>
                  </div>
                  <p style={{ fontSize: 'var(--text-sm)' }}>
                    Run the guided Setup Wizard to configure trust roots, certificates, and your initial {role === 'gateway' ? 'route' : 'mapping'}.
                  </p>
                </div>
                <div className="banner__actions">
                  <button
                    type="button"
                    className="btn btn--sm btn--primary"
                    onClick={() => onNavigate?.('setup')}
                  >
                    Launch Setup Wizard
                  </button>
                </div>
              </div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{role === 'gateway' ? 'Route' : 'Mapping'}</th>
                      <th scope="col">Env</th>
                      <th scope="col">Listener</th>
                      <th scope="col">Reachability</th>
                      <th scope="col">Sessions</th>
                      {role === 'client' && <th scope="col">Local Endpoint</th>}
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {routes.map((route) => {
                      const listenerBadge = mapListenerVariant(route.listenerState);
                      const reachBadge = mapReachabilityVariant(route.reachability);
                      return (
                        <tr key={route.id}>
                          <td>
                            <div style={{ fontWeight: 600 }}>{route.label}</div>
                            <div className="mono" style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {route.id}
                            </div>
                          </td>
                          <td>
                            <StatusBadge variant={route.environment === 'prod' ? 'warn' : 'neutral'} label={route.environment} />
                          </td>
                          <td>
                            <StatusBadge variant={listenerBadge.variant} label={listenerBadge.label} />
                          </td>
                          <td>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)', alignItems: 'flex-start' }}>
                              <StatusBadge variant={reachBadge.variant} label={reachBadge.label} />
                              {route.lastErrorCode && (
                                <span className="mono" style={{ fontSize: 'var(--text-xs)', color: 'var(--status-danger-text)' }}>
                                  {route.lastErrorCode}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="tabular">{route.activeSessions}</td>
                          {role === 'client' && (
                            <td>
                              {route.localEndpoint ? (
                                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
                                  <span className="mono" style={{ fontSize: 'var(--text-xs)' }}>
                                    {route.localEndpoint}
                                  </span>
                                  <button
                                    type="button"
                                    className="btn btn--sm"
                                    aria-label={
                                      copiedId === route.id
                                        ? `Copied ${formatRawSsmsEndpoint(route.localEndpoint)}`
                                        : `Copy ${formatRawSsmsEndpoint(route.localEndpoint)}`
                                    }
                                    onClick={() => void handleCopyEndpoint(route.id, route.localEndpoint!)}
                                  >
                                    {copiedId === route.id ? 'Copied' : 'Copy'}
                                  </button>
                                </div>
                              ) : (
                                <span style={{ color: 'var(--text-muted)' }}>—</span>
                              )}
                            </td>
                          )}
                          <td>
                            <button
                              type="button"
                              className="btn btn--sm"
                              onClick={() => onNavigate?.('diagnostics', { routeId: route.id })}
                            >
                              Probe
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </section>
  );
}
