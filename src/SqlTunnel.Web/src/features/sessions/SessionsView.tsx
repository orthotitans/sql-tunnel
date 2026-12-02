import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { Session, Status } from '../../api/generated';
import { useAdaptivePolling } from '../../shared/useAdaptivePolling';
import { TerminateSessionModal } from './TerminateSessionModal';
import { formatBytes, formatDuration, formatSessionTimestamp } from './formatters';
import './sessions.css';

export interface SessionsViewProps {
  role: 'gateway' | 'client';
  status: Status | null;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  client?: SqlTunnelApiClient;
}

type SessionWithOptionalSource = Session & { sourceIp?: string | null };

function getStateDisplay(state: Session['state']): { icon: string; label: string; badgeClass: string } {
  switch (state) {
    case 'forwarding':
      return { icon: '⇄', label: 'Forwarding', badgeClass: 'st-ss-badge-forwarding' };
    case 'connecting':
      return { icon: '◐', label: 'Connecting', badgeClass: 'st-ss-badge-connecting' };
    case 'closing':
    default:
      return { icon: '■', label: 'Closing', badgeClass: 'st-ss-badge-closing' };
  }
}

function formatProblemMessage(err: unknown): string {
  if (err instanceof ApiProblemError) {
    return `${err.problem.code}: ${err.problem.detail} (Correlation ID: ${err.problem.correlationId})`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'Unexpected error occurred.';
}

export function SessionsView({ role, status, onNavigate, client }: SessionsViewProps) {
  const defaultClientRef = useRef<SqlTunnelApiClient | null>(null);
  if (!client && !defaultClientRef.current) {
    defaultClientRef.current = new SqlTunnelApiClient();
  }
  const api = client ?? defaultClientRef.current!;

  const [sessions, setSessions] = useState<readonly SessionWithOptionalSource[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [currentCursor, setCurrentCursor] = useState<string | undefined>(undefined);
  const [pageSize, setPageSize] = useState<number>(50);
  const [maxSessions, setMaxSessions] = useState<number | null>(null);

  const [routeFilter, setRouteFilter] = useState('');
  const [identityFilter, setIdentityFilter] = useState('');
  const [correlationFilter, setCorrelationFilter] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | Session['state']>('all');

  const [refreshing, setRefreshing] = useState(false);
  const [staleSince, setStaleSince] = useState<string | null>(null);
  const [adminAccessDenied, setAdminAccessDenied] = useState(false);
  const [permissionAlert, setPermissionAlert] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState('');

  const [terminateTarget, setTerminateTarget] = useState<Session | null>(null);
  const [terminating, setTerminating] = useState(false);
  const [terminateError, setTerminateError] = useState<string | null>(null);

  const cachedConfigRevisionRef = useRef<number | null | undefined>(undefined);
  const maxSessionsRef = useRef<number | null>(null);
  const adminAccessDeniedRef = useRef(false);

  const canTerminate = Boolean((status?.canMutate ?? true) && !adminAccessDenied);
  const statusCanMutate = status?.canMutate;
  const statusRevision = status?.revision;

  const fetchSessionsSnapshot = useCallback(
    async (signal: AbortSignal) => {
      const page = await api.listSessions({
        limit: pageSize,
        cursor: currentCursor,
        signal,
      });

      let nextMaxSessions = maxSessionsRef.current;
      let nextDenied = adminAccessDeniedRef.current;
      const currentRevision = statusRevision ?? null;

      if (statusCanMutate !== false && !nextDenied) {
        const needsConfig =
          cachedConfigRevisionRef.current === undefined ||
          (currentRevision !== null && cachedConfigRevisionRef.current !== currentRevision);

        if (needsConfig) {
          try {
            const cfgRes = await api.getConfig(signal);
            nextMaxSessions = cfgRes.config.limits.maxSessions;
            cachedConfigRevisionRef.current = currentRevision ?? cfgRes.config.revision ?? null;
          } catch (cfgErr) {
            if (cfgErr instanceof ApiProblemError && cfgErr.httpStatus === 403) {
              nextDenied = true;
            } else if (
              cfgErr instanceof ApiProblemError &&
              (cfgErr.httpStatus === 404 || cfgErr.problem.code === 'NOT_FOUND')
            ) {
              cachedConfigRevisionRef.current = currentRevision;
            }
          }
        }
      }

      if (!signal.aborted) {
        maxSessionsRef.current = nextMaxSessions;
        adminAccessDeniedRef.current = nextDenied;
        setSessions(page.items);
        setNextCursor(page.nextCursor);
        setMaxSessions(nextMaxSessions);
        setAdminAccessDenied(nextDenied);
      }

      return page;
    },
    [api, currentCursor, pageSize, statusCanMutate, statusRevision],
  );

  const poll = useAdaptivePolling({
    fetcher: fetchSessionsSnapshot,
    enabled: true,
    resetKey: `${currentCursor ?? ''}:${pageSize}`,
    pauseWhenHidden: true,
  });

  const hasSnapshot = poll.data !== null;
  const loading = poll.loading && !hasSnapshot;
  const error = poll.error ? formatProblemMessage(poll.error) : null;
  const lastUpdatedAt = poll.lastUpdatedAt ? poll.lastUpdatedAt.toISOString() : null;

  useEffect(() => {
    if (poll.isStale && hasSnapshot) {
      setStaleSince((prev) => prev ?? new Date().toISOString());
    } else if (!poll.isStale) {
      setStaleSince(null);
    }
  }, [poll.isStale, hasSnapshot]);

  const loadSessions = useCallback(
    async (_signal?: AbortSignal, options: { silent?: boolean } = {}) => {
      if (!options.silent) {
        setRefreshing(true);
      }
      try {
        await poll.refresh();
      } finally {
        setRefreshing(false);
      }
    },
    [poll.refresh],
  );

  const filteredSessions = useMemo(() => {
    const rQ = routeFilter.trim().toLowerCase();
    const iQ = identityFilter.trim().toLowerCase();
    const cQ = correlationFilter.trim().toLowerCase();

    return sessions.filter((s) => {
      if (stateFilter !== 'all' && s.state !== stateFilter) {
        return false;
      }
      if (rQ && !s.routeId.toLowerCase().includes(rQ)) {
        return false;
      }
      if (iQ && !(s.identityId ?? 'local').toLowerCase().includes(iQ)) {
        return false;
      }
      if (cQ && !s.correlationId.toLowerCase().includes(cQ)) {
        return false;
      }
      return true;
    });
  }, [sessions, routeFilter, identityFilter, correlationFilter, stateFilter]);

  const handleNextPage = () => {
    if (!nextCursor) {
      return;
    }
    setCursorStack((prev) => (currentCursor ? [...prev, currentCursor] : [...prev, '']));
    setCurrentCursor(nextCursor);
  };

  const handlePrevPage = () => {
    if (cursorStack.length === 0) {
      return;
    }
    const prev = cursorStack[cursorStack.length - 1];
    setCursorStack((s) => s.slice(0, -1));
    setCurrentCursor(prev ? prev : undefined);
  };

  const handleTerminateConfirm = async (sessionId: string) => {
    setTerminating(true);
    setTerminateError(null);
    setPermissionAlert(null);
    try {
      await api.terminateSession(sessionId);
      setTerminateTarget(null);
      setAnnouncement(`Terminated session ${sessionId}.`);
      await loadSessions(undefined, { silent: true });
    } catch (err) {
      if (err instanceof ApiProblemError && err.httpStatus === 403) {
        adminAccessDeniedRef.current = true;
        setAdminAccessDenied(true);
        setTerminateTarget(null);
        setPermissionAlert(
          `Permission denied (${err.problem.code}): ${err.problem.detail} Administrator role is required to terminate sessions. (Correlation ID: ${err.problem.correlationId})`,
        );
      } else if (err instanceof ApiProblemError && err.httpStatus === 404) {
        setTerminateTarget(null);
        setAnnouncement(`Session ${sessionId} already ended.`);
        await loadSessions(undefined, { silent: true });
      } else {
        setTerminateError(formatProblemMessage(err));
      }
    } finally {
      setTerminating(false);
    }
  };

  const activeCount = status?.activeSessions ?? sessions.length;
  const pendingCount = status?.pendingSessions ?? 0;
  const utilizationPct =
    maxSessions && maxSessions > 0 ? Math.min(100, Math.round((activeCount / maxSessions) * 100)) : null;

  const nowMs = status?.observedAt ? new Date(status.observedAt).getTime() : Date.now();
  const safeNowMs = Number.isNaN(nowMs) ? Date.now() : nowMs;

  return (
    <section className="st-sessions-view" aria-labelledby="sessions-view-heading">
      <div className="st-ss-sr-only" aria-live="polite">
        {announcement}
      </div>

      <header className="st-sessions-header">
        <div>
          <h2 id="sessions-view-heading" className="st-sessions-title">
            {role === 'gateway' ? 'Gateway Sessions' : 'Local Sessions'}
          </h2>
          <p className="st-sessions-subtitle">
            Active and connecting SQL relay sessions. Zero sessions does not indicate a disabled route.
            {lastUpdatedAt ? ` Last updated: ${formatSessionTimestamp(lastUpdatedAt)}` : ''}
          </p>
        </div>

        <div className="st-sessions-actions">
          <button
            type="button"
            className="st-ss-btn"
            onClick={() => void loadSessions()}
            disabled={loading || refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </header>

      <div className="st-utilization-card" aria-label="Global session utilization">
        <div className="st-utilization-row">
          <span>
            <strong>Global Session Utilization:</strong> {activeCount} active
            {maxSessions !== null ? ` / ${maxSessions} max (${utilizationPct}%)` : ''} &middot; {pendingCount}{' '}
            pending
          </span>
          {status && (
            <span>
              Total Up: <strong>{formatBytes(status.bytesUp)}</strong> &middot; Total Down:{' '}
              <strong>{formatBytes(status.bytesDown)}</strong>
            </span>
          )}
        </div>
        {utilizationPct !== null && (
          <div
            className="st-progress-track"
            role="progressbar"
            aria-label="Session capacity utilization"
            aria-valuemin={0}
            aria-valuemax={maxSessions ?? 100}
            aria-valuenow={activeCount}
          >
            <div
              className={`st-progress-fill ${
                utilizationPct >= 90
                  ? 'st-progress-fill-danger'
                  : utilizationPct >= 75
                    ? 'st-progress-fill-warn'
                    : ''
              }`}
              style={{ width: `${utilizationPct}%` }}
            />
          </div>
        )}
      </div>

      {(status?.canMutate === false || adminAccessDenied) && !permissionAlert && (
        <div className="st-ss-banner st-ss-banner-warning" role="status">
          <span>
            Operator read-only mode: session metadata is visible without SQL payloads; terminating sessions requires
            administrator privileges.
          </span>
        </div>
      )}

      {permissionAlert && (
        <div className="st-ss-banner st-ss-banner-danger" role="alert">
          <span>{permissionAlert}</span>
          <button type="button" className="st-ss-btn st-ss-btn-sm" onClick={() => setPermissionAlert(null)}>
            Dismiss
          </button>
        </div>
      )}

      {staleSince && (
        <div className="st-ss-banner st-ss-banner-warning" role="alert">
          <span>
            <strong>Stale snapshot</strong> (since {formatSessionTimestamp(staleSince)}): Refresh failed ({error}).
          </span>
          <button type="button" className="st-ss-btn st-ss-btn-sm" onClick={() => void loadSessions()}>
            Retry
          </button>
        </div>
      )}

      {error && !staleSince && (
        <div className="st-ss-banner st-ss-banner-danger" role="alert">
          <span>{error}</span>
          <button type="button" className="st-ss-btn st-ss-btn-sm" onClick={() => void loadSessions()}>
            Retry
          </button>
        </div>
      )}

      <div className="st-sessions-toolbar" role="search" aria-label="Filter sessions">
        <div className="st-ss-field">
          <label htmlFor="ss-filter-route" className="st-ss-label">
            {role === 'gateway' ? 'Route ID' : 'Mapping / Route ID'}
          </label>
          <input
            id="ss-filter-route"
            type="search"
            className="st-ss-input"
            placeholder="Filter by routeId..."
            value={routeFilter}
            onChange={(e) => setRouteFilter(e.target.value)}
          />
        </div>

        <div className="st-ss-field">
          <label htmlFor="ss-filter-identity" className="st-ss-label">
            Identity
          </label>
          <input
            id="ss-filter-identity"
            type="search"
            className="st-ss-input"
            placeholder="Filter by identity..."
            value={identityFilter}
            onChange={(e) => setIdentityFilter(e.target.value)}
          />
        </div>

        <div className="st-ss-field">
          <label htmlFor="ss-filter-correlation" className="st-ss-label">
            Correlation ID
          </label>
          <input
            id="ss-filter-correlation"
            type="search"
            className="st-ss-input"
            placeholder="Filter by correlationId..."
            value={correlationFilter}
            onChange={(e) => setCorrelationFilter(e.target.value)}
          />
        </div>

        <div className="st-ss-field">
          <label htmlFor="ss-filter-state" className="st-ss-label">
            State
          </label>
          <select
            id="ss-filter-state"
            className="st-ss-select"
            value={stateFilter}
            onChange={(e) => setStateFilter(e.target.value as 'all' | Session['state'])}
          >
            <option value="all">All states</option>
            <option value="connecting">Connecting</option>
            <option value="forwarding">Forwarding</option>
            <option value="closing">Closing</option>
          </select>
        </div>

        <div className="st-ss-field">
          <label htmlFor="ss-page-size" className="st-ss-label">
            Page size
          </label>
          <select
            id="ss-page-size"
            className="st-ss-select"
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              setCursorStack([]);
              setCurrentCursor(undefined);
            }}
          >
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
            <option value={200}>200</option>
          </select>
        </div>
      </div>

      {loading ? (
        <div aria-busy="true" aria-label="Loading sessions" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <div className="st-ss-skeleton" />
          <div className="st-ss-skeleton" />
        </div>
      ) : filteredSessions.length === 0 ? (
        <div className="st-ss-empty">
          <p>
            {sessions.length === 0
              ? 'No active sessions on this page.'
              : 'No sessions match the active filter criteria.'}
          </p>
          <div className="st-sessions-actions" style={{ justifyContent: 'center' }}>
            {sessions.length > 0 && (
              <button
                type="button"
                className="st-ss-btn"
                onClick={() => {
                  setRouteFilter('');
                  setIdentityFilter('');
                  setCorrelationFilter('');
                  setStateFilter('all');
                }}
              >
                Clear Filters
              </button>
            )}
            <button type="button" className="st-ss-btn" onClick={() => void loadSessions()}>
              Retry
            </button>
          </div>
        </div>
      ) : (
        <div className="st-table-wrap">
          <table className="st-sessions-table">
            <thead>
              <tr>
                <th scope="col">Session ID</th>
                <th scope="col">{role === 'gateway' ? 'Route' : 'Mapping'}</th>
                <th scope="col">Identity</th>
                <th scope="col">Source IP</th>
                <th scope="col">State</th>
                <th scope="col">Duration</th>
                <th scope="col">Bytes Out (Up)</th>
                <th scope="col">Bytes In (Down)</th>
                <th scope="col">Correlation ID</th>
                {canTerminate && <th scope="col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {filteredSessions.map((session) => {
                const st = getStateDisplay(session.state);
                const sourceIp = session.sourceIp ?? (role === 'client' ? '127.0.0.1' : '—');
                return (
                  <tr key={session.id} data-testid={`session-row-${session.id}`}>
                    <td>
                      <code className="st-ss-code">{session.id}</code>
                    </td>
                    <td>
                      {onNavigate ? (
                        <button
                          type="button"
                          className="st-ss-btn st-ss-btn-sm"
                          onClick={() => onNavigate('routes', { routeId: session.routeId })}
                        >
                          {session.routeId}
                        </button>
                      ) : (
                        <code className="st-ss-code">{session.routeId}</code>
                      )}
                    </td>
                    <td>{session.identityId ?? 'Local workstation'}</td>
                    <td>{sourceIp}</td>
                    <td>
                      <span className={`st-ss-badge ${st.badgeClass}`}>
                        <span aria-hidden="true">{st.icon}</span>
                        <span>{st.label}</span>
                      </span>
                    </td>
                    <td title={formatSessionTimestamp(session.startedAt)}>
                      {formatDuration(session.startedAt, safeNowMs)}
                    </td>
                    <td>{formatBytes(session.bytesUp)}</td>
                    <td>{formatBytes(session.bytesDown)}</td>
                    <td>
                      <code className="st-ss-code">{session.correlationId}</code>
                    </td>
                    {canTerminate && (
                      <td>
                        <button
                          type="button"
                          className="st-ss-btn st-ss-btn-sm st-ss-btn-danger"
                          onClick={() => {
                            setTerminateError(null);
                            setTerminateTarget(session);
                          }}
                          aria-label={`Terminate session ${session.id}`}
                        >
                          Terminate Session
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <nav className="st-pagination" aria-label="Sessions pagination">
        <span className="st-sessions-subtitle">
          Showing {filteredSessions.length} session(s) on page {cursorStack.length + 1}
        </span>
        <div className="st-sessions-actions">
          <button
            type="button"
            className="st-ss-btn st-ss-btn-sm"
            disabled={cursorStack.length === 0 || refreshing}
            onClick={handlePrevPage}
          >
            Previous Page
          </button>
          <button
            type="button"
            className="st-ss-btn st-ss-btn-sm"
            disabled={!nextCursor || refreshing}
            onClick={handleNextPage}
          >
            Next Page
          </button>
        </div>
      </nav>

      <TerminateSessionModal
        session={terminateTarget}
        submitting={terminating}
        errorMessage={terminateError}
        onConfirm={(id) => void handleTerminateConfirm(id)}
        onCancel={() => setTerminateTarget(null)}
      />
    </section>
  );
}
