import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { LogEvent, Problem, Status } from '../../api/generated';
import { formatBytes } from '../../shared/formatters';
import { exportZipBundle, extractCategory, formatSanitizedLogJson } from './sanitize';
import './logs.css';

export type StatusResponse = Status;

export interface LogsViewProps {
  role: 'gateway' | 'client';
  status: StatusResponse | null;
  initialParams?: Record<string, string>;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  apiClient?: SqlTunnelApiClient;
  fetchImpl?: typeof fetch;
}

type LogLevel = LogEvent['level'];
const PAGE_SIZES = [50, 100, 200] as const;

const LEVEL_DISPLAY: Record<LogLevel, { readonly icon: string; readonly label: string }> = {
  debug: { icon: '·', label: 'DEBUG' },
  info: { icon: 'i', label: 'INFO' },
  warning: { icon: '!', label: 'WARNING' },
  error: { icon: '✕', label: 'ERROR' },
  critical: { icon: '‼', label: 'CRITICAL' },
};

export function buildStableLogRowKey(event: LogEvent, occurrence = 0): string {
  const base = [
    event.timestamp,
    event.eventId,
    event.level,
    event.routeId ?? '',
    event.correlationId ?? '',
    event.errorCode ?? '',
    event.message,
  ].join('|');
  return occurrence === 0 ? base : `${base}#${occurrence}`;
}

function stableDomToken(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function parseUtcTimestampFilter(
  raw: string,
  label: string,
): { value?: string; ms?: number; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { value: undefined, ms: undefined };
  }
  const ms = Date.parse(trimmed);
  if (Number.isNaN(ms)) {
    return {
      error: `${label} must be a valid UTC ISO-8601 timestamp (for example, 2026-11-24T01:00:00Z).`,
    };
  }
  const hasExplicitTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  return {
    value: hasExplicitTz ? trimmed : new Date(ms).toISOString(),
    ms,
  };
}

export function LogsView({
  role,
  status,
  initialParams,
  apiClient,
  fetchImpl,
}: LogsViewProps) {
  const client = useMemo(
    () => apiClient ?? new SqlTunnelApiClient({ fetchImpl }),
    [apiClient, fetchImpl],
  );

  const [levelFilter, setLevelFilter] = useState<string>(initialParams?.level ?? '');
  const [routeIdFilter, setRouteIdFilter] = useState<string>(initialParams?.routeId ?? '');
  const [appliedRouteId, setAppliedRouteId] = useState<string>(initialParams?.routeId ?? '');
  const [fromFilter, setFromFilter] = useState<string>(initialParams?.from ?? '');
  const [toFilter, setToFilter] = useState<string>(initialParams?.to ?? '');
  const [appliedFrom, setAppliedFrom] = useState<string>(initialParams?.from ?? '');
  const [appliedTo, setAppliedTo] = useState<string>(initialParams?.to ?? '');
  const [filterError, setFilterError] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>(initialParams?.category ?? '');
  const [correlationFilter, setCorrelationFilter] = useState<string>(
    initialParams?.correlationId ?? '',
  );
  const [searchFilter, setSearchFilter] = useState<string>(initialParams?.search ?? '');

  const [pageSize, setPageSize] = useState<number>(50);
  const [cursorHistory, setCursorHistory] = useState<readonly (string | undefined)[]>([undefined]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);

  const [events, setEvents] = useState<readonly LogEvent[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<Problem | string | null>(null);
  const [lastLoadedAt, setLastLoadedAt] = useState<string | null>(null);
  const [expandedKeys, setExpandedKeys] = useState<ReadonlySet<string>>(new Set());

  const [exportingType, setExportingType] = useState<'support' | 'audit' | null>(null);
  const [exportNotice, setExportNotice] = useState<{
    kind: 'success' | 'error';
    message: string;
  } | null>(null);

  const hasLoadedRef = useRef<boolean>(false);
  const currentCursor = cursorHistory[cursorHistory.length - 1];

  const loadLogs = useCallback(
    async (
      cursorArg: string | undefined,
      limitArg: number,
      levelArg: string,
      routeArg: string,
      fromArg: string,
      toArg: string,
      signal?: AbortSignal,
    ) => {
      setLoading(true);
      setError(null);
      try {
        const page = await client.listLogs({
          limit: limitArg,
          cursor: cursorArg,
          level: levelArg || undefined,
          routeId: routeArg.trim() || undefined,
          from: fromArg.trim() || undefined,
          to: toArg.trim() || undefined,
          signal,
        });
        if (signal?.aborted) return;
        setEvents(page.items);
        setNextCursor(page.nextCursor);
        hasLoadedRef.current = true;
        setLastLoadedAt(new Date().toISOString());
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof ApiProblemError) {
          setError(err.problem);
        } else {
          setError(err instanceof Error ? err.message : 'Failed to load logs.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [client],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadLogs(
      currentCursor,
      pageSize,
      levelFilter,
      appliedRouteId,
      appliedFrom,
      appliedTo,
      controller.signal,
    );
    return () => controller.abort();
  }, [currentCursor, pageSize, levelFilter, appliedRouteId, appliedFrom, appliedTo, loadLogs]);

  const keyedEvents = useMemo(() => {
    const occurrenceByBase = new Map<string, number>();
    return events.map((ev) => {
      const baseKey = buildStableLogRowKey(ev, 0);
      const count = occurrenceByBase.get(baseKey) ?? 0;
      occurrenceByBase.set(baseKey, count + 1);
      const rowKey = count === 0 ? baseKey : buildStableLogRowKey(ev, count);
      return {
        ev,
        rowKey,
        detailId: `log-detail-${stableDomToken(rowKey)}`,
      };
    });
  }, [events]);

  const filteredEvents = useMemo(() => {
    const routeQ = routeIdFilter.trim().toLowerCase();
    const catQ = categoryFilter.trim().toLowerCase();
    const corrQ = correlationFilter.trim().toLowerCase();
    const searchQ = searchFilter.trim().toLowerCase();
    const fromMs = appliedFrom ? Date.parse(appliedFrom) : Number.NaN;
    const toMs = appliedTo ? Date.parse(appliedTo) : Number.NaN;

    return keyedEvents.filter(({ ev }) => {
      if (!Number.isNaN(fromMs) || !Number.isNaN(toMs)) {
        const evMs = Date.parse(ev.timestamp);
        if (!Number.isNaN(fromMs) && (Number.isNaN(evMs) || evMs < fromMs)) {
          return false;
        }
        if (!Number.isNaN(toMs) && (Number.isNaN(evMs) || evMs > toMs)) {
          return false;
        }
      }
      if (routeQ && !(ev.routeId ?? '').toLowerCase().includes(routeQ)) {
        return false;
      }
      if (catQ) {
        const cat = extractCategory(ev).toLowerCase();
        if (!cat.includes(catQ) && !ev.eventId.toLowerCase().includes(catQ)) {
          return false;
        }
      }
      if (corrQ && !(ev.correlationId ?? '').toLowerCase().includes(corrQ)) {
        return false;
      }
      if (searchQ) {
        const haystack = [
          ev.eventId,
          ev.level,
          ev.message,
          ev.routeId ?? '',
          ev.correlationId ?? '',
          ev.errorCode ?? '',
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(searchQ)) {
          return false;
        }
      }
      return true;
    });
  }, [keyedEvents, routeIdFilter, categoryFilter, correlationFilter, searchFilter, appliedFrom, appliedTo]);

  const supportBundleEnabled = Boolean(status?.features?.supportBundle);
  const auditExportEnabled = Boolean(status?.features?.auditExport);
  const canMutate = status?.canMutate ?? true;

  const handlePageSizeChange = (newSize: number) => {
    setPageSize(newSize);
    setCursorHistory([undefined]);
    setExpandedKeys(new Set());
  };

  const handleLevelChange = (newLevel: string) => {
    setLevelFilter(newLevel);
    setCursorHistory([undefined]);
    setExpandedKeys(new Set());
  };

  const handleApplyServerFilters = (e: React.FormEvent) => {
    e.preventDefault();
    const parsedFrom = parseUtcTimestampFilter(fromFilter, 'From (UTC)');
    if (parsedFrom.error) {
      setFilterError(parsedFrom.error);
      return;
    }
    const parsedTo = parseUtcTimestampFilter(toFilter, 'To (UTC)');
    if (parsedTo.error) {
      setFilterError(parsedTo.error);
      return;
    }
    if (
      parsedFrom.ms !== undefined &&
      parsedTo.ms !== undefined &&
      parsedFrom.ms > parsedTo.ms
    ) {
      setFilterError('From (UTC) timestamp must be earlier than or equal to To (UTC).');
      return;
    }

    setFilterError(null);
    setCursorHistory([undefined]);
    setExpandedKeys(new Set());
    setAppliedRouteId(routeIdFilter.trim());
    setAppliedFrom(parsedFrom.value ?? '');
    setAppliedTo(parsedTo.value ?? '');
  };

  const handleClearFilters = () => {
    setLevelFilter('');
    setRouteIdFilter('');
    setAppliedRouteId('');
    setFromFilter('');
    setToFilter('');
    setAppliedFrom('');
    setAppliedTo('');
    setFilterError(null);
    setCategoryFilter('');
    setCorrelationFilter('');
    setSearchFilter('');
    setCursorHistory([undefined]);
    setExpandedKeys(new Set());
  };

  const handleNextPage = () => {
    if (!nextCursor || loading) return;
    setCursorHistory((prev) => [...prev, nextCursor]);
    setExpandedKeys(new Set());
  };

  const handlePrevPage = () => {
    if (cursorHistory.length <= 1 || loading) return;
    setCursorHistory((prev) => prev.slice(0, -1));
    setExpandedKeys(new Set());
  };

  const toggleRowExpand = (rowKey: string) => {
    setExpandedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(rowKey)) {
        next.delete(rowKey);
      } else {
        next.add(rowKey);
      }
      return next;
    });
  };

  const handleExport = async (kind: 'support' | 'audit') => {
    const endpoint = kind === 'support' ? '/support/export' : '/audit/export';
    const fallbackName =
      kind === 'support'
        ? `sqltunnel-${role}-support-bundle.zip`
        : `sqltunnel-${role}-audit-bundle.zip`;

    setExportingType(kind);
    setExportNotice(null);
    try {
      const result = await exportZipBundle(client, endpoint, fallbackName);
      setExportNotice({
        kind: 'success',
        message: `Downloaded ${result.filename} (${formatBytes(result.sizeBytes)}). Review contents before external sharing.`,
      });
    } catch (err) {
      if (err instanceof ApiProblemError) {
        setExportNotice({
          kind: 'error',
          message: `${err.problem.code} (${err.problem.status}): ${err.problem.detail} (Correlation ID: ${err.problem.correlationId})`,
        });
      } else {
        setExportNotice({
          kind: 'error',
          message: err instanceof Error ? err.message : 'Export failed.',
        });
      }
    } finally {
      setExportingType(null);
    }
  };

  const routeLabel = role === 'gateway' ? 'Route ID' : 'Mapping / Route ID';
  const pageNumber = cursorHistory.length;

  return (
    <section className="logs-view" aria-labelledby="logs-heading">
      <header className="logs-header">
        <div>
          <h2 id="logs-heading" className="logs-title">
            Diagnostic Logs &amp; Audit Exports
          </h2>
          <p className="logs-subtitle">
            Sanitized diagnostic events ordered newest first. SQL credentials and query payloads are
            never captured.
          </p>
        </div>

        <div className="logs-export-bar">
          <div className="logs-export-group">
            <button
              type="button"
              className="logs-btn"
              disabled={!supportBundleEnabled || exportingType !== null}
              aria-disabled={!supportBundleEnabled}
              title={
                supportBundleEnabled
                  ? 'Export bounded sanitized support archive (OBS-05)'
                  : 'Feature disabled: enable supportBundle flag to export support bundles'
              }
              onClick={() => void handleExport('support')}
            >
              {exportingType === 'support' ? 'Exporting Support...' : 'Export Support Bundle'}
            </button>
            {!supportBundleEnabled && (
              <span className="logs-feature-note">
                Disabled: <code>supportBundle</code> feature flag is off
              </span>
            )}
          </div>

          <div className="logs-export-group">
            <button
              type="button"
              className="logs-btn"
              disabled={!auditExportEnabled || !canMutate || exportingType !== null}
              aria-disabled={!auditExportEnabled || !canMutate}
              title={
                !auditExportEnabled
                  ? 'Feature disabled: enable auditExport flag to export audit bundles'
                  : !canMutate
                    ? 'Admin role required to export audit bundles'
                    : 'Export bounded tamper-evident audit archive (SEC-10)'
              }
              onClick={() => void handleExport('audit')}
            >
              {exportingType === 'audit' ? 'Exporting Audit...' : 'Export Audit Bundle'}
            </button>
            {!auditExportEnabled ? (
              <span className="logs-feature-note">
                Disabled: <code>auditExport</code> feature flag is off
              </span>
            ) : !canMutate ? (
              <span className="logs-feature-note">Admin role required for audit export</span>
            ) : null}
          </div>
        </div>
      </header>

      {exportNotice && (
        <div
          className={`logs-banner ${
            exportNotice.kind === 'error' ? 'logs-banner-error' : 'logs-banner-success'
          }`}
          role={exportNotice.kind === 'error' ? 'alert' : 'status'}
        >
          {exportNotice.message}
        </div>
      )}

      <form className="logs-filters" onSubmit={handleApplyServerFilters} aria-label="Log filters">
        <div className="logs-field">
          <label htmlFor="logs-filter-level" className="logs-label">
            Severity Level
          </label>
          <select
            id="logs-filter-level"
            className="logs-select"
            value={levelFilter}
            onChange={(e) => handleLevelChange(e.target.value)}
          >
            <option value="">All levels</option>
            <option value="debug">Debug</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="error">Error</option>
            <option value="critical">Critical</option>
          </select>
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-category" className="logs-label">
            Category
          </label>
          <input
            id="logs-filter-category"
            type="text"
            className="logs-input"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            placeholder="e.g. auth, tls, relay"
          />
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-route" className="logs-label">
            {routeLabel}
          </label>
          <input
            id="logs-filter-route"
            type="text"
            className="logs-input"
            value={routeIdFilter}
            onChange={(e) => setRouteIdFilter(e.target.value)}
            placeholder="e.g. sql-a"
          />
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-correlation" className="logs-label">
            Correlation ID
          </label>
          <input
            id="logs-filter-correlation"
            type="text"
            className="logs-input"
            value={correlationFilter}
            onChange={(e) => setCorrelationFilter(e.target.value)}
            placeholder="UUID prefix or full ID"
          />
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-search" className="logs-label">
            Search Text
          </label>
          <input
            id="logs-filter-search"
            type="search"
            className="logs-input"
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            placeholder="Search message, event ID, code..."
          />
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-from" className="logs-label">
            From (UTC)
          </label>
          <input
            id="logs-filter-from"
            type="text"
            className="logs-input"
            value={fromFilter}
            onChange={(e) => {
              setFromFilter(e.target.value);
              setFilterError(null);
            }}
            placeholder="2026-11-24T00:00:00Z"
            aria-invalid={Boolean(filterError)}
          />
        </div>

        <div className="logs-field">
          <label htmlFor="logs-filter-to" className="logs-label">
            To (UTC)
          </label>
          <input
            id="logs-filter-to"
            type="text"
            className="logs-input"
            value={toFilter}
            onChange={(e) => {
              setToFilter(e.target.value);
              setFilterError(null);
            }}
            placeholder="2026-11-24T23:59:59Z"
            aria-invalid={Boolean(filterError)}
          />
        </div>

        <div className="logs-filter-actions">
          <button type="submit" className="logs-btn logs-btn-primary" disabled={loading}>
            Apply Filters
          </button>
          <button type="button" className="logs-btn" onClick={handleClearFilters}>
            Clear
          </button>
        </div>
      </form>

      {filterError && (
        <div className="logs-banner logs-banner-error" role="alert" data-testid="logs-filter-error">
          {filterError}
        </div>
      )}

      {error && hasLoadedRef.current && (
        <div className="logs-banner logs-banner-stale" role="status">
          <span>
            [STALE] Refresh failed (
            {typeof error === 'string'
              ? error
              : `${error.code}: ${error.detail} (Correlation ID: ${error.correlationId})`}
            ). Showing snapshot from {lastLoadedAt ?? 'earlier'}.
          </span>
          <button
            type="button"
            className="logs-btn"
            onClick={() => {
              setCursorHistory([undefined]);
              void loadLogs(undefined, pageSize, levelFilter, appliedRouteId, appliedFrom, appliedTo);
            }}
          >
            Reset / Retry
          </button>
        </div>
      )}

      {error && !hasLoadedRef.current && (
        <div className="logs-banner logs-banner-error" role="alert">
          <strong>Unable to load logs:</strong>{' '}
          {typeof error === 'string'
            ? error
            : `${error.code}: ${error.detail} (Correlation ID: ${error.correlationId})`}
          <div>
            <button
              type="button"
              className="logs-btn"
              onClick={() =>
                void loadLogs(currentCursor, pageSize, levelFilter, appliedRouteId, appliedFrom, appliedTo)
              }
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {loading && !hasLoadedRef.current ? (
        <div className="logs-skeleton" role="status" aria-label="Loading logs" />
      ) : filteredEvents.length === 0 ? (
        <div className="logs-banner" role="status">
          No log events match the current filters.
        </div>
      ) : (
        <div className="logs-table-wrap">
          <table className="logs-table">
            <thead>
              <tr>
                <th scope="col">Timestamp</th>
                <th scope="col">Level</th>
                <th scope="col">Category / Event</th>
                <th scope="col">{routeLabel}</th>
                <th scope="col">Message</th>
                <th scope="col">Details</th>
              </tr>
            </thead>
            <tbody>
              {filteredEvents.map(({ ev, rowKey, detailId }) => {
                const isExpanded = expandedKeys.has(rowKey);
                const levelDisplay = LEVEL_DISPLAY[ev.level];
                const category = extractCategory(ev);
                return (
                  <Fragment key={rowKey}>
                    <tr>
                      <td className="logs-mono">{ev.timestamp}</td>
                      <td>
                        <span className={`logs-level logs-level-${ev.level}`}>
                          <span aria-hidden="true">{levelDisplay.icon}</span>
                          <span>{levelDisplay.label}</span>
                        </span>
                      </td>
                      <td>
                        <div className="logs-mono">{ev.eventId}</div>
                        <div className="logs-feature-note">Category: {category}</div>
                      </td>
                      <td className="logs-mono">{ev.routeId ?? '—'}</td>
                      <td>
                        <div>{ev.message}</div>
                        {(ev.errorCode || ev.correlationId) && (
                          <div className="logs-feature-note logs-mono">
                            {ev.errorCode ? `Code: ${ev.errorCode}` : ''}
                            {ev.errorCode && ev.correlationId ? ' · ' : ''}
                            {ev.correlationId ? `Corr: ${ev.correlationId}` : ''}
                          </div>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="logs-btn"
                          aria-expanded={isExpanded}
                          aria-controls={detailId}
                          onClick={() => toggleRowExpand(rowKey)}
                        >
                          {isExpanded ? 'Hide JSON' : 'Inspect JSON'}
                        </button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr id={detailId} className="logs-detail-row">
                        <td colSpan={6}>
                          <pre
                            className="logs-json-pre"
                            aria-label={`Read-only JSON payload for ${ev.eventId}`}
                          >
                            <code>{formatSanitizedLogJson(ev)}</code>
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <nav className="logs-pagination" aria-label="Log pagination">
        <div className="logs-page-controls">
          <label htmlFor="logs-page-size" className="logs-label">
            Page Size
          </label>
          <select
            id="logs-page-size"
            className="logs-select"
            value={pageSize}
            onChange={(e) => handlePageSizeChange(Number(e.target.value))}
          >
            {PAGE_SIZES.map((size) => (
              <option key={size} value={size}>
                {size} per page
              </option>
            ))}
          </select>
        </div>

        <div className="logs-page-controls">
          <span>
            Page {pageNumber} ({filteredEvents.length} shown)
          </span>
          <button
            type="button"
            className="logs-btn"
            onClick={handlePrevPage}
            disabled={cursorHistory.length <= 1 || loading}
          >
            Previous
          </button>
          <button
            type="button"
            className="logs-btn"
            onClick={handleNextPage}
            disabled={!nextCursor || loading}
          >
            Next
          </button>
        </div>
      </nav>
    </section>
  );
}
