import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { Config, Diagnostic, RouteSummary, Status } from '../../api/generated';
import { useAdaptivePolling } from '../../shared/useAdaptivePolling';
import { ConnectionHelperModal } from './ConnectionHelperModal';
import { DrainRouteModal } from './DrainRouteModal';
import { ProtectedConfirmModal } from './ProtectedConfirmModal';
import { RouteFormModal } from './RouteFormModal';
import { formatSsmsEndpoint, resolveEndpointParts } from './connectionStrings';
import {
  formatUtcTimestamp,
  isClientConfig,
  isGatewayConfig,
  matchesStatusFilter,
  type ClientMappingConfig,
  type GatewayRouteConfig,
  type GroupByValue,
  type StatusFilterValue,
} from './types';
import './routes.css';

export interface RoutesMappingsViewProps {
  role: 'gateway' | 'client';
  status: Status | null;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  client?: SqlTunnelApiClient;
}

interface ReachabilityDisplay {
  icon: string;
  label: string;
  badgeClass: string;
}

function getReachabilityDisplay(reachability: RouteSummary['reachability']): ReachabilityDisplay {
  switch (reachability) {
    case 'reachable':
      return { icon: '✓', label: 'Reachable', badgeClass: 'st-badge-reachable' };
    case 'unavailable':
      return { icon: '✕', label: 'Unavailable', badgeClass: 'st-badge-unreachable' };
    case 'denied':
      return { icon: '⊘', label: 'Denied', badgeClass: 'st-badge-unreachable' };
    case 'circuit-open':
      return { icon: '⚡', label: 'Circuit Open', badgeClass: 'st-badge-unreachable' };
    case 'stale':
      return { icon: '◷', label: 'Stale', badgeClass: 'st-badge-stale' };
    case 'unknown':
    default:
      return { icon: '?', label: 'Unknown', badgeClass: 'st-badge-unknown' };
  }
}

function getListenerDisplay(route: RouteSummary): { icon: string; label: string } {
  if (!route.enabled) {
    return { icon: '■', label: 'Disabled' };
  }
  switch (route.listenerState) {
    case 'bound':
      return { icon: '●', label: 'Bound' };
    case 'bind-failed':
      return { icon: '▲', label: 'Bind Failed' };
    case 'starting':
      return { icon: '◐', label: 'Starting' };
    case 'disabled':
    default:
      return { icon: '■', label: 'Disabled' };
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

export function RoutesMappingsView({ role, status, onNavigate, client }: RoutesMappingsViewProps) {
  const defaultClientRef = useRef<SqlTunnelApiClient | null>(null);
  if (!client && !defaultClientRef.current) {
    defaultClientRef.current = new SqlTunnelApiClient();
  }
  const api = client ?? defaultClientRef.current!;

  const [routes, setRoutes] = useState<RouteSummary[]>([]);
  const [config, setConfig] = useState<Config | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [adminAccessDenied, setAdminAccessDenied] = useState(false);

  const configRef = useRef<Config | null>(null);
  const etagRef = useRef<string | null>(null);
  const adminAccessDeniedRef = useRef(false);
  const lastConfigStatusRevisionRef = useRef<number | null | undefined>(undefined);
  const forceConfigRefreshRef = useRef(false);

  const [refreshing, setRefreshing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [staleSince, setStaleSince] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState<string>('');

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilterValue>('all');
  const [groupBy, setGroupBy] = useState<GroupByValue>('none');

  // Form modal state
  const [formModalState, setFormModalState] = useState<{
    open: boolean;
    mode: 'create' | 'edit';
    targetId: string | null;
  }>({ open: false, mode: 'create', targetId: null });
  const [formSubmitting, setFormSubmitting] = useState(false);
  const [formServerError, setFormServerError] = useState<string | null>(null);
  const [formFieldErrors, setFormFieldErrors] = useState<readonly { field: string; message: string }[]>([]);
  const [formConflict412, setFormConflict412] = useState(false);

  // Confirm delete / toggle modal state
  const [confirmAction, setConfirmAction] = useState<{
    kind: 'delete' | 'disable' | 'enable';
    route: RouteSummary;
  } | null>(null);
  const [confirmSubmitting, setConfirmSubmitting] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);

  // Drain modal state
  const [drainTarget, setDrainTarget] = useState<RouteSummary | null>(null);
  const [drainSubmitting, setDrainSubmitting] = useState(false);
  const [drainError, setDrainError] = useState<string | null>(null);

  // Connection helper modal state
  const [connTarget, setConnTarget] = useState<RouteSummary | null>(null);

  // Test route inline diagnostic state
  const [testingRouteId, setTestingRouteId] = useState<string | null>(null);
  const [diagnosticsByRoute, setDiagnosticsByRoute] = useState<Record<string, Diagnostic>>({});
  const [testErrorByRoute, setTestErrorByRoute] = useState<Record<string, string>>({});

  // Quick copy feedback per row
  const [copiedEndpointId, setCopiedEndpointId] = useState<string | null>(null);

  const canMutate = Boolean((status?.canMutate ?? true) && !adminAccessDenied && config !== null);
  const features = config?.features ?? status?.features;
  const drainEnabled = Boolean(features?.drain);
  const marsQualified = Boolean(features?.marsQualified);
  const productionProtection = Boolean(features?.productionProtection);
  const connectionStringsEnabled = status?.features.connectionStrings === true;

  const statusCanMutate = status?.canMutate;
  const statusRevision = status?.revision;

  const fetchRoutesSnapshot = useCallback(
    async (signal: AbortSignal) => {
      const collected: RouteSummary[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 20; page += 1) {
        const res = await api.listRoutes({ limit: 200, cursor, signal });
        collected.push(...res.items);
        if (!res.nextCursor) {
          break;
        }
        cursor = res.nextCursor;
      }

      const forceConfigRefresh = forceConfigRefreshRef.current;
      forceConfigRefreshRef.current = false;

      let nextConfig = configRef.current;
      let nextEtag = etagRef.current;
      let nextDenied = adminAccessDeniedRef.current;
      const currentRevision = statusRevision ?? null;

      if (statusCanMutate === false) {
        nextConfig = null;
        nextEtag = null;
        lastConfigStatusRevisionRef.current = undefined;
      } else if (!nextDenied) {
        const hasNeverFetched = lastConfigStatusRevisionRef.current === undefined;
        const revisionChanged =
          currentRevision !== null &&
          lastConfigStatusRevisionRef.current !== currentRevision &&
          configRef.current?.revision !== currentRevision;
        const missingAtNullStatus =
          nextConfig === null && lastConfigStatusRevisionRef.current !== currentRevision;

        if (forceConfigRefresh || hasNeverFetched || revisionChanged || missingAtNullStatus) {
          try {
            const cfgRes = await api.getConfig(signal);
            nextConfig = cfgRes.config;
            nextEtag = cfgRes.etag ?? `"${cfgRes.config.revision}"`;
            lastConfigStatusRevisionRef.current = currentRevision ?? cfgRes.config.revision;
          } catch (cfgErr) {
            if (cfgErr instanceof ApiProblemError && cfgErr.httpStatus === 403) {
              nextDenied = true;
              nextConfig = null;
              nextEtag = null;
            } else if (
              cfgErr instanceof ApiProblemError &&
              (cfgErr.httpStatus === 404 || cfgErr.problem.code === 'NOT_FOUND')
            ) {
              nextConfig = null;
              nextEtag = null;
              lastConfigStatusRevisionRef.current = currentRevision;
            } else if ((cfgErr as Error).name !== 'AbortError') {
              throw cfgErr;
            }
          }
        } else if (currentRevision !== null && configRef.current?.revision === currentRevision) {
          lastConfigStatusRevisionRef.current = currentRevision;
        }
      }

      if (!signal.aborted) {
        configRef.current = nextConfig;
        etagRef.current = nextEtag;
        adminAccessDeniedRef.current = nextDenied;
        setRoutes(collected);
        setConfig(nextConfig);
        setEtag(nextEtag);
        setAdminAccessDenied(nextDenied);
        setActionError(null);
      }

      return { routes: collected, config: nextConfig };
    },
    [api, statusCanMutate, statusRevision],
  );

  const poll = useAdaptivePolling({
    fetcher: fetchRoutesSnapshot,
    enabled: true,
    pauseWhenHidden: true,
  });

  const hasSnapshot = poll.data !== null;
  const loading = poll.loading && !hasSnapshot;
  const error = actionError ?? (poll.error ? formatProblemMessage(poll.error) : null);
  const lastUpdatedAt = poll.lastUpdatedAt ? poll.lastUpdatedAt.toISOString() : null;

  useEffect(() => {
    if (poll.isStale && hasSnapshot) {
      setStaleSince((prev) => prev ?? new Date().toISOString());
    } else if (!poll.isStale) {
      setStaleSince(null);
    }
  }, [poll.isStale, hasSnapshot]);

  const loadData = useCallback(
    async (_signal?: AbortSignal, options: { silent?: boolean } = {}) => {
      if (!options.silent) {
        setRefreshing(true);
        forceConfigRefreshRef.current = true;
      }
      try {
        await poll.refresh();
      } finally {
        forceConfigRefreshRef.current = false;
        setRefreshing(false);
      }
    },
    [poll.refresh],
  );

  const gatewayRouteMap = useMemo(() => {
    const map = new Map<string, GatewayRouteConfig>();
    if (isGatewayConfig(config)) {
      for (const r of config.routes) {
        map.set(r.id, r);
      }
    }
    return map;
  }, [config]);

  const clientMappingMap = useMemo(() => {
    const map = new Map<string, ClientMappingConfig>();
    if (isClientConfig(config)) {
      for (const m of config.mappings) {
        map.set(m.id, m);
      }
    }
    return map;
  }, [config]);

  const filteredRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return routes.filter((route) => {
      if (!matchesStatusFilter(route, statusFilter)) {
        return false;
      }
      if (!q) {
        return true;
      }
      const gw = gatewayRouteMap.get(route.id);
      const cl = clientMappingMap.get(route.id);
      const haystack = [
        route.id,
        route.label,
        route.environment,
        route.localEndpoint ?? '',
        route.profileId ?? '',
        route.routeId ?? '',
        route.sqlExpectedServerName ?? '',
        gw ? `${gw.host}:${gw.port}` : '',
        cl ? `${cl.bindAddress}:${cl.localPort}` : '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [routes, searchQuery, statusFilter, gatewayRouteMap, clientMappingMap]);

  const groupedRoutes = useMemo(() => {
    if (groupBy === 'none') {
      return [{ key: 'all', title: null as string | null, items: filteredRoutes }];
    }
    const groups = new Map<string, RouteSummary[]>();
    for (const route of filteredRoutes) {
      let groupKey = '';
      if (groupBy === 'environment') {
        groupKey = route.environment;
      } else if (groupBy === 'profile') {
        groupKey = route.profileId ?? clientMappingMap.get(route.id)?.profileId ?? (role === 'gateway' ? 'gateway' : 'unassigned');
      } else {
        groupKey = route.reachability;
      }
      const list = groups.get(groupKey) ?? [];
      list.push(route);
      groups.set(groupKey, list);
    }
    return Array.from(groups.entries()).map(([key, items]) => ({
      key,
      title:
        groupBy === 'environment'
          ? `Environment: ${key}`
          : groupBy === 'profile'
            ? `Profile: ${key}`
            : `Status: ${getReachabilityDisplay(key as RouteSummary['reachability']).label}`,
      items,
    }));
  }, [filteredRoutes, groupBy, clientMappingMap, role]);

  const commitConfigCandidate = async (
    candidate: Config,
    options: { confirmProduction: boolean },
  ): Promise<{ ok: boolean; conflict412?: boolean; fieldErrors?: readonly { field: string; message: string }[]; errorMsg?: string }> => {
    try {
      const preview = await api.validateConfig(candidate);
      if (!preview.valid) {
        return {
          ok: false,
          fieldErrors: preview.fieldErrors,
          errorMsg: 'Configuration validation failed. Correct the highlighted fields.',
        };
      }
      const effectiveCandidate = preview.candidate ?? candidate;
      const ifMatch = etag ?? `"${config?.revision ?? candidate.revision}"`;
      const committed = await api.putConfig(effectiveCandidate, ifMatch, {
        confirmProduction: options.confirmProduction,
      });
      const nextEtag = committed.etag ?? `"${committed.config.revision}"`;
      configRef.current = committed.config;
      etagRef.current = nextEtag;
      setConfig(committed.config);
      setEtag(nextEtag);
      return { ok: true };
    } catch (err) {
      if (err instanceof ApiProblemError) {
        if (
          err.httpStatus === 409 ||
          err.httpStatus === 412 ||
          err.problem.code === 'CONFLICT' ||
          err.problem.code === 'REVISION_MISMATCH'
        ) {
          return {
            ok: false,
            conflict412: true,
            errorMsg: formatProblemMessage(err),
          };
        }
        return {
          ok: false,
          fieldErrors: err.problem.fieldErrors ?? [],
          errorMsg: formatProblemMessage(err),
        };
      }
      return {
        ok: false,
        errorMsg: formatProblemMessage(err),
      };
    }
  };

  const handleFormSubmit = async (
    candidate: Config,
    options: { confirmProduction: boolean; targetId: string },
  ) => {
    setFormSubmitting(true);
    setFormServerError(null);
    setFormFieldErrors([]);
    setFormConflict412(false);

    const res = await commitConfigCandidate(candidate, { confirmProduction: options.confirmProduction });
    setFormSubmitting(false);

    if (res.ok) {
      setFormModalState({ open: false, mode: 'create', targetId: null });
      setAnnouncement(`Saved ${role === 'gateway' ? 'route' : 'mapping'} ${options.targetId}.`);
      await loadData(undefined, { silent: true });
      return;
    }

    if (res.conflict412) {
      setFormConflict412(true);
    }
    if (res.fieldErrors) {
      setFormFieldErrors(res.fieldErrors);
    }
    if (res.errorMsg) {
      setFormServerError(res.errorMsg);
    }
  };

  const handleRefreshConflict = async () => {
    setFormSubmitting(true);
    try {
      const cfgRes = await api.getConfig();
      const nextEtag = cfgRes.etag ?? `"${cfgRes.config.revision}"`;
      configRef.current = cfgRes.config;
      etagRef.current = nextEtag;
      lastConfigStatusRevisionRef.current = status?.revision ?? cfgRes.config.revision;
      setConfig(cfgRes.config);
      setEtag(nextEtag);
      setFormConflict412(false);
      setFormServerError(null);
      setAnnouncement(`Refreshed configuration to revision ${cfgRes.config.revision}.`);
    } catch (err) {
      setFormServerError(formatProblemMessage(err));
    } finally {
      setFormSubmitting(false);
    }
  };

  const handleConfirmAction = async () => {
    if (!confirmAction || !config) {
      return;
    }
    setConfirmSubmitting(true);
    setConfirmError(null);

    const { kind, route } = confirmAction;
    let candidate: Config;
    if (isGatewayConfig(config)) {
      const nextRoutes =
        kind === 'delete'
          ? config.routes.filter((r) => r.id !== route.id)
          : config.routes.map((r) => (r.id === route.id ? { ...r, enabled: kind === 'enable' } : r));
      candidate = { ...config, routes: nextRoutes };
    } else if (isClientConfig(config)) {
      const nextMappings =
        kind === 'delete'
          ? config.mappings.filter((m) => m.id !== route.id)
          : config.mappings.map((m) => (m.id === route.id ? { ...m, enabled: kind === 'enable' } : m));
      candidate = { ...config, mappings: nextMappings };
    } else {
      setConfirmSubmitting(false);
      return;
    }

    const gwRoute = gatewayRouteMap.get(route.id);
    const isProtected = Boolean(route.protected || gwRoute?.protected);
    const isProduction = Boolean(productionProtection && route.environment === 'prod');
    const res = await commitConfigCandidate(candidate, {
      confirmProduction: isProtected || isProduction,
    });
    setConfirmSubmitting(false);

    if (res.ok) {
      setConfirmAction(null);
      setAnnouncement(
        `${kind === 'delete' ? 'Deleted' : kind === 'disable' ? 'Disabled' : 'Enabled'} ${route.id}.`,
      );
      await loadData(undefined, { silent: true });
    } else {
      setConfirmError(res.errorMsg ?? 'Action failed.');
    }
  };

  const handleToggleEnabled = (route: RouteSummary) => {
    if (!config) {
      return;
    }
    const gwRoute = gatewayRouteMap.get(route.id);
    const isProtected = Boolean(route.protected || gwRoute?.protected);
    const isProduction = Boolean(productionProtection && route.environment === 'prod');
    const nextKind = route.enabled ? 'disable' : 'enable';

    if (nextKind === 'disable' || isProtected || isProduction) {
      setConfirmError(null);
      setConfirmAction({ kind: nextKind, route });
      return;
    }

    // Immediate enable for non-protected, non-prod item
    setConfirmError(null);
    setConfirmAction({ kind: 'enable', route });
  };

  const handleDrainConfirm = async (routeId: string, seconds: number) => {
    setDrainSubmitting(true);
    setDrainError(null);
    try {
      await api.drainRoute(routeId, seconds);
      setDrainTarget(null);
      setAnnouncement(`Started ${seconds}s maintenance drain on ${routeId}.`);
      await loadData(undefined, { silent: true });
    } catch (err) {
      setDrainError(formatProblemMessage(err));
    } finally {
      setDrainSubmitting(false);
    }
  };

  const handleTestRoute = async (routeId: string) => {
    setTestingRouteId(routeId);
    setTestErrorByRoute((prev) => {
      const next = { ...prev };
      delete next[routeId];
      return next;
    });
    try {
      const diag = await api.testRoute(routeId);
      setDiagnosticsByRoute((prev) => ({ ...prev, [routeId]: diag }));
      setAnnouncement(`Completed probe for ${routeId}.`);
      await loadData(undefined, { silent: true });
    } catch (err) {
      setTestErrorByRoute((prev) => ({ ...prev, [routeId]: formatProblemMessage(err) }));
    } finally {
      setTestingRouteId(null);
    }
  };

  const handleCopySsmsEndpoint = async (route: RouteSummary) => {
    const mapping = clientMappingMap.get(route.id);
    const parts = resolveEndpointParts(route, mapping);
    if (!parts) {
      return;
    }
    const text = formatSsmsEndpoint(parts.bindAddress, parts.localPort);
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        setCopiedEndpointId(route.id);
        setAnnouncement(`Copied ${text} to clipboard.`);
      }
    } catch {
      setActionError(`Could not copy ${text} to clipboard.`);
    }
  };

  const noun = role === 'gateway' ? 'Routes' : 'Local Mappings';
  const singularNoun = role === 'gateway' ? 'Route' : 'Mapping';

  const activeEditGatewayRoute =
    formModalState.mode === 'edit' && formModalState.targetId
      ? gatewayRouteMap.get(formModalState.targetId) ?? null
      : null;
  const activeEditClientMapping =
    formModalState.mode === 'edit' && formModalState.targetId
      ? clientMappingMap.get(formModalState.targetId) ?? null
      : null;
  const activeEditRouteSummary =
    formModalState.targetId ? routes.find((r) => r.id === formModalState.targetId) ?? null : null;

  return (
    <section className="st-routes-view" aria-labelledby="routes-view-heading">
      <div className="st-sr-only" aria-live="polite">
        {announcement}
      </div>

      <header className="st-routes-header">
        <div>
          <h2 id="routes-view-heading" className="st-routes-title">
            {noun}
          </h2>
          <p className="st-routes-subtitle">
            {role === 'gateway'
              ? 'Manage approved SQL destination routes, protection guards, and maintenance draining.'
              : 'Manage local loopback SQL mappings, SSMS endpoints, and TLS-verified connection strings.'}
            {lastUpdatedAt ? ` Last updated: ${formatUtcTimestamp(lastUpdatedAt)}` : ''}
          </p>
        </div>

        <div className="st-routes-actions">
          <button
            type="button"
            className="st-btn"
            onClick={() => void loadData()}
            disabled={loading || refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
          {canMutate && (
            <button
              type="button"
              className="st-btn st-btn-primary"
              onClick={() => {
                setFormServerError(null);
                setFormFieldErrors([]);
                setFormConflict412(false);
                setFormModalState({ open: true, mode: 'create', targetId: null });
              }}
            >
              Add {singularNoun}
            </button>
          )}
        </div>
      </header>

      {(status?.canMutate === false || adminAccessDenied) && (
        <div className="st-banner st-banner-warning" role="status">
          <span>
            Operator read-only mode: you can inspect {noun.toLowerCase()} and run route probes, while configuration edits
            and drains require administrator privileges.
          </span>
        </div>
      )}

      {staleSince && (
        <div className="st-banner st-banner-warning" role="alert">
          <span>
            <strong>Stale snapshot</strong> (since {formatUtcTimestamp(staleSince)}): Refresh failed ({error}).
          </span>
          <button type="button" className="st-btn st-btn-sm" onClick={() => void loadData()}>
            Retry
          </button>
        </div>
      )}

      {error && !staleSince && (
        <div className="st-banner st-banner-danger" role="alert">
          <span>{error}</span>
          <button type="button" className="st-btn st-btn-sm" onClick={() => void loadData()}>
            Retry
          </button>
        </div>
      )}

      <div className="st-routes-toolbar" role="search" aria-label={`Filter ${noun.toLowerCase()}`}>
        <div className="st-field st-field-grow">
          <label htmlFor="routes-search-input" className="st-label">
            Search
          </label>
          <input
            id="routes-search-input"
            type="search"
            className="st-input"
            placeholder={`Search ${noun.toLowerCase()} by ID, label, endpoint, or environment...`}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>

        <div className="st-field">
          <label htmlFor="routes-status-filter" className="st-label">
            Reachability
          </label>
          <select
            id="routes-status-filter"
            className="st-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as StatusFilterValue)}
          >
            <option value="all">All statuses</option>
            <option value="reachable">Reachable</option>
            <option value="unreachable">Unreachable</option>
            <option value="stale">Stale</option>
            <option value="unknown">Unknown</option>
          </select>
        </div>

        <div className="st-field">
          <label htmlFor="routes-group-by" className="st-label">
            Group by
          </label>
          <select
            id="routes-group-by"
            className="st-select"
            value={groupBy}
            onChange={(e) => setGroupBy(e.target.value as GroupByValue)}
          >
            <option value="none">None</option>
            <option value="environment">Environment</option>
            <option value="profile">Profile</option>
            <option value="status">Status</option>
          </select>
        </div>
      </div>

      {loading ? (
        <div className="st-route-list" aria-busy="true" aria-label="Loading routes">
          <div className="st-skeleton" />
          <div className="st-skeleton" />
        </div>
      ) : filteredRoutes.length === 0 ? (
        <div className="st-empty">
          <p>
            {routes.length === 0
              ? `No ${noun.toLowerCase()} are configured yet.`
              : `No ${noun.toLowerCase()} match the active search or status filter.`}
          </p>
          <div className="st-routes-actions" style={{ justifyContent: 'center' }}>
            {routes.length > 0 && (
              <button
                type="button"
                className="st-btn"
                onClick={() => {
                  setSearchQuery('');
                  setStatusFilter('all');
                }}
              >
                Clear Filters
              </button>
            )}
            <button type="button" className="st-btn" onClick={() => void loadData()}>
              Retry
            </button>
          </div>
        </div>
      ) : (
        groupedRoutes.map((group) => (
          <div key={group.key} className="st-group-section">
            {group.title && (
              <h3 className="st-group-heading">
                <span>{group.title}</span>
                <span className="st-code">{group.items.length}</span>
              </h3>
            )}
            <div className="st-route-list">
              {group.items.map((route) => {
                const reach = getReachabilityDisplay(route.reachability);
                const listener = getListenerDisplay(route);
                const gw = gatewayRouteMap.get(route.id);
                const cl = clientMappingMap.get(route.id);
                const isProtected = Boolean(route.protected || gw?.protected);
                const endpointParts = role === 'client' ? resolveEndpointParts(route, cl) : null;
                const ssmsEndpoint = endpointParts
                  ? formatSsmsEndpoint(endpointParts.bindAddress, endpointParts.localPort)
                  : null;
                const diag = diagnosticsByRoute[route.id];
                const testErr = testErrorByRoute[route.id];

                return (
                  <article
                    key={route.id}
                    className="st-route-card"
                    data-testid={`route-card-${route.id}`}
                  >
                    <div className="st-route-card-top">
                      <div className="st-route-identity">
                        <div className="st-route-title-row">
                          <span className="st-route-label">{route.label}</span>
                          <code className="st-code">{route.id}</code>
                          <span className="st-badge st-badge-unknown">{route.environment}</span>
                          {isProtected && (
                            <span className="st-badge st-badge-protected">
                              <span aria-hidden="true">🔒</span> Protected
                            </span>
                          )}
                          {route.draining && (
                            <span className="st-badge st-badge-draining" data-testid={`draining-pill-${route.id}`}>
                              <span aria-hidden="true">⧗</span> Draining
                              {route.drainUntil ? ` until ${formatUtcTimestamp(route.drainUntil)}` : ''}
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="st-badges">
                        <span className={`st-badge ${reach.badgeClass}`} data-testid={`reachability-${route.id}`}>
                          <span aria-hidden="true">{reach.icon}</span>
                          <span>{reach.label}</span>
                        </span>
                        <span
                          className={`st-badge ${
                            route.listenerState === 'bind-failed'
                              ? 'st-badge-unreachable'
                              : route.enabled
                                ? 'st-badge-unknown'
                                : 'st-badge-stale'
                          }`}
                        >
                          <span aria-hidden="true">{listener.icon}</span>
                          <span>{listener.label}</span>
                        </span>
                      </div>
                    </div>

                    <div className="st-route-meta">
                      <div className="st-meta-item">
                        <span className="st-meta-key">Last Checked &amp; Source</span>
                        <span className="st-meta-val">
                          {formatUtcTimestamp(route.lastCheckedAt)}
                          {route.reachabilitySource ? ` (${route.reachabilitySource})` : ''}
                        </span>
                      </div>

                      <div className="st-meta-item">
                        <span className="st-meta-key">Active Sessions</span>
                        <span className="st-meta-val">
                          {route.activeSessions}
                          {route.quota ?? gw?.quota ? ` / quota ${route.quota ?? gw?.quota}` : ''}
                        </span>
                      </div>

                      {role === 'gateway' ? (
                        <>
                          <div className="st-meta-item">
                            <span className="st-meta-key">Destination Target</span>
                            <span className="st-meta-val">
                              {gw ? <code className="st-code">{gw.host}:{gw.port}</code> : 'Admin config required'}
                            </span>
                          </div>
                          {gw && (
                            <div className="st-meta-item">
                              <span className="st-meta-key">Allowed CIDRs</span>
                              <span className="st-meta-val">{gw.allowedCidrs.join(', ')}</span>
                            </div>
                          )}
                        </>
                      ) : (
                        <>
                          <div className="st-meta-item">
                            <span className="st-meta-key">Local SSMS Endpoint</span>
                            <span className="st-meta-val">
                              {ssmsEndpoint ? <code className="st-code">{ssmsEndpoint}</code> : 'Not bound'}
                            </span>
                          </div>
                          <div className="st-meta-item">
                            <span className="st-meta-key">Profile / Remote Route</span>
                            <span className="st-meta-val">
                              {route.profileId ?? cl?.profileId ?? '—'} &rarr; {route.routeId ?? cl?.routeId ?? '—'}
                            </span>
                          </div>
                          {(route.sqlExpectedServerName || cl?.sqlExpectedServerName) && (
                            <div className="st-meta-item">
                              <span className="st-meta-key">Expected SQL Server Name</span>
                              <span className="st-meta-val">
                                <code className="st-code">
                                  {route.sqlExpectedServerName ?? cl?.sqlExpectedServerName}
                                </code>
                              </span>
                            </div>
                          )}
                        </>
                      )}

                      {route.lastErrorCode && (
                        <div className="st-meta-item">
                          <span className="st-meta-key">Last Error Code</span>
                          <span className="st-meta-val">
                            <code className="st-code">{route.lastErrorCode}</code>
                          </span>
                        </div>
                      )}
                    </div>

                    {testErr && (
                      <div className="st-banner st-banner-danger" role="alert">
                        <span>Probe error: {testErr}</span>
                      </div>
                    )}

                    {diag && (
                      <div className="st-diag-inline" data-testid={`route-diag-${route.id}`}>
                        <div>
                          <strong>Probe result</strong> ({formatUtcTimestamp(diag.observedAt)}, correlation{' '}
                          <code className="st-code">{diag.correlationId}</code>)
                        </div>
                        <ul className="st-diag-stages">
                          {diag.stages.map((st) => (
                            <li
                              key={st.id}
                              className={`st-badge ${
                                st.state === 'passed'
                                  ? 'st-badge-reachable'
                                  : st.state === 'failed'
                                    ? 'st-badge-unreachable'
                                    : 'st-badge-unknown'
                              }`}
                            >
                              <span>
                                {st.id}: {st.state} ({st.durationMs}ms)
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="st-route-card-actions">
                      <button
                        type="button"
                        className="st-btn st-btn-sm"
                        disabled={!route.enabled || testingRouteId === route.id}
                        onClick={() => void handleTestRoute(route.id)}
                      >
                        {testingRouteId === route.id ? 'Testing...' : 'Test Route'}
                      </button>

                      {onNavigate && (
                        <button
                          type="button"
                          className="st-btn st-btn-sm"
                          onClick={() => onNavigate('diagnostics', { routeId: route.id })}
                        >
                          Diagnostics
                        </button>
                      )}

                      {role === 'client' && ssmsEndpoint && (
                        <>
                          <button
                            type="button"
                            className="st-btn st-btn-sm"
                            onClick={() => void handleCopySsmsEndpoint(route)}
                          >
                            {copiedEndpointId === route.id ? 'Copied Endpoint' : `Copy ${ssmsEndpoint}`}
                          </button>
                          {connectionStringsEnabled && (
                            <button
                              type="button"
                              className="st-btn st-btn-sm"
                              onClick={() => setConnTarget(route)}
                            >
                              Connection Strings &amp; SSMS
                            </button>
                          )}
                        </>
                      )}

                      {canMutate && (
                        <>
                          <button
                            type="button"
                            className="st-btn st-btn-sm"
                            onClick={() => {
                              setFormServerError(null);
                              setFormFieldErrors([]);
                              setFormConflict412(false);
                              setFormModalState({ open: true, mode: 'edit', targetId: route.id });
                            }}
                          >
                            Edit
                          </button>

                          <button
                            type="button"
                            className="st-btn st-btn-sm"
                            onClick={() => handleToggleEnabled(route)}
                          >
                            {route.enabled ? 'Disable' : 'Enable'}
                          </button>

                          {drainEnabled && (
                            <button
                              type="button"
                              className="st-btn st-btn-sm"
                              disabled={!route.enabled}
                              onClick={() => {
                                setDrainError(null);
                                setDrainTarget(route);
                              }}
                            >
                              Drain
                            </button>
                          )}

                          <button
                            type="button"
                            className="st-btn st-btn-sm st-btn-danger"
                            onClick={() => {
                              setConfirmError(null);
                              setConfirmAction({ kind: 'delete', route });
                            }}
                          >
                            Delete
                          </button>
                        </>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          </div>
        ))
      )}

      {config && (
        <RouteFormModal
          open={formModalState.open}
          mode={formModalState.mode}
          config={config}
          initialGatewayRoute={activeEditGatewayRoute}
          initialClientMapping={activeEditClientMapping}
          activeSessions={activeEditRouteSummary?.activeSessions ?? 0}
          submitting={formSubmitting}
          serverError={formServerError}
          serverFieldErrors={formFieldErrors}
          conflict412={formConflict412}
          onRefreshConflict={handleRefreshConflict}
          onSubmitCandidate={handleFormSubmit}
          onClose={() => setFormModalState({ open: false, mode: 'create', targetId: null })}
        />
      )}

      <ProtectedConfirmModal
        open={confirmAction !== null}
        actionLabel={
          confirmAction?.kind === 'delete'
            ? `delete ${singularNoun.toLowerCase()}`
            : confirmAction?.kind === 'disable'
              ? `disable ${singularNoun.toLowerCase()}`
              : `enable ${singularNoun.toLowerCase()}`
        }
        targetId={confirmAction?.route.id ?? ''}
        isProtected={Boolean(
          confirmAction &&
            (confirmAction.route.protected || gatewayRouteMap.get(confirmAction.route.id)?.protected),
        )}
        isProduction={Boolean(
          confirmAction && productionProtection && confirmAction.route.environment === 'prod',
        )}
        activeSessions={confirmAction?.route.activeSessions ?? 0}
        submitting={confirmSubmitting}
        errorMessage={confirmError}
        onConfirm={() => void handleConfirmAction()}
        onCancel={() => setConfirmAction(null)}
      />

      <DrainRouteModal
        route={drainTarget}
        submitting={drainSubmitting}
        errorMessage={drainError}
        onConfirm={(routeId, seconds) => void handleDrainConfirm(routeId, seconds)}
        onCancel={() => setDrainTarget(null)}
      />

      <ConnectionHelperModal
        route={connTarget}
        mapping={connTarget ? clientMappingMap.get(connTarget.id) ?? null : null}
        marsQualified={marsQualified}
        onClose={() => setConnTarget(null)}
      />
    </section>
  );
}
