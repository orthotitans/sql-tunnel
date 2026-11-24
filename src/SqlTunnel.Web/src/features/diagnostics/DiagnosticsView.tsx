import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { Diagnostic, Problem, RouteSummary, Status } from '../../api/generated';
import {
  ORDERED_DIAGNOSTIC_STAGES,
  STAGE_STATE_DISPLAY,
  extractRetryAfterSeconds,
  getRemediationGuidance,
} from './remediation';
import './diagnostics.css';

export type StatusResponse = Status;

export interface DiagnosticsViewProps {
  role: 'gateway' | 'client';
  status: StatusResponse | null;
  initialParams?: Record<string, string>;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  apiClient?: SqlTunnelApiClient;
}

export function DiagnosticsView({
  role,
  status,
  initialParams,
  onNavigate,
  apiClient,
}: DiagnosticsViewProps) {
  const client = useMemo(() => apiClient ?? new SqlTunnelApiClient(), [apiClient]);
  const initialRouteId = initialParams?.routeId ?? initialParams?.id ?? '';

  const [routes, setRoutes] = useState<readonly RouteSummary[]>([]);
  const [routesLoading, setRoutesLoading] = useState<boolean>(true);
  const [routesError, setRoutesError] = useState<Problem | string | null>(null);
  const [lastRoutesLoadedAt, setLastRoutesLoadedAt] = useState<string | null>(null);

  const [selectedRouteId, setSelectedRouteId] = useState<string>(initialRouteId);
  const [probing, setProbing] = useState<boolean>(false);
  const [probeError, setProbeError] = useState<Problem | string | null>(null);
  const [diagnostic, setDiagnostic] = useState<Diagnostic | null>(null);
  const [rateLimitSeconds, setRateLimitSeconds] = useState<number>(0);

  const probeAbortRef = useRef<AbortController | null>(null);
  const hasLoadedRoutesRef = useRef<boolean>(false);

  const loadRoutes = useCallback(async (signal?: AbortSignal) => {
    setRoutesLoading(true);
    setRoutesError(null);
    try {
      const page = await client.listRoutes({ limit: 200, signal });
      if (signal?.aborted) return;
      setRoutes(page.items);
      hasLoadedRoutesRef.current = true;
      setLastRoutesLoadedAt(new Date().toISOString());
      setSelectedRouteId((prev) => {
        if (initialRouteId && page.items.some((r) => r.id === initialRouteId)) {
          return initialRouteId;
        }
        if (prev && page.items.some((r) => r.id === prev)) {
          return prev;
        }
        const firstEnabled = page.items.find((r) => r.enabled);
        return firstEnabled?.id ?? page.items[0]?.id ?? '';
      });
    } catch (err) {
      if (signal?.aborted) return;
      if (err instanceof ApiProblemError) {
        setRoutesError(err.problem);
      } else {
        setRoutesError(err instanceof Error ? err.message : 'Failed to load routes.');
      }
    } finally {
      if (!signal?.aborted) {
        setRoutesLoading(false);
      }
    }
  }, [client, initialRouteId]);

  useEffect(() => {
    const controller = new AbortController();
    void loadRoutes(controller.signal);
    return () => {
      controller.abort();
      probeAbortRef.current?.abort();
    };
  }, [loadRoutes]);

  useEffect(() => {
    if (initialRouteId && routes.some((r) => r.id === initialRouteId)) {
      setSelectedRouteId(initialRouteId);
    }
  }, [initialRouteId, routes]);

  useEffect(() => {
    if (rateLimitSeconds <= 0) return;
    const timerId = window.setInterval(() => {
      setRateLimitSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timerId);
  }, [rateLimitSeconds]);

  const selectedRoute = useMemo(
    () => routes.find((r) => r.id === selectedRouteId) ?? null,
    [routes, selectedRouteId],
  );

  const handleRunDiagnostic = async () => {
    if (!selectedRouteId || probing || rateLimitSeconds > 0) return;
    probeAbortRef.current?.abort();
    const controller = new AbortController();
    probeAbortRef.current = controller;

    setProbing(true);
    setProbeError(null);
    try {
      const result = await client.testRoute(selectedRouteId, controller.signal);
      if (controller.signal.aborted) return;
      setDiagnostic(result);
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof ApiProblemError) {
        if (err.httpStatus === 429 || err.problem.code === 'RATE_LIMITED') {
          const waitSec = extractRetryAfterSeconds(err.problem.detail, 10);
          setRateLimitSeconds(waitSec);
          setProbeError(err.problem);
        } else {
          setProbeError(err.problem);
        }
      } else {
        setProbeError(err instanceof Error ? err.message : 'Diagnostic probe failed.');
      }
    } finally {
      if (!controller.signal.aborted) {
        setProbing(false);
      }
    }
  };

  const orderedStages = useMemo(() => {
    if (!diagnostic) return [];
    const byId = new Map(diagnostic.stages.map((s) => [s.id, s]));
    return ORDERED_DIAGNOSTIC_STAGES.map((meta) => {
      const stage = byId.get(meta.id);
      return {
        meta,
        state: stage?.state ?? 'unknown',
        durationMs: stage?.durationMs ?? 0,
        code: stage?.code ?? null,
        detail: stage?.detail ?? 'Stage outcome was not reported by the probe.',
      };
    });
  }, [diagnostic]);

  const routeTerm = role === 'gateway' ? 'Route' : 'Local Mapping';
  const canProbeSelected = Boolean(selectedRoute && selectedRoute.enabled);
  const serviceStopped = status?.serviceState === 'stopped';

  return (
    <section className="diag-view" aria-labelledby="diag-heading">
      <header className="diag-header">
        <div>
          <h2 id="diag-heading" className="diag-title">
            7-Stage Connection Diagnostics
          </h2>
          <p className="diag-subtitle">
            {role === 'gateway'
              ? 'Gateway probes verify configured destination DNS policy and SQL TCP connect without transmitting SQL bytes.'
              : 'Client probes trace local listener, gateway TCP, mTLS, authorization, destination DNS/policy, and SQL TCP without SQL login bytes.'}
          </p>
        </div>
        <button
          type="button"
          className="diag-btn"
          onClick={() => void loadRoutes()}
          disabled={routesLoading}
        >
          Refresh {routeTerm}s
        </button>
      </header>

      {routesError && hasLoadedRoutesRef.current && (
        <div className="diag-banner diag-banner-stale" role="status">
          <span>
            [STALE] Unable to refresh {routeTerm.toLowerCase()} list (
            {typeof routesError === 'string'
              ? routesError
              : `${routesError.code}: ${routesError.detail} (Correlation ID: ${routesError.correlationId})`}
            ). Showing snapshot from {lastRoutesLoadedAt ?? 'earlier'}.
          </span>
          <button type="button" className="diag-btn" onClick={() => void loadRoutes()}>
            Retry
          </button>
        </div>
      )}

      {routesError && !hasLoadedRoutesRef.current && (
        <div className="diag-banner diag-banner-error" role="alert">
          <strong>Unable to load {routeTerm.toLowerCase()}s:</strong>{' '}
          {typeof routesError === 'string'
            ? routesError
            : `${routesError.code}: ${routesError.detail} (Correlation ID: ${routesError.correlationId})`}
          <div>
            <button type="button" className="diag-btn" onClick={() => void loadRoutes()}>
              Retry
            </button>
          </div>
        </div>
      )}

      <div className="diag-controls">
        <div className="diag-field">
          <label htmlFor="diag-route-select" className="diag-label">
            Select {routeTerm}
          </label>
          <select
            id="diag-route-select"
            className="diag-select"
            value={selectedRouteId}
            onChange={(e) => {
              setSelectedRouteId(e.target.value);
              setProbeError(null);
            }}
            disabled={routesLoading || routes.length === 0}
          >
            {routes.length === 0 ? (
              <option value="">No configured {routeTerm.toLowerCase()}s available</option>
            ) : (
              routes.map((route) => (
                <option key={route.id} value={route.id}>
                  {route.label} ({route.id}) — {route.environment}
                  {!route.enabled ? ' [Disabled]' : ''}
                </option>
              ))
            )}
          </select>
        </div>

        <div className="diag-actions">
          <button
            type="button"
            className="diag-btn diag-btn-primary"
            onClick={() => void handleRunDiagnostic()}
            disabled={!canProbeSelected || probing || rateLimitSeconds > 0 || serviceStopped}
            aria-busy={probing}
          >
            {probing
              ? 'Running 7-Stage Diagnostic...'
              : rateLimitSeconds > 0
                ? `Retry in ${rateLimitSeconds}s`
                : 'Run 7-Stage Diagnostic'}
          </button>
        </div>
      </div>

      {routesLoading && !hasLoadedRoutesRef.current && (
        <div className="diag-skeleton" role="status" aria-label="Loading routes" />
      )}

      {!routesLoading && routes.length === 0 && !routesError && (
        <div className="diag-banner" role="status">
          No configured {routeTerm.toLowerCase()}s found. Configure a {routeTerm.toLowerCase()} in{' '}
          {role === 'gateway' ? 'Routes' : 'Mappings'} or Setup Wizard before running diagnostics.
        </div>
      )}

      {selectedRoute && !selectedRoute.enabled && (
        <div className="diag-banner diag-banner-warn" role="status">
          <strong>[DISABLED]</strong> {routeTerm} <code>{selectedRoute.id}</code> is disabled.
          Disabled {routeTerm.toLowerCase()}s cannot be probed without circumventing policy; enable
          it first to test connectivity.
        </div>
      )}

      {rateLimitSeconds > 0 && (
        <div className="diag-banner diag-banner-warn" role="alert" aria-live="polite">
          <strong>[RATE LIMITED]</strong> Probe throttle active (1 probe per route every 10
          seconds). Retry available in <strong>{rateLimitSeconds}s</strong>.
        </div>
      )}

      {probeError && rateLimitSeconds === 0 && (
        <div className="diag-banner diag-banner-error" role="alert">
          {typeof probeError === 'string' ? (
            <span>{probeError}</span>
          ) : (
            <div>
              <strong>
                {probeError.code} ({probeError.status}):
              </strong>{' '}
              {probeError.detail}{' '}
              <span>(Correlation ID: {probeError.correlationId})</span>
            </div>
          )}
        </div>
      )}

      {probing && (
        <div className="diag-banner" role="status" aria-live="polite">
          Running 7-stage diagnostic probe for <code>{selectedRouteId}</code>...
        </div>
      )}

      {diagnostic && (
        <div aria-live="polite">
          <div className="diag-meta">
            <div className="diag-meta-items">
              <span>
                <strong>{routeTerm}:</strong> <code>{diagnostic.routeId}</code>
              </span>
              <span>
                <strong>Observed At:</strong> {diagnostic.observedAt}
              </span>
              <span>
                <strong>Correlation ID:</strong> <code>{diagnostic.correlationId}</code>
              </span>
            </div>
            {onNavigate && (
              <button
                type="button"
                className="diag-btn"
                onClick={() =>
                  onNavigate('logs', {
                    routeId: diagnostic.routeId,
                    correlationId: diagnostic.correlationId,
                  })
                }
              >
                View Correlated Logs
              </button>
            )}
          </div>

          <ol className="diag-stages" aria-label="Diagnostic stages">
            {orderedStages.map(({ meta, state, durationMs, code, detail }) => {
              const display = STAGE_STATE_DISPLAY[state];
              const remediation = getRemediationGuidance(meta.id, state, code);
              return (
                <li
                  key={meta.id}
                  className={`diag-stage diag-stage-${state}`}
                  data-testid={`diag-stage-${meta.id}`}
                >
                  <div className="diag-stage-top">
                    <div className="diag-stage-heading">
                      <span className="diag-stage-step" aria-hidden="true">
                        {meta.order}
                      </span>
                      <span>
                        Stage {meta.order}: {meta.title}
                      </span>
                    </div>
                    <div className="diag-stage-badges">
                      <span className={`diag-badge diag-badge-${state}`}>
                        <span aria-hidden="true">{display.icon}</span>
                        <span>{display.label}</span>
                      </span>
                      <span className="diag-latency">{durationMs} ms</span>
                      {code && <code className="diag-error-code">{code}</code>}
                    </div>
                  </div>
                  <p className="diag-detail">{detail}</p>
                  {remediation && (
                    <p className="diag-remediation">
                      <strong>Guidance:</strong> {remediation}
                    </p>
                  )}
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </section>
  );
}
