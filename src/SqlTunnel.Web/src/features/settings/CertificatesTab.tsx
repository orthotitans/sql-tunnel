import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiProblemError, type SqlTunnelApiClient } from '../../api/client';
import type { CertificateSummary, Problem } from '../../api/generated';

export interface CertificatesTabProps {
  apiClient: SqlTunnelApiClient;
}

export const MAX_CERT_PAGES = 100;

export type ExpirySeverity = 'expired' | 'critical' | 'warning' | 'ok';
export type ExpiryTier = 'expired' | 'critical-7d' | 'warning-14d' | 'warning-30d' | 'ok' | 'unknown';

export interface ExpiryAssessment {
  readonly severity: ExpirySeverity;
  readonly tier: ExpiryTier;
  readonly daysRemaining: number;
  readonly icon: string;
  readonly label: string;
}

export function assessCertificateExpiry(notAfterIso: string, nowMs = Date.now()): ExpiryAssessment {
  const expiresMs = Date.parse(notAfterIso);
  if (Number.isNaN(expiresMs)) {
    return {
      severity: 'warning',
      tier: 'unknown',
      daysRemaining: 0,
      icon: '!',
      label: 'Unknown expiration date',
    };
  }
  const diffMs = expiresMs - nowMs;
  if (diffMs <= 0) {
    return {
      severity: 'expired',
      tier: 'expired',
      daysRemaining: 0,
      icon: '✕',
      label: 'EXPIRED',
    };
  }
  const daysRemaining = Math.ceil(diffMs / (24 * 60 * 60 * 1000));
  if (daysRemaining <= 7) {
    return {
      severity: 'critical',
      tier: 'critical-7d',
      daysRemaining,
      icon: '‼',
      label: `CRITICAL: Expires in ${daysRemaining}d (<=7d)`,
    };
  }
  if (daysRemaining <= 14) {
    return {
      severity: 'warning',
      tier: 'warning-14d',
      daysRemaining,
      icon: '!',
      label: `WARNING: Expires in ${daysRemaining}d (<=14d)`,
    };
  }
  if (daysRemaining <= 30) {
    return {
      severity: 'warning',
      tier: 'warning-30d',
      daysRemaining,
      icon: '!',
      label: `WARNING: Expires in ${daysRemaining}d (<=30d)`,
    };
  }
  return {
    severity: 'ok',
    tier: 'ok',
    daysRemaining,
    icon: '✓',
    label: `Valid (${daysRemaining}d remaining)`,
  };
}

export function CertificatesTab({ apiClient }: CertificatesTabProps) {
  const [certs, setCerts] = useState<readonly CertificateSummary[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<Problem | string | null>(null);
  const [paginationWarning, setPaginationWarning] = useState<string | null>(null);
  const [lastLoadedAt, setLastLoadedAt] = useState<string | null>(null);
  const hasLoadedRef = useRef<boolean>(false);

  const loadCertificates = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setPaginationWarning(null);
      try {
        const collected: CertificateSummary[] = [];
        const seenCursors = new Set<string>();
        let cursor: string | undefined;
        let pageCount = 0;
        let stopReason: string | null = null;

        do {
          if (pageCount >= MAX_CERT_PAGES) {
            stopReason = `Certificate pagination stopped after reaching the ${MAX_CERT_PAGES}-page safety limit.`;
            break;
          }
          const page = await apiClient.listCertificates({ limit: 200, cursor, signal });
          if (signal?.aborted) return;
          collected.push(...page.items);
          pageCount += 1;
          const next = page.nextCursor || undefined;
          if (next) {
            if (seenCursors.has(next)) {
              stopReason = 'Certificate pagination stopped after detecting a repeating cursor.';
              break;
            }
            seenCursors.add(next);
          }
          cursor = next;
        } while (cursor);

        setCerts(collected);
        setPaginationWarning(stopReason);
        hasLoadedRef.current = true;
        setLastLoadedAt(new Date().toISOString());
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof ApiProblemError) {
          setError(err.problem);
        } else {
          setError(err instanceof Error ? err.message : 'Failed to load certificates.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiClient],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadCertificates(controller.signal);
    return () => controller.abort();
  }, [loadCertificates]);

  const nowMs = Date.now();
  const assessed = certs.map((cert) => ({
    cert,
    expiry: assessCertificateExpiry(cert.notAfter, nowMs),
  }));

  const expiredList = assessed.filter((x) => x.expiry.tier === 'expired');
  const criticalList = assessed.filter((x) => x.expiry.tier === 'critical-7d');
  const warning14List = assessed.filter((x) => x.expiry.tier === 'warning-14d');
  const warning30List = assessed.filter((x) => x.expiry.tier === 'warning-30d');
  const hasAnyAlert =
    expiredList.length > 0 ||
    criticalList.length > 0 ||
    warning14List.length > 0 ||
    warning30List.length > 0;

  return (
    <div className="settings-panel">
      <div className="settings-toolbar">
        <div>
          <strong>Certificate Metadata Inventory (SEC-12 / SEC-03)</strong>
          <div className="settings-hint">
            Metadata only — private keys remain in Windows certificate stores and are never
            exported.
          </div>
        </div>
        <button
          type="button"
          className="settings-btn"
          onClick={() => void loadCertificates()}
          disabled={loading}
        >
          Refresh Certificates
        </button>
      </div>

      {error && hasLoadedRef.current && (
        <div className="settings-banner settings-banner-warn" role="status">
          [STALE] Unable to refresh certificates (
          {typeof error === 'string'
            ? error
            : `${error.code}: ${error.detail} (Correlation ID: ${error.correlationId})`}
          ). Showing snapshot from {lastLoadedAt ?? 'earlier'}.
        </div>
      )}

      {error && !hasLoadedRef.current && (
        <div className="settings-banner settings-banner-error" role="alert">
          <strong>Unable to load certificates:</strong>{' '}
          {typeof error === 'string'
            ? error
            : `${error.code}: ${error.detail} (Correlation ID: ${error.correlationId})`}
          <div>
            <button type="button" className="settings-btn" onClick={() => void loadCertificates()}>
              Retry
            </button>
          </div>
        </div>
      )}

      {paginationWarning && (
        <div
          className="settings-banner settings-banner-warn"
          role="status"
          data-testid="cert-pagination-warning"
        >
          <strong>[PAGINATION GUARD]</strong> {paginationWarning}
        </div>
      )}

      {hasAnyAlert && (
        <div
          className={`settings-banner ${
            expiredList.length > 0 || criticalList.length > 0
              ? 'settings-banner-error'
              : 'settings-banner-warn'
          }`}
          role="alert"
          data-testid="cert-expiry-banner"
        >
          <strong>[CERTIFICATE EXPIRY ALERT]</strong>{' '}
          {expiredList.length > 0 && `${expiredList.length} expired. `}
          {criticalList.length > 0 && `${criticalList.length} critical (<=7 days). `}
          {warning14List.length > 0 && `${warning14List.length} warning (<=14 days). `}
          {warning30List.length > 0 && `${warning30List.length} warning (<=30 days). `}
          Rotate affected certificates out of band via organizational PKI without dropping
          unaffected sessions.
        </div>
      )}

      {loading && !hasLoadedRef.current ? (
        <div className="settings-skeleton" role="status" aria-label="Loading certificates" />
      ) : assessed.length === 0 && !error ? (
        <div className="settings-banner" role="status">
          No eligible or configured certificates returned in inventory.
        </div>
      ) : (
        <div className="settings-cert-list">
          {assessed.map(({ cert, expiry }) => (
            <article
              key={`${cert.store}-${cert.fingerprintSha256}`}
              className="settings-cert-card"
              data-testid={`cert-card-${cert.fingerprintSha256}`}
            >
              <div className="settings-cert-head">
                <strong>{cert.subject || '(No Subject)'}</strong>
                <div className="settings-cert-badges">
                  <span className={`settings-badge settings-badge-${expiry.severity}`}>
                    <span aria-hidden="true">{expiry.icon}</span>
                    <span>{expiry.label}</span>
                  </span>
                  {cert.configured && (
                    <span className="settings-badge settings-badge-p1">Configured</span>
                  )}
                  <span className="settings-badge">
                    {cert.eligible ? 'Eligible' : 'Not Eligible'}
                  </span>
                  <span className="settings-badge">
                    {cert.hasAccessibleKey ? 'Key Accessible' : 'No Accessible Key'}
                  </span>
                </div>
              </div>

              <div className="settings-cert-meta">
                <div>
                  <strong>Thumbprint (SHA-256):</strong>{' '}
                  <div className="settings-mono">{cert.fingerprintSha256}</div>
                </div>
                <div>
                  <strong>Store:</strong> {cert.store}
                </div>
                <div>
                  <strong>Valid From:</strong> {cert.notBefore}
                </div>
                <div>
                  <strong>Expires (NotAfter):</strong> {cert.notAfter}
                </div>
                <div>
                  <strong>EKU:</strong>{' '}
                  {cert.eku && cert.eku.length > 0 ? cert.eku.join(', ') : 'None'}
                </div>
                <div>
                  <strong>SAN:</strong>{' '}
                  {cert.san && cert.san.length > 0 ? cert.san.join(', ') : 'None'}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
