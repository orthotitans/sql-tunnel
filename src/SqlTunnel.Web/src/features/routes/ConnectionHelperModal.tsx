import { useEffect, useRef, useState } from 'react';
import type { RouteSummary } from '../../api/generated';
import type { ClientMappingConfig } from './types';
import { buildConnectionStrings, resolveEndpointParts } from './connectionStrings';

export interface ConnectionHelperModalProps {
  route: RouteSummary | null;
  mapping?: ClientMappingConfig | null;
  marsQualified: boolean;
  onClose: () => void;
}

export function ConnectionHelperModal({
  route,
  mapping,
  marsQualified,
  onClose,
}: ConnectionHelperModalProps) {
  const [database, setDatabase] = useState('YourDatabase');
  const [includeMars, setIncludeMars] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!route) {
      return;
    }
    setCopiedKey(null);
    setCopyError(null);
    setIncludeMars(false);
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const timer = window.setTimeout(() => closeBtnRef.current?.focus(), 0);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', onKey);
      previousFocusRef.current?.focus();
    };
  }, [route, onClose]);

  if (!route) {
    return null;
  }

  const parts = resolveEndpointParts(route, mapping);

  const handleCopy = async (key: string, text: string) => {
    setCopyError(null);
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
      } else {
        setCopyError('Clipboard API is unavailable in this browser context. Select and copy the text manually.');
      }
    } catch {
      setCopyError('Failed to copy to clipboard. Please copy the text manually.');
    }
  };

  const bundle = parts
    ? buildConnectionStrings(parts, {
        sqlExpectedServerName: mapping?.sqlExpectedServerName ?? route.sqlExpectedServerName ?? null,
        sqlServerSpn: mapping?.sqlServerSpn ?? null,
        database,
        includeMars: marsQualified && includeMars,
      })
    : null;

  return (
    <div
      className="st-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="st-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="conn-helper-title"
      >
        <div className="st-modal-header">
          <h2 id="conn-helper-title" className="st-modal-title">
            Connection Strings &amp; SSMS Helper: {route.label}
          </h2>
          <button ref={closeBtnRef} type="button" className="st-btn st-btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="st-banner st-banner-warning" role="note">
          <span>
            <strong>TLS Hostname Verification:</strong> Generated strings enforce{' '}
            <code className="st-code">Encrypt=True</code> and{' '}
            <code className="st-code">TrustServerCertificate=False</code>. Never set{' '}
            <code className="st-code">TrustServerCertificate=True</code> or embed passwords in tunnel configuration.
            {bundle?.sqlExpectedServerName
              ? ` Certificate identity is validated against HostNameInCertificate=${bundle.sqlExpectedServerName}.`
              : ' Set sqlExpectedServerName on the mapping if the SQL Server certificate CN/SAN differs from loopback.'}
          </span>
        </div>

        {copyError && (
          <div className="st-banner st-banner-danger" role="alert">
            <span>{copyError}</span>
          </div>
        )}

        {!bundle ? (
          <div className="st-banner st-banner-danger">
            <span>No local loopback endpoint is configured for this mapping yet.</span>
          </div>
        ) : (
          <>
            <div className="st-form-grid">
              <div className="st-field">
                <label htmlFor="conn-database-input" className="st-label">
                  Database name
                </label>
                <input
                  id="conn-database-input"
                  type="text"
                  className="st-input"
                  value={database}
                  onChange={(e) => setDatabase(e.target.value)}
                />
              </div>

              {marsQualified && (
                <div className="st-field" style={{ justifyContent: 'flex-end' }}>
                  <label className="st-checkbox-row">
                    <input
                      type="checkbox"
                      checked={includeMars}
                      onChange={(e) => setIncludeMars(e.target.checked)}
                    />
                    <span>Enable MARS (MultipleActiveResultSets=True)</span>
                  </label>
                </div>
              )}
            </div>

            {([
              { key: 'ssms-addr', label: 'SSMS Server Address', value: bundle.ssmsAddress },
              { key: 'ado', label: 'ADO.NET (Microsoft.Data.SqlClient)', value: bundle.adoNet },
              { key: 'odbc', label: 'ODBC (Driver 18 for SQL Server)', value: bundle.odbc },
              { key: 'jdbc', label: 'JDBC (mssql-jdbc)', value: bundle.jdbc },
              { key: 'ssms-cmd', label: 'SSMS Launch Helper Command (no passwords)', value: bundle.ssmsCommand },
            ] as const).map((entry) => (
              <div key={entry.key} className="st-conn-box">
                <div className="st-conn-box-header">
                  <span className="st-label">{entry.label}</span>
                  <button
                    type="button"
                    className="st-btn st-btn-sm"
                    onClick={() => void handleCopy(entry.key, entry.value)}
                    aria-label={`Copy ${entry.label}`}
                  >
                    {copiedKey === entry.key ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="st-conn-pre" data-testid={`conn-value-${entry.key}`}>
                  {entry.value}
                </pre>
              </div>
            ))}

            <p className="st-routes-subtitle">
              <strong>SSMS Launch Guidance:</strong> Run <code className="st-code">{bundle.ssmsCommand}</code> or open
              SSMS and enter <code className="st-code">{bundle.ssmsAddress}</code>. Under Options &rarr; Connection
              Properties, keep <strong>Encrypt connection</strong> enabled, leave{' '}
              <strong>Trust server certificate</strong> unchecked
              {bundle.sqlExpectedServerName
                ? `, and set Host name in certificate to ${bundle.sqlExpectedServerName}`
                : ''}
              . Never pass plaintext passwords on the command line.
            </p>
          </>
        )}

        <div className="st-modal-footer">
          <button type="button" className="st-btn st-btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
