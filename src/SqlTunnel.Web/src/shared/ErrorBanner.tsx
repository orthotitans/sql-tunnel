import { ApiProblemError } from '../api/client';
import type { Problem } from '../api/generated';
import { StatusBadge } from './StatusBadge';

export interface ErrorBannerProps {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  onDismiss?: () => void;
  className?: string;
  testId?: string;
}

function isProblemLike(value: unknown): value is Problem {
  return (
    typeof value === 'object' &&
    value !== null &&
    'code' in value &&
    'detail' in value &&
    'correlationId' in value
  );
}

export function extractProblem(error: unknown): {
  title: string;
  detail: string;
  code: string | null;
  status: number | null;
  correlationId: string | null;
  fieldErrors: readonly { field: string; message: string }[];
} {
  if (error instanceof ApiProblemError) {
    return {
      title: error.problem.title || 'Request failed',
      detail: error.problem.detail || error.message,
      code: error.problem.code,
      status: error.httpStatus ?? error.problem.status,
      correlationId: error.problem.correlationId,
      fieldErrors: error.problem.fieldErrors ?? [],
    };
  }
  if (isProblemLike(error)) {
    return {
      title: error.title || 'Request failed',
      detail: error.detail,
      code: error.code,
      status: error.status ?? null,
      correlationId: error.correlationId,
      fieldErrors: error.fieldErrors ?? [],
    };
  }
  if (error instanceof Error) {
    return {
      title: 'Connection or request error',
      detail: error.message || 'An unexpected error occurred.',
      code: null,
      status: null,
      correlationId: null,
      fieldErrors: [],
    };
  }
  if (typeof error === 'string') {
    return {
      title: 'Error',
      detail: error,
      code: null,
      status: null,
      correlationId: null,
      fieldErrors: [],
    };
  }
  return {
    title: 'Error',
    detail: 'An unexpected error occurred.',
    code: null,
    status: null,
    correlationId: null,
    fieldErrors: [],
  };
}

/**
 * Displays RFC 9457 Problem details including error code, HTTP status, field errors,
 * and correlationId with accessible alert semantics.
 */
export function ErrorBanner({
  error,
  title,
  onRetry,
  onDismiss,
  className = '',
  testId = 'error-banner',
}: ErrorBannerProps) {
  if (!error) {
    return null;
  }

  const parsed = extractProblem(error);
  const heading = title ?? parsed.title;

  return (
    <div
      className={`banner banner--danger ${className}`.trim()}
      role="alert"
      aria-live="assertive"
      data-testid={testId}
    >
      <div className="banner__content">
        <div className="banner__title-row">
          <StatusBadge variant="danger" label={parsed.code ?? 'ERROR'} />
          <span>{heading}</span>
          {parsed.status !== null && (
            <span className="mono" style={{ fontSize: 'var(--text-xs)' }}>
              HTTP {parsed.status}
            </span>
          )}
        </div>
        <p>{parsed.detail}</p>
        {parsed.correlationId && (
          <p className="mono" style={{ fontSize: 'var(--text-xs)' }}>
            Correlation ID: <span data-testid="error-correlation-id">{parsed.correlationId}</span>
          </p>
        )}
        {parsed.fieldErrors.length > 0 && (
          <ul style={{ margin: '0.25rem 0 0 1.25rem', padding: 0, fontSize: 'var(--text-xs)' }}>
            {parsed.fieldErrors.map((fe, idx) => (
              <li key={`${fe.field}-${idx}`}>
                <span className="mono">{fe.field}</span>: {fe.message}
              </li>
            ))}
          </ul>
        )}
      </div>

      {(onRetry || onDismiss) && (
        <div className="banner__actions">
          {onRetry && (
            <button type="button" className="btn btn--sm" onClick={onRetry}>
              Retry
            </button>
          )}
          {onDismiss && (
            <button type="button" className="btn btn--sm btn--ghost" onClick={onDismiss}>
              Dismiss
            </button>
          )}
        </div>
      )}
    </div>
  );
}
