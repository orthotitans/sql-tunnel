import { useEffect, useRef, useState } from 'react';
import type { RouteSummary } from '../../api/generated';

export interface DrainRouteModalProps {
  route: RouteSummary | null;
  submitting: boolean;
  errorMessage?: string | null;
  onConfirm: (routeId: string, seconds: number) => void;
  onCancel: () => void;
}

export function DrainRouteModal({
  route,
  submitting,
  errorMessage,
  onConfirm,
  onCancel,
}: DrainRouteModalProps) {
  const [secondsText, setSecondsText] = useState('60');
  const [validationError, setValidationError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!route) {
      return;
    }
    setSecondsText('60');
    setValidationError(null);
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const timer = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 0);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) {
        e.preventDefault();
        onCancel();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', onKey);
      previousFocusRef.current?.focus();
    };
  }, [route, submitting, onCancel]);

  if (!route) {
    return null;
  }

  const parsedSeconds = Number(secondsText);
  const isValid = Number.isInteger(parsedSeconds) && parsedSeconds >= 1 && parsedSeconds <= 3600;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isValid) {
      setValidationError('Drain window must be an integer between 1 and 3600 seconds.');
      return;
    }
    setValidationError(null);
    onConfirm(route.id, parsedSeconds);
  };

  return (
    <div
      className="st-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onCancel();
        }
      }}
    >
      <div
        className="st-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="drain-modal-title"
        aria-describedby="drain-modal-desc"
      >
        <div className="st-modal-header">
          <h2 id="drain-modal-title" className="st-modal-title">
            Drain Route: {route.label}
          </h2>
          <button
            type="button"
            className="st-btn st-btn-sm"
            onClick={onCancel}
            disabled={submitting}
          >
            Close
          </button>
        </div>

        <p id="drain-modal-desc">
          Starting a maintenance drain on <code className="st-code">{route.id}</code> blocks new session admissions
          immediately while allowing existing active sessions ({route.activeSessions}) to complete until the deadline.
          Service restart clears maintenance drain state.
        </p>

        {errorMessage && (
          <div className="st-banner st-banner-danger" role="alert">
            <span>{errorMessage}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="st-field">
            <label htmlFor="drain-seconds-input" className="st-label">
              Drain deadline (seconds, 1–3600)
            </label>
            <input
              ref={inputRef}
              id="drain-seconds-input"
              type="number"
              min={1}
              max={3600}
              step={1}
              className="st-input"
              value={secondsText}
              onChange={(e) => {
                setSecondsText(e.target.value);
                setValidationError(null);
              }}
            />
            {validationError && <span className="st-field-error">{validationError}</span>}
          </div>

          <div className="st-modal-footer">
            <button type="button" className="st-btn" onClick={onCancel} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="st-btn st-btn-primary" disabled={submitting || !isValid}>
              {submitting ? 'Starting Drain...' : 'Start Maintenance Drain'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
