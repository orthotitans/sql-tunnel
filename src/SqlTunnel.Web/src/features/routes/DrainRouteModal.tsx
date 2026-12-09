import { useEffect, useRef, useState } from 'react';
import type { RouteSummary } from '../../api/generated';
import { useFocusTrap } from '../../shared/useFocusTrap';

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
  const [touched, setTouched] = useState(false);
  const [submitAttempted, setSubmitAttempted] = useState(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const routeId = route?.id ?? null;

  useEffect(() => {
    if (routeId === null) {
      return;
    }
    setSecondsText('60');
    setTouched(false);
    setSubmitAttempted(false);
  }, [routeId]);

  useFocusTrap({
    open: route !== null,
    containerRef: dialogRef,
    initialFocusRef: inputRef,
    onEscape: onCancel,
    canEscape: !submitting,
  });

  if (!route) {
    return null;
  }

  const parsedSeconds = Number(secondsText);
  const isValid =
    secondsText.trim() !== '' &&
    Number.isInteger(parsedSeconds) &&
    parsedSeconds >= 1 &&
    parsedSeconds <= 3600;
  const validationError =
    !isValid && (touched || submitAttempted)
      ? 'Drain window must be an integer between 1 and 3600 seconds.'
      : null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitAttempted(true);
    if (!isValid) {
      return;
    }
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
        ref={dialogRef}
        className="st-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="drain-modal-title"
        aria-describedby="drain-modal-desc"
        tabIndex={-1}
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

        <form onSubmit={handleSubmit} noValidate>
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
              aria-invalid={Boolean(validationError)}
              aria-describedby={validationError ? 'drain-seconds-error' : undefined}
              onChange={(e) => {
                setSecondsText(e.target.value);
                setTouched(true);
              }}
              onBlur={() => setTouched(true)}
            />
            {validationError && (
              <span id="drain-seconds-error" className="st-field-error">
                {validationError}
              </span>
            )}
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
