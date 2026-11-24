import { useEffect, useRef } from 'react';
import type { Session } from '../../api/generated';

export interface TerminateSessionModalProps {
  session: Session | null;
  submitting: boolean;
  errorMessage?: string | null;
  onConfirm: (sessionId: string) => void;
  onCancel: () => void;
}

export function TerminateSessionModal({
  session,
  submitting,
  errorMessage,
  onConfirm,
  onCancel,
}: TerminateSessionModalProps) {
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const confirmBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!session) {
      return;
    }
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const timer = window.setTimeout(() => {
      cancelBtnRef.current?.focus();
    }, 0);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !submitting) {
        event.preventDefault();
        onCancel();
      } else if (event.key === 'Tab') {
        const focusables = [cancelBtnRef.current, confirmBtnRef.current].filter(
          (el): el is HTMLButtonElement => Boolean(el && !el.disabled),
        );
        if (focusables.length === 2) {
          if (event.shiftKey && document.activeElement === focusables[0]) {
            event.preventDefault();
            focusables[1]?.focus();
          } else if (!event.shiftKey && document.activeElement === focusables[1]) {
            event.preventDefault();
            focusables[0]?.focus();
          }
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', handleKeyDown);
      previousFocusRef.current?.focus();
    };
  }, [session, submitting, onCancel]);

  if (!session) {
    return null;
  }

  return (
    <div
      className="st-ss-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onCancel();
        }
      }}
    >
      <div
        className="st-ss-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="terminate-session-title"
        aria-describedby="terminate-session-desc"
      >
        <div className="st-ss-modal-header">
          <h2 id="terminate-session-title" className="st-ss-modal-title">
            Terminate Session
          </h2>
          <button
            type="button"
            className="st-ss-btn st-ss-btn-sm"
            onClick={onCancel}
            disabled={submitting}
            aria-label="Close terminate dialog"
          >
            Close
          </button>
        </div>

        <p id="terminate-session-desc">
          Terminating session <code className="st-ss-code">{session.id}</code> on route{' '}
          <code className="st-ss-code">{session.routeId}</code> closes it immediately and records an audit event.
          Other active sessions remain unaffected.
        </p>

        <div style={{ fontSize: '0.85rem' }}>
          <div>
            <strong>Identity:</strong> {session.identityId ?? 'Local workstation'}
          </div>
          <div>
            <strong>Correlation ID:</strong> <code className="st-ss-code">{session.correlationId}</code>
          </div>
        </div>

        {errorMessage && (
          <div className="st-ss-banner st-ss-banner-danger" role="alert">
            <span>{errorMessage}</span>
          </div>
        )}

        <div className="st-ss-modal-footer">
          <button
            ref={cancelBtnRef}
            type="button"
            className="st-ss-btn"
            onClick={onCancel}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            ref={confirmBtnRef}
            type="button"
            className="st-ss-btn st-ss-btn-danger"
            onClick={() => onConfirm(session.id)}
            disabled={submitting}
          >
            {submitting ? 'Terminating...' : 'Confirm Terminate'}
          </button>
        </div>
      </div>
    </div>
  );
}
