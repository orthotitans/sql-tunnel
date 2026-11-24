import { useEffect, useRef, useState } from 'react';

export interface ProtectedConfirmModalProps {
  open: boolean;
  actionLabel: string;
  targetId: string;
  isProtected: boolean;
  isProduction: boolean;
  activeSessions: number;
  submitting: boolean;
  errorMessage?: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ProtectedConfirmModal({
  open,
  actionLabel,
  targetId,
  isProtected,
  isProduction,
  activeSessions,
  submitting,
  errorMessage,
  onConfirm,
  onCancel,
}: ProtectedConfirmModalProps) {
  const [typedId, setTypedId] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);
  const cancelRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const requiresTypedId = isProtected || isProduction;
  const canConfirm = !submitting && (!requiresTypedId || typedId.trim() === targetId);

  useEffect(() => {
    if (!open) {
      return;
    }
    setTypedId('');
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusTimer = window.setTimeout(() => {
      if (requiresTypedId && inputRef.current) {
        inputRef.current.focus();
      } else {
        cancelRef.current?.focus();
      }
    }, 0);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !submitting) {
        event.preventDefault();
        onCancel();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener('keydown', handleKeyDown);
      previousFocusRef.current?.focus();
    };
  }, [open, requiresTypedId, submitting, onCancel]);

  if (!open) {
    return null;
  }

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
        aria-labelledby="protected-confirm-title"
        aria-describedby="protected-confirm-desc"
      >
        <div className="st-modal-header">
          <h2 id="protected-confirm-title" className="st-modal-title">
            {isProtected ? 'Protected Route Confirmation' : isProduction ? 'Production Change Confirmation' : 'Confirm Action'}
          </h2>
          <button
            type="button"
            className="st-btn st-btn-sm"
            onClick={onCancel}
            disabled={submitting}
            aria-label="Close confirmation dialog"
          >
            Close
          </button>
        </div>

        <p id="protected-confirm-desc">
          You are about to <strong>{actionLabel}</strong>{' '}
          <code className="st-code">{targetId}</code>.
        </p>

        {activeSessions > 0 && (
          <div className="st-banner st-banner-warning" role="status">
            <span>
              <strong>Active sessions affected: {activeSessions}.</strong> Disabling or deleting this item immediately
              terminates affected active sessions upon commit.
            </span>
          </div>
        )}

        {requiresTypedId && (
          <div className="st-banner st-banner-danger">
            <span>
              This {isProtected ? 'protected' : 'production'} resource requires explicit confirmation. Type{' '}
              <code className="st-code">{targetId}</code> below to proceed.
            </span>
          </div>
        )}

        {errorMessage && (
          <div className="st-banner st-banner-danger" role="alert">
            <span>{errorMessage}</span>
          </div>
        )}

        {requiresTypedId && (
          <div className="st-field">
            <label htmlFor="protected-route-id-input" className="st-label">
              Type route ID (<code className="st-code">{targetId}</code>) to confirm
            </label>
            <input
              ref={inputRef}
              id="protected-route-id-input"
              type="text"
              className="st-input"
              value={typedId}
              onChange={(e) => setTypedId(e.target.value)}
              placeholder={targetId}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        )}

        <div className="st-modal-footer">
          <button
            ref={cancelRef}
            type="button"
            className="st-btn"
            onClick={onCancel}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className="st-btn st-btn-danger"
            disabled={!canConfirm}
            onClick={onConfirm}
          >
            {submitting ? 'Applying...' : `Confirm ${actionLabel}`}
          </button>
        </div>
      </div>
    </div>
  );
}
