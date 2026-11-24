import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useFocusTrap } from './useFocusTrap';

export interface ConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'default' | 'danger';
  requireTypedText?: string;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ReactNode;
}

/**
 * Accessible confirmation modal with focus trap, Escape dismissal, and focus restoration.
 */
export function ConfirmModal({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'default',
  requireTypedText,
  busy = false,
  onConfirm,
  onCancel,
  children,
}: ConfirmModalProps) {
  const titleId = useId();
  const descId = useId();
  const typedInputId = useId();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const [typedValue, setTypedValue] = useState('');

  useEffect(() => {
    if (!open) {
      setTypedValue('');
    }
  }, [open]);

  useFocusTrap({
    open,
    containerRef: dialogRef,
    onEscape: onCancel,
    canEscape: !busy,
  });

  if (!open) {
    return null;
  }

  const typedMismatch =
    requireTypedText !== undefined && typedValue.trim() !== requireTypedText;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onCancel();
        }
      }}
    >
      <div
        ref={dialogRef}
        className="modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        tabIndex={-1}
      >
        <h2 id={titleId} className="panel__title">
          {title}
        </h2>
        <p id={descId}>{description}</p>

        {children}

        {requireTypedText !== undefined && (
          <div className="field">
            <label htmlFor={typedInputId} className="field__label">
              Type <span className="mono">{requireTypedText}</span> to confirm
            </label>
            <input
              id={typedInputId}
              type="text"
              className="input"
              value={typedValue}
              onChange={(e) => setTypedValue(e.target.value)}
              disabled={busy}
              autoComplete="off"
            />
          </div>
        )}

        <div className="modal-dialog__actions">
          <button
            type="button"
            className="btn"
            onClick={onCancel}
            disabled={busy}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className={`btn ${variant === 'danger' ? 'btn--danger' : 'btn--primary'}`}
            onClick={onConfirm}
            disabled={busy || typedMismatch}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
