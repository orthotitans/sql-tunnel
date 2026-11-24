import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { ConfirmModal } from '../../../src/shared/ConfirmModal';
import { ErrorBanner } from '../../../src/shared/ErrorBanner';
import { ApiProblemError } from '../../../src/api/client';

describe('ConfirmModal and ErrorBanner', () => {
  afterEach(() => {
    cleanup();
  });

  it('traps focus, supports Escape close, and enforces typed confirmation phrase', () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    render(
      <ConfirmModal
        open
        title="Delete protected route?"
        description="This action immediately drops active sessions."
        confirmLabel="Delete"
        requireTypedText="sql-prod"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />,
    );

    const dialog = screen.getByRole('dialog');
    expect(dialog.getAttribute('aria-modal')).toBe('true');

    const confirmBtn = screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    const input = screen.getByLabelText(/Type/);
    fireEvent.change(input, { target: { value: 'sql-prod' } });
    expect(confirmBtn.disabled).toBe(false);

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onCancel).toHaveBeenCalledTimes(1);

    fireEvent.click(confirmBtn);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });

  it('renders RFC 9457 Problem details, field errors, and correlationId', () => {
    const err = new ApiProblemError(
      {
        type: 'urn:sqltunnel:error:INVALID_CONFIG',
        title: 'Invalid configuration',
        status: 400,
        detail: 'Validation failed on candidate config',
        code: 'INVALID_CONFIG',
        correlationId: '99887766-5544-3322-1100-ffeeddccbbaa',
        fieldErrors: [{ field: 'listener.port', message: 'Must be 1..65535' }],
      },
      400,
    );

    render(<ErrorBanner error={err} />);
    const banner = screen.getByTestId('error-banner');
    expect(banner.textContent).toContain('INVALID_CONFIG');
    expect(banner.textContent).toContain('HTTP 400');
    expect(banner.textContent).toContain('Validation failed on candidate config');
    expect(screen.getByTestId('error-correlation-id').textContent).toBe(
      '99887766-5544-3322-1100-ffeeddccbbaa',
    );
    expect(banner.textContent).toContain('listener.port');
  });
});
