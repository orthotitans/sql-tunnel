import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';
import {
  POLL_INTERVAL_ACTIVE_MS,
  POLL_INTERVAL_ERROR_MS,
  POLL_INTERVAL_HIDDEN_MS,
  useAdaptivePolling,
} from '../../../src/shared/useAdaptivePolling';

function PollingHarness({ fetcher }: { fetcher: (signal: AbortSignal) => Promise<string> }) {
  const result = useAdaptivePolling<string>({ fetcher });
  return (
    <div>
      <span data-testid="data">{result.data ?? 'none'}</span>
      <span data-testid="stale">{String(result.isStale)}</span>
      <span data-testid="interval">{result.currentIntervalMs}</span>
      <span data-testid="errors">{result.consecutiveErrors}</span>
    </div>
  );
}

describe('useAdaptivePolling', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
  });

  it('uses 3s active interval, 10s hidden interval, and 30s error backoff', async () => {
    vi.useFakeTimers();

    const fetcher = vi
      .fn<(signal: AbortSignal) => Promise<string>>()
      .mockResolvedValueOnce('snap-1')
      .mockResolvedValueOnce('snap-2')
      .mockResolvedValueOnce('snap-3')
      .mockRejectedValueOnce(new TypeError('network down'))
      .mockResolvedValueOnce('snap-4');

    render(<PollingHarness fetcher={fetcher} />);

    await act(async () => {
      await Promise.resolve();
    });
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('data').textContent).toBe('snap-1');
    expect(Number(screen.getByTestId('interval').textContent)).toBe(POLL_INTERVAL_ACTIVE_MS);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('data').textContent).toBe('snap-2');

    // Switch tab to hidden -> 10s interval
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(Number(screen.getByTestId('interval').textContent)).toBe(POLL_INTERVAL_HIDDEN_MS);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(fetcher).toHaveBeenCalledTimes(2);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(7_000);
    });
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(screen.getByTestId('data').textContent).toBe('snap-3');

    // Return visible, next poll fails -> 30s backoff and stale snapshot retained
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(fetcher).toHaveBeenCalledTimes(4);
    expect(screen.getByTestId('data').textContent).toBe('snap-3');
    expect(screen.getByTestId('stale').textContent).toBe('true');
    expect(screen.getByTestId('errors').textContent).toBe('1');
    expect(Number(screen.getByTestId('interval').textContent)).toBe(POLL_INTERVAL_ERROR_MS);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(29_999);
    });
    expect(fetcher).toHaveBeenCalledTimes(4);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(fetcher).toHaveBeenCalledTimes(5);
    expect(screen.getByTestId('data').textContent).toBe('snap-4');
    expect(screen.getByTestId('stale').textContent).toBe('false');
    expect(Number(screen.getByTestId('interval').textContent)).toBe(POLL_INTERVAL_ACTIVE_MS);
  });

  it('aborts in-flight poll on unmount', async () => {
    let capturedSignal: AbortSignal | null = null;
    const fetcher = vi.fn(
      (signal: AbortSignal) =>
        new Promise<string>((_resolve) => {
          capturedSignal = signal;
        }),
    );

    const { unmount } = render(<PollingHarness fetcher={fetcher} />);
    expect(capturedSignal).not.toBeNull();
    expect(capturedSignal!.aborted).toBe(false);

    unmount();
    expect(capturedSignal!.aborted).toBe(true);
  });
});
