import { useCallback, useEffect, useRef, useState } from 'react';

export const POLL_INTERVAL_ACTIVE_MS = 3_000;
export const POLL_INTERVAL_HIDDEN_MS = 10_000;
export const POLL_INTERVAL_ERROR_MS = 30_000;

export interface UseAdaptivePollingOptions<T> {
  fetcher: (signal: AbortSignal) => Promise<T>;
  enabled?: boolean;
  activeIntervalMs?: number;
  hiddenIntervalMs?: number;
  errorIntervalMs?: number;
  immediate?: boolean;
  resetKey?: string | number;
}

export interface UseAdaptivePollingResult<T> {
  data: T | null;
  error: unknown;
  loading: boolean;
  isStale: boolean;
  isOffline: boolean;
  lastUpdatedAt: Date | null;
  consecutiveErrors: number;
  currentIntervalMs: number;
  refresh: () => Promise<void>;
}

function isHiddenTab(): boolean {
  return typeof document !== 'undefined' && document.visibilityState === 'hidden';
}

function isLikelyOfflineError(error: unknown): boolean {
  if (error instanceof TypeError) {
    return true;
  }
  if (typeof error === 'object' && error !== null && 'httpStatus' in error) {
    const status = (error as { httpStatus?: unknown }).httpStatus;
    return typeof status === 'number' && status >= 502;
  }
  return false;
}

/**
 * Adaptive polling hook:
 * - 3s when document is visible and healthy
 * - 10s when document is hidden/backgrounded
 * - 30s error backoff after failed polls
 * Aborts in-flight requests on unmount and avoids overlapping simultaneous fetches.
 */
export function useAdaptivePolling<T>({
  fetcher,
  enabled = true,
  activeIntervalMs = POLL_INTERVAL_ACTIVE_MS,
  hiddenIntervalMs = POLL_INTERVAL_HIDDEN_MS,
  errorIntervalMs = POLL_INTERVAL_ERROR_MS,
  immediate = true,
  resetKey,
}: UseAdaptivePollingOptions<T>): UseAdaptivePollingResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(enabled && immediate);
  const [isStale, setIsStale] = useState<boolean>(false);
  const [isOffline, setIsOffline] = useState<boolean>(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [consecutiveErrors, setConsecutiveErrors] = useState<number>(0);

  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const mountedRef = useRef(true);
  const inFlightRef = useRef<AbortController | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hasErrorRef = useRef(false);

  const computeInterval = useCallback(
    (hasError: boolean): number => {
      if (hasError) {
        return errorIntervalMs;
      }
      return isHiddenTab() ? hiddenIntervalMs : activeIntervalMs;
    },
    [activeIntervalMs, hiddenIntervalMs, errorIntervalMs],
  );

  const [currentIntervalMs, setCurrentIntervalMs] = useState<number>(() =>
    computeInterval(false),
  );

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const scheduleNext = useCallback(
    (hasError: boolean, runFn: () => Promise<void>) => {
      clearTimer();
      if (!mountedRef.current || !enabled) {
        return;
      }
      const delay = computeInterval(hasError);
      setCurrentIntervalMs(delay);
      timerRef.current = setTimeout(() => {
        void runFn();
      }, delay);
    },
    [clearTimer, computeInterval, enabled],
  );

  const runFetch = useCallback(async () => {
    if (!mountedRef.current || !enabled) {
      return;
    }
    if (inFlightRef.current) {
      return;
    }

    clearTimer();
    const controller = new AbortController();
    inFlightRef.current = controller;

    try {
      const result = await fetcherRef.current(controller.signal);
      if (!mountedRef.current || controller.signal.aborted) {
        return;
      }
      hasErrorRef.current = false;
      setData(result);
      setError(null);
      setLoading(false);
      setIsStale(false);
      setIsOffline(false);
      setConsecutiveErrors(0);
      setLastUpdatedAt(new Date());
      scheduleNext(false, runFetch);
    } catch (err) {
      if (!mountedRef.current || controller.signal.aborted) {
        return;
      }
      hasErrorRef.current = true;
      setError(err);
      setLoading(false);
      setIsStale(true);
      setIsOffline(isLikelyOfflineError(err));
      setConsecutiveErrors((prev) => prev + 1);
      scheduleNext(true, runFetch);
    } finally {
      if (inFlightRef.current === controller) {
        inFlightRef.current = null;
      }
    }
  }, [clearTimer, enabled, scheduleNext]);

  useEffect(() => {
    mountedRef.current = true;
    if (!enabled) {
      clearTimer();
      inFlightRef.current?.abort();
      inFlightRef.current = null;
      setLoading(false);
      return () => {
        mountedRef.current = false;
      };
    }

    if (immediate) {
      void runFetch();
    } else {
      scheduleNext(hasErrorRef.current, runFetch);
    }

    return () => {
      mountedRef.current = false;
      clearTimer();
      inFlightRef.current?.abort();
      inFlightRef.current = null;
    };
  }, [enabled, immediate, resetKey, runFetch, scheduleNext, clearTimer]);

  useEffect(() => {
    if (!enabled || typeof document === 'undefined') {
      return undefined;
    }
    const handleVisibilityChange = () => {
      if (!mountedRef.current || inFlightRef.current) {
        return;
      }
      scheduleNext(hasErrorRef.current, runFetch);
    };
    const handleOnline = () => {
      if (mountedRef.current && !inFlightRef.current) {
        void runFetch();
      }
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('online', handleOnline);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('online', handleOnline);
    };
  }, [enabled, runFetch, scheduleNext]);

  return {
    data,
    error,
    loading,
    isStale,
    isOffline,
    lastUpdatedAt,
    consecutiveErrors,
    currentIntervalMs,
    refresh: runFetch,
  };
}
