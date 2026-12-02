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
  /**
   * When true, pauses scheduled background polls while `document.visibilityState === 'hidden'`
   * and resumes cleanly when the tab becomes visible again.
   */
  pauseWhenHidden?: boolean;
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
  pauseWhenHidden = false,
}: UseAdaptivePollingOptions<T>): UseAdaptivePollingResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(
    enabled && immediate && !(pauseWhenHidden && isHiddenTab()),
  );
  const [isStale, setIsStale] = useState<boolean>(false);
  const [isOffline, setIsOffline] = useState<boolean>(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [consecutiveErrors, setConsecutiveErrors] = useState<number>(0);

  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const mountedRef = useRef(true);
  const inFlightRef = useRef<AbortController | null>(null);
  const inFlightPromiseRef = useRef<Promise<void> | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hasErrorRef = useRef(false);
  const lastFetchAtRef = useRef<number | null>(null);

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
    (hasError: boolean, runFn: () => Promise<void>, delayOverrideMs?: number) => {
      clearTimer();
      if (!mountedRef.current || !enabled) {
        return;
      }
      if (pauseWhenHidden && isHiddenTab()) {
        return;
      }
      const baseDelay = computeInterval(hasError);
      const delay = delayOverrideMs !== undefined ? Math.max(0, delayOverrideMs) : baseDelay;
      setCurrentIntervalMs(baseDelay);
      timerRef.current = setTimeout(() => {
        void runFn();
      }, delay);
    },
    [clearTimer, computeInterval, enabled, pauseWhenHidden],
  );

  const runFetch = useCallback(
    (options: { force?: boolean } = {}): Promise<void> => {
      if (!mountedRef.current || !enabled) {
        return Promise.resolve();
      }
      if (!options.force && pauseWhenHidden && isHiddenTab()) {
        setLoading(false);
        return Promise.resolve();
      }
      if (inFlightPromiseRef.current) {
        return inFlightPromiseRef.current;
      }

      clearTimer();
      const controller = new AbortController();
      inFlightRef.current = controller;

      const promise = (async () => {
        try {
          const result = await fetcherRef.current(controller.signal);
          if (!mountedRef.current || controller.signal.aborted) {
            return;
          }
          lastFetchAtRef.current = Date.now();
          hasErrorRef.current = false;
          setData(result);
          setError(null);
          setLoading(false);
          setIsStale(false);
          setIsOffline(false);
          setConsecutiveErrors(0);
          setLastUpdatedAt(new Date());
          scheduleNext(false, () => runFetch());
        } catch (err) {
          if (!mountedRef.current || controller.signal.aborted) {
            return;
          }
          lastFetchAtRef.current = Date.now();
          hasErrorRef.current = true;
          setError(err);
          setLoading(false);
          setIsStale(true);
          setIsOffline(isLikelyOfflineError(err));
          setConsecutiveErrors((prev) => prev + 1);
          scheduleNext(true, () => runFetch());
        } finally {
          if (inFlightRef.current === controller) {
            inFlightRef.current = null;
            inFlightPromiseRef.current = null;
          }
        }
      })();

      inFlightPromiseRef.current = promise;
      return promise;
    },
    [clearTimer, enabled, pauseWhenHidden, scheduleNext],
  );

  const refresh = useCallback(() => runFetch({ force: true }), [runFetch]);

  useEffect(() => {
    mountedRef.current = true;
    if (!enabled) {
      clearTimer();
      inFlightRef.current?.abort();
      inFlightRef.current = null;
      inFlightPromiseRef.current = null;
      setLoading(false);
      return () => {
        mountedRef.current = false;
      };
    }

    if (immediate) {
      if (pauseWhenHidden && isHiddenTab()) {
        setLoading(false);
      } else {
        void runFetch();
      }
    } else {
      scheduleNext(hasErrorRef.current, () => runFetch());
    }

    return () => {
      mountedRef.current = false;
      clearTimer();
      inFlightRef.current?.abort();
      inFlightRef.current = null;
      inFlightPromiseRef.current = null;
    };
  }, [enabled, immediate, pauseWhenHidden, resetKey, runFetch, scheduleNext, clearTimer]);

  useEffect(() => {
    if (!enabled || typeof document === 'undefined') {
      return undefined;
    }
    const handleVisibilityChange = () => {
      if (!mountedRef.current) {
        return;
      }
      if (pauseWhenHidden) {
        if (isHiddenTab()) {
          clearTimer();
          return;
        }
        if (inFlightRef.current) {
          return;
        }
        const intervalMs = computeInterval(hasErrorRef.current);
        const lastFetchAt = lastFetchAtRef.current;
        if (lastFetchAt === null) {
          void runFetch();
          return;
        }
        const elapsed = Date.now() - lastFetchAt;
        if (elapsed >= intervalMs) {
          void runFetch();
        } else {
          scheduleNext(hasErrorRef.current, () => runFetch(), intervalMs - elapsed);
        }
        return;
      }

      if (inFlightRef.current) {
        return;
      }
      scheduleNext(hasErrorRef.current, () => runFetch());
    };
    const handleOnline = () => {
      if (!mountedRef.current || inFlightRef.current) {
        return;
      }
      if (pauseWhenHidden && isHiddenTab()) {
        return;
      }
      void runFetch();
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('online', handleOnline);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('online', handleOnline);
    };
  }, [clearTimer, computeInterval, enabled, pauseWhenHidden, runFetch, scheduleNext]);

  return {
    data,
    error,
    loading,
    isStale,
    isOffline,
    lastUpdatedAt,
    consecutiveErrors,
    currentIntervalMs,
    refresh,
  };
}
