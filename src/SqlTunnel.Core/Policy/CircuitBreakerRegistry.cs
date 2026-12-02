namespace SqlTunnel.Core.Policy;

using System.Collections.Concurrent;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

/// <summary>
/// Configuration parameters for <see cref="CircuitBreakerRegistry"/>.
/// </summary>
public sealed record CircuitBreakerOptions(
    int FailureThreshold = 5,
    int ObservationWindowSeconds = 30,
    int BaseOpenDurationSeconds = 30,
    int MaxOpenDurationSeconds = 120);

/// <summary>
/// Per-route P1 circuit breaker registry (feature-gated default-off) tracking Closed, Open, and HalfOpen states.
/// </summary>
public sealed class CircuitBreakerRegistry : ICircuitBreakerRegistry
{
    private readonly IClock _clock;
    private readonly int _failureThreshold;
    private readonly TimeSpan _observationWindow;
    private readonly TimeSpan _baseOpenDuration;
    private readonly TimeSpan _maxOpenDuration;
    private readonly ConcurrentDictionary<string, RouteBreakerState> _routes = new(StringComparer.Ordinal);
    private volatile bool _enabled;

    public CircuitBreakerRegistry(
        bool enabled = false,
        IClock? clock = null,
        CircuitBreakerOptions? options = null)
    {
        CircuitBreakerOptions resolved = options ?? new CircuitBreakerOptions();
        ArgumentOutOfRangeException.ThrowIfLessThan(resolved.FailureThreshold, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(resolved.ObservationWindowSeconds, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(resolved.BaseOpenDurationSeconds, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(resolved.MaxOpenDurationSeconds, resolved.BaseOpenDurationSeconds);

        _enabled = enabled;
        _clock = clock ?? SystemClock.Instance;
        _failureThreshold = resolved.FailureThreshold;
        _observationWindow = TimeSpan.FromSeconds(resolved.ObservationWindowSeconds);
        _baseOpenDuration = TimeSpan.FromSeconds(resolved.BaseOpenDurationSeconds);
        _maxOpenDuration = TimeSpan.FromSeconds(resolved.MaxOpenDurationSeconds);
    }

    public bool IsEnabled => _enabled;

    public void SetEnabled(bool enabled)
    {
        _enabled = enabled;
        if (!enabled)
        {
            foreach (RouteBreakerState state in _routes.Values)
            {
                lock (state.Sync)
                {
                    state.Reset(_baseOpenDuration);
                }
            }
        }
    }

    public CircuitBreakerSnapshot GetState(string routeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_enabled || !_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            return new CircuitBreakerSnapshot(routeId, CircuitBreakerStatus.Closed, 0, null);
        }

        DateTimeOffset nowUtc = _clock.UtcNow;
        lock (state.Sync)
        {
            if (state.Status == CircuitBreakerStatus.Open &&
                state.OpenUntilUtc.HasValue &&
                nowUtc >= state.OpenUntilUtc.Value)
            {
                return new CircuitBreakerSnapshot(
                    routeId,
                    CircuitBreakerStatus.HalfOpen,
                    state.FailureTimestamps.Count,
                    state.OpenUntilUtc);
            }

            return new CircuitBreakerSnapshot(
                routeId,
                state.Status,
                state.FailureTimestamps.Count,
                state.OpenUntilUtc);
        }
    }

    public bool AllowAttempt(string routeId, DateTimeOffset nowUtc) =>
        TryAllowAttempt(routeId, nowUtc, out _);

    /// <summary>
    /// Evaluates whether a route attempt is permitted and returns an opaque half-open trial token when a half-open trial slot is claimed.
    /// </summary>
    public bool TryAllowAttempt(string routeId, DateTimeOffset nowUtc, out long? halfOpenTrialId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);
        halfOpenTrialId = null;

        if (!_enabled)
        {
            return true;
        }

        if (!_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            return true;
        }

        lock (state.Sync)
        {
            switch (state.Status)
            {
                case CircuitBreakerStatus.Closed:
                    return true;

                case CircuitBreakerStatus.Open:
                    if (state.OpenUntilUtc.HasValue && nowUtc >= state.OpenUntilUtc.Value)
                    {
                        state.Status = CircuitBreakerStatus.HalfOpen;
                        state.HalfOpenTrialInFlight = true;
                        state.HalfOpenTrialSequence++;
                        halfOpenTrialId = state.HalfOpenTrialSequence;
                        return true;
                    }

                    return false;

                case CircuitBreakerStatus.HalfOpen:
                    if (!state.HalfOpenTrialInFlight)
                    {
                        state.HalfOpenTrialInFlight = true;
                        state.HalfOpenTrialSequence++;
                        halfOpenTrialId = state.HalfOpenTrialSequence;
                        return true;
                    }

                    return false;

                default:
                    return false;
            }
        }
    }

    /// <summary>
    /// Releases a claimed half-open trial slot when the attempt aborted or was rejected locally without completing target evaluation.
    /// </summary>
    public void ReleaseHalfOpenTrial(string routeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            return;
        }

        lock (state.Sync)
        {
            if (state.Status == CircuitBreakerStatus.HalfOpen)
            {
                state.HalfOpenTrialInFlight = false;
            }
        }
    }

    /// <summary>
    /// Releases the specific claimed half-open trial slot identified by <paramref name="halfOpenTrialId"/> if still active.
    /// </summary>
    public void ReleaseHalfOpenTrial(string routeId, long halfOpenTrialId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            return;
        }

        lock (state.Sync)
        {
            if (state.Status == CircuitBreakerStatus.HalfOpen &&
                state.HalfOpenTrialInFlight &&
                state.HalfOpenTrialSequence == halfOpenTrialId)
            {
                state.HalfOpenTrialInFlight = false;
            }
        }
    }

    public void RecordSuccess(string routeId, DateTimeOffset nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_enabled || !_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            return;
        }

        lock (state.Sync)
        {
            state.Reset(_baseOpenDuration);
        }
    }

    public void RecordTransientFailure(string routeId, DateTimeOffset nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_enabled)
        {
            return;
        }

        RouteBreakerState state = _routes.GetOrAdd(routeId, _ => new RouteBreakerState(_baseOpenDuration));

        lock (state.Sync)
        {
            if (state.Status == CircuitBreakerStatus.HalfOpen)
            {
                long doubledTicks = state.CurrentOpenDuration.Ticks * 2;
                TimeSpan nextDuration = doubledTicks >= _maxOpenDuration.Ticks
                    ? _maxOpenDuration
                    : TimeSpan.FromTicks(doubledTicks);

                state.CurrentOpenDuration = nextDuration;
                state.Status = CircuitBreakerStatus.Open;
                state.OpenUntilUtc = nowUtc.Add(nextDuration);
                state.HalfOpenTrialInFlight = false;
                return;
            }

            if (state.Status == CircuitBreakerStatus.Open)
            {
                return;
            }

            DateTimeOffset windowStart = nowUtc.Subtract(_observationWindow);
            while (state.FailureTimestamps.Count > 0 && state.FailureTimestamps.Peek() < windowStart)
            {
                state.FailureTimestamps.Dequeue();
            }

            state.FailureTimestamps.Enqueue(nowUtc);

            if (state.FailureTimestamps.Count >= _failureThreshold)
            {
                state.Status = CircuitBreakerStatus.Open;
                state.CurrentOpenDuration = _baseOpenDuration;
                state.OpenUntilUtc = nowUtc.Add(_baseOpenDuration);
                state.HalfOpenTrialInFlight = false;
            }
        }
    }

    public void Reset(string routeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (_routes.TryGetValue(routeId, out RouteBreakerState? state))
        {
            lock (state.Sync)
            {
                state.Reset(_baseOpenDuration);
            }
        }
    }

    public void PruneRoutes(IReadOnlySet<string> activeRouteIds)
    {
        ArgumentNullException.ThrowIfNull(activeRouteIds);

        if (_routes.IsEmpty)
        {
            return;
        }

        foreach (string routeId in _routes.Keys)
        {
            if (!activeRouteIds.Contains(routeId))
            {
                _routes.TryRemove(routeId, out _);
            }
        }
    }

    private sealed class RouteBreakerState(TimeSpan baseOpenDuration)
    {
        public Lock Sync { get; } = new();

        public CircuitBreakerStatus Status { get; set; } = CircuitBreakerStatus.Closed;

        public Queue<DateTimeOffset> FailureTimestamps { get; } = new();

        public TimeSpan CurrentOpenDuration { get; set; } = baseOpenDuration;

        public DateTimeOffset? OpenUntilUtc { get; set; }

        public bool HalfOpenTrialInFlight { get; set; }

        public long HalfOpenTrialSequence { get; set; }

        public void Reset(TimeSpan baseDuration)
        {
            Status = CircuitBreakerStatus.Closed;
            FailureTimestamps.Clear();
            CurrentOpenDuration = baseDuration;
            OpenUntilUtc = null;
            HalfOpenTrialInFlight = false;
        }
    }
}
