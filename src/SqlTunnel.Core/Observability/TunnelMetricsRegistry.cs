namespace SqlTunnel.Core.Observability;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

public sealed record RouteTrafficSnapshot(
    string RouteId,
    long BytesIn,
    long BytesOut);

public sealed record TunnelMetricsSnapshot(
    long ActiveSessions,
    long PendingSessions,
    long TotalSessions,
    long RejectedHandshakes,
    long PolicyDenials,
    long BytesIn,
    long BytesOut,
    long SetupDurationCount,
    double SetupDurationTotalMs,
    double SetupDurationMaxMs,
    long ActiveRoutes,
    long ConfigRevision,
    TimeSpan Uptime,
    bool CounterOverflowed,
    IReadOnlyList<RouteTrafficSnapshot> RouteTraffic);

/// <summary>
/// Lock-free metrics registry backed by <see cref="Interlocked"/> counters and
/// <see cref="System.Diagnostics.Metrics.Meter"/> ("SqlTunnel") with bounded label cardinality
/// and safe-integer saturation.
/// </summary>
public sealed class TunnelMetricsRegistry : IDisposable
{
    public const string MeterName = "SqlTunnel";
    public const string MeterVersion = "2.0.0";
    public const long MaxSafeInteger = 9_007_199_254_740_991L;
    public const int MaxTrackedRoutes = 256;
    private const string OverflowRouteBucket = "_other";

    private sealed class RouteCounterEntry
    {
        public long BytesIn;
        public long BytesOut;
    }

    private readonly IClock _clock;
    private readonly DateTimeOffset _startedAtUtc;
    private readonly Action<string>? _onOverflowWarning;
    private readonly Meter _meter;

    private readonly Counter<long> _totalSessionsCounter;
    private readonly Counter<long> _rejectedHandshakesCounter;
    private readonly Counter<long> _policyDenialsCounter;
    private readonly Counter<long> _bytesInCounter;
    private readonly Counter<long> _bytesOutCounter;
    private readonly Histogram<double> _setupDurationHistogram;

    private readonly ConcurrentDictionary<string, RouteCounterEntry> _routeTraffic = new(StringComparer.Ordinal);

    private long _activeSessions;
    private long _pendingSessions;
    private long _totalSessions;
    private long _rejectedHandshakes;
    private long _policyDenials;
    private long _bytesIn;
    private long _bytesOut;
    private long _activeRoutes;
    private long _configRevision;

    private long _setupDurationCount;
    private long _setupDurationTotalTicks;
    private long _setupDurationMaxTicks;

    private int _overflowWarned;
    private int _disposed;

    public TunnelMetricsRegistry(
        IClock? clock = null,
        Action<string>? onOverflowWarning = null)
    {
        _clock = clock ?? SystemClock.Instance;
        _startedAtUtc = _clock.UtcNow;
        _onOverflowWarning = onOverflowWarning;

        _meter = new Meter(MeterName, MeterVersion);

        _meter.CreateObservableGauge(
            "sqltunnel.sessions.active",
            () => Volatile.Read(ref _activeSessions),
            unit: "{session}",
            description: "Current number of active forwarding sessions.");

        _meter.CreateObservableGauge(
            "sqltunnel.sessions.pending",
            () => Volatile.Read(ref _pendingSessions),
            unit: "{session}",
            description: "Current number of pending sessions awaiting handshake or target connect.");

        _totalSessionsCounter = _meter.CreateCounter<long>(
            "sqltunnel.sessions.total",
            unit: "{session}",
            description: "Total forwarding sessions admitted.");

        _rejectedHandshakesCounter = _meter.CreateCounter<long>(
            "sqltunnel.handshakes.rejected",
            unit: "{attempt}",
            description: "Total rejected TLS or protocol handshakes.");

        _policyDenialsCounter = _meter.CreateCounter<long>(
            "sqltunnel.policy.denials",
            unit: "{attempt}",
            description: "Total route or target policy denials.");

        _bytesInCounter = _meter.CreateCounter<long>(
            "sqltunnel.bytes.in",
            unit: "By",
            description: "Total directional relay bytes from workstation to SQL target (bytesUp).");

        _bytesOutCounter = _meter.CreateCounter<long>(
            "sqltunnel.bytes.out",
            unit: "By",
            description: "Total directional relay bytes from SQL target to workstation (bytesDown).");

        _setupDurationHistogram = _meter.CreateHistogram<double>(
            "sqltunnel.session.setup.duration",
            unit: "ms",
            description: "Duration from session accept/dial to STG1 ACK.");

        _meter.CreateObservableGauge(
            "sqltunnel.routes.active",
            () => Volatile.Read(ref _activeRoutes),
            unit: "{route}",
            description: "Number of active configured routes or mappings.");

        _meter.CreateObservableGauge(
            "sqltunnel.config.revision",
            () => Volatile.Read(ref _configRevision),
            unit: "{revision}",
            description: "Current committed configuration revision.");

        _meter.CreateObservableGauge(
            "sqltunnel.process.uptime.seconds",
            () => GetUptime().TotalSeconds,
            unit: "s",
            description: "Service uptime in seconds.");
    }

    public long ActiveSessions => Volatile.Read(ref _activeSessions);

    public long PendingSessions => Volatile.Read(ref _pendingSessions);

    public long TotalSessions => Volatile.Read(ref _totalSessions);

    public long RejectedHandshakes => Volatile.Read(ref _rejectedHandshakes);

    public long PolicyDenials => Volatile.Read(ref _policyDenials);

    public long BytesIn => Volatile.Read(ref _bytesIn);

    public long BytesOut => Volatile.Read(ref _bytesOut);

    public long ActiveRoutes => Volatile.Read(ref _activeRoutes);

    public long ConfigRevision => Volatile.Read(ref _configRevision);

    public bool CounterOverflowed => Volatile.Read(ref _overflowWarned) != 0;

    public TimeSpan GetUptime()
    {
        TimeSpan elapsed = _clock.UtcNow - _startedAtUtc;
        return elapsed < TimeSpan.Zero ? TimeSpan.Zero : elapsed;
    }

    public void PendingSessionEntered()
    {
        IncrementClamped(ref _pendingSessions);
    }

    public void PendingSessionExited()
    {
        DecrementClamped(ref _pendingSessions);
    }

    public void SessionOpened(string? routeId = null)
    {
        IncrementClamped(ref _activeSessions);
        long added = AddSaturated(ref _totalSessions, 1, "sqltunnel.sessions.total");
        if (added > 0)
        {
            if (string.IsNullOrWhiteSpace(routeId))
            {
                _totalSessionsCounter.Add(added);
            }
            else
            {
                string bucket = NormalizeRouteTag(routeId);
                _totalSessionsCounter.Add(added, new KeyValuePair<string, object?>("route_id", bucket));
            }
        }
    }

    public void SessionClosed()
    {
        DecrementClamped(ref _activeSessions);
    }

    public void SetActiveSessions(long count)
    {
        Volatile.Write(ref _activeSessions, Math.Clamp(count, 0, MaxSafeInteger));
    }

    public void SetPendingSessions(long count)
    {
        Volatile.Write(ref _pendingSessions, Math.Clamp(count, 0, MaxSafeInteger));
    }

    public void RecordHandshakeRejected(string? reason = null)
    {
        long added = AddSaturated(ref _rejectedHandshakes, 1, "sqltunnel.handshakes.rejected");
        if (added > 0)
        {
            if (string.IsNullOrWhiteSpace(reason))
            {
                _rejectedHandshakesCounter.Add(added);
            }
            else
            {
                _rejectedHandshakesCounter.Add(added, new KeyValuePair<string, object?>("reason", reason));
            }
        }
    }

    public void RecordPolicyDenial(string? routeId = null, string? reason = null)
    {
        long added = AddSaturated(ref _policyDenials, 1, "sqltunnel.policy.denials");
        if (added > 0)
        {
            TagList tags = default;
            if (!string.IsNullOrWhiteSpace(routeId))
            {
                tags.Add("route_id", NormalizeRouteTag(routeId));
            }

            if (!string.IsNullOrWhiteSpace(reason))
            {
                tags.Add("reason", reason);
            }

            _policyDenialsCounter.Add(added, tags);
        }
    }

    public void RecordBytesIn(long bytes, string? routeId = null)
    {
        if (bytes <= 0)
        {
            return;
        }

        long added = AddSaturated(ref _bytesIn, bytes, "sqltunnel.bytes.in");
        if (added > 0)
        {
            if (string.IsNullOrWhiteSpace(routeId))
            {
                _bytesInCounter.Add(added);
            }
            else
            {
                string bucket = NormalizeRouteTag(routeId);
                RouteCounterEntry entry = GetOrCreateRouteEntry(bucket);
                AddSaturated(ref entry.BytesIn, added, "sqltunnel.bytes.in");
                _bytesInCounter.Add(added, new KeyValuePair<string, object?>("route_id", bucket));
            }
        }
    }

    public void RecordBytesOut(long bytes, string? routeId = null)
    {
        if (bytes <= 0)
        {
            return;
        }

        long added = AddSaturated(ref _bytesOut, bytes, "sqltunnel.bytes.out");
        if (added > 0)
        {
            if (string.IsNullOrWhiteSpace(routeId))
            {
                _bytesOutCounter.Add(added);
            }
            else
            {
                string bucket = NormalizeRouteTag(routeId);
                RouteCounterEntry entry = GetOrCreateRouteEntry(bucket);
                AddSaturated(ref entry.BytesOut, added, "sqltunnel.bytes.out");
                _bytesOutCounter.Add(added, new KeyValuePair<string, object?>("route_id", bucket));
            }
        }
    }

    public void RecordSetupDuration(TimeSpan duration, string? routeId = null, bool succeeded = true)
    {
        TimeSpan clamped = duration < TimeSpan.Zero ? TimeSpan.Zero : duration;
        double ms = clamped.TotalMilliseconds;

        AddSaturated(ref _setupDurationCount, 1, "sqltunnel.session.setup.duration");
        Interlocked.Add(ref _setupDurationTotalTicks, clamped.Ticks);
        UpdateMax(ref _setupDurationMaxTicks, clamped.Ticks);

        TagList tags = default;
        tags.Add("outcome", succeeded ? "ok" : "failed");
        if (!string.IsNullOrWhiteSpace(routeId))
        {
            tags.Add("route_id", NormalizeRouteTag(routeId));
        }

        _setupDurationHistogram.Record(ms, tags);
    }

    public void SetActiveRoutes(long activeRoutes)
    {
        Volatile.Write(ref _activeRoutes, Math.Clamp(activeRoutes, 0, MaxSafeInteger));
    }

    public void SetConfigRevision(long revision)
    {
        Volatile.Write(ref _configRevision, Math.Clamp(revision, 0, MaxSafeInteger));
    }

    public TunnelMetricsSnapshot GetSnapshot()
    {
        long setupCount = Volatile.Read(ref _setupDurationCount);
        long totalTicks = Volatile.Read(ref _setupDurationTotalTicks);
        long maxTicks = Volatile.Read(ref _setupDurationMaxTicks);

        var routes = new List<RouteTrafficSnapshot>(_routeTraffic.Count);
        foreach (KeyValuePair<string, RouteCounterEntry> kvp in _routeTraffic.OrderBy(static p => p.Key, StringComparer.Ordinal))
        {
            routes.Add(new RouteTrafficSnapshot(
                kvp.Key,
                Volatile.Read(ref kvp.Value.BytesIn),
                Volatile.Read(ref kvp.Value.BytesOut)));
        }

        return new TunnelMetricsSnapshot(
            ActiveSessions: ActiveSessions,
            PendingSessions: PendingSessions,
            TotalSessions: TotalSessions,
            RejectedHandshakes: RejectedHandshakes,
            PolicyDenials: PolicyDenials,
            BytesIn: BytesIn,
            BytesOut: BytesOut,
            SetupDurationCount: setupCount,
            SetupDurationTotalMs: TimeSpan.FromTicks(totalTicks).TotalMilliseconds,
            SetupDurationMaxMs: TimeSpan.FromTicks(maxTicks).TotalMilliseconds,
            ActiveRoutes: ActiveRoutes,
            ConfigRevision: ConfigRevision,
            Uptime: GetUptime(),
            CounterOverflowed: CounterOverflowed,
            RouteTraffic: routes);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _meter.Dispose();
        }
    }

    private string NormalizeRouteTag(string routeId)
    {
        string normalized = routeId.Trim().ToLowerInvariant();
        if (_routeTraffic.ContainsKey(normalized) || _routeTraffic.Count < MaxTrackedRoutes)
        {
            return normalized;
        }

        return OverflowRouteBucket;
    }

    private RouteCounterEntry GetOrCreateRouteEntry(string normalizedBucket)
    {
        if (_routeTraffic.TryGetValue(normalizedBucket, out RouteCounterEntry? existing))
        {
            return existing;
        }

        if (_routeTraffic.Count >= MaxTrackedRoutes)
        {
            return _routeTraffic.GetOrAdd(OverflowRouteBucket, static _ => new RouteCounterEntry());
        }

        return _routeTraffic.GetOrAdd(normalizedBucket, static _ => new RouteCounterEntry());
    }

    private static void IncrementClamped(ref long location)
    {
        while (true)
        {
            long current = Volatile.Read(ref location);
            if (current >= MaxSafeInteger)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref location, current + 1, current) == current)
            {
                return;
            }
        }
    }

    private static void DecrementClamped(ref long location)
    {
        while (true)
        {
            long current = Volatile.Read(ref location);
            if (current <= 0)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref location, current - 1, current) == current)
            {
                return;
            }
        }
    }

    private long AddSaturated(ref long location, long delta, string metricName)
    {
        if (delta <= 0)
        {
            return 0;
        }

        while (true)
        {
            long current = Volatile.Read(ref location);
            if (current >= MaxSafeInteger)
            {
                NotifyOverflow(metricName);
                return 0;
            }

            long remaining = MaxSafeInteger - current;
            long toAdd = delta > remaining ? remaining : delta;
            long next = current + toAdd;

            if (Interlocked.CompareExchange(ref location, next, current) == current)
            {
                if (delta > remaining)
                {
                    NotifyOverflow(metricName);
                }

                return toAdd;
            }
        }
    }

    private static void UpdateMax(ref long location, long candidate)
    {
        while (true)
        {
            long current = Volatile.Read(ref location);
            if (candidate <= current)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref location, candidate, current) == current)
            {
                return;
            }
        }
    }

    private void NotifyOverflow(string metricName)
    {
        if (Interlocked.Exchange(ref _overflowWarned, 1) == 0)
        {
            _onOverflowWarning?.Invoke($"Metric counter '{metricName}' saturated at safe integer maximum ({MaxSafeInteger}).");
        }
    }
}
