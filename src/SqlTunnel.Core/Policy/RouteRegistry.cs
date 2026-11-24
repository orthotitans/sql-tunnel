namespace SqlTunnel.Core.Policy;

using System.Collections.Concurrent;
using System.Text;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

/// <summary>
/// Thread-safe registry tracking route runtime listener state, reachability with 60s staleness detection, and drain status.
/// </summary>
public sealed class RouteRegistry : IRouteRegistry
{
    public static readonly TimeSpan DefaultStaleThreshold = TimeSpan.FromSeconds(60);

    private readonly IClock _clock;
    private readonly TimeSpan _staleThreshold;
    private readonly ICircuitBreakerRegistry? _circuitBreakerRegistry;
    private readonly Func<string, int>? _activeSessionCountProvider;
    private readonly ConcurrentDictionary<string, RouteRuntimeEntry> _entries = new(StringComparer.Ordinal);

    public RouteRegistry(
        IClock? clock = null,
        ICircuitBreakerRegistry? circuitBreakerRegistry = null,
        Func<string, int>? activeSessionCountProvider = null,
        TimeSpan? staleThreshold = null)
    {
        if (staleThreshold.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(staleThreshold.Value, TimeSpan.Zero);
        }

        _clock = clock ?? SystemClock.Instance;
        _circuitBreakerRegistry = circuitBreakerRegistry;
        _activeSessionCountProvider = activeSessionCountProvider;
        _staleThreshold = staleThreshold ?? DefaultStaleThreshold;
    }

    public RouteRuntimeStatus? GetRoute(string routeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!_entries.TryGetValue(routeId, out RouteRuntimeEntry? entry))
        {
            return null;
        }

        return ToStatus(entry);
    }

    public IReadOnlyList<RouteRuntimeStatus> GetAllRoutes()
    {
        var list = new List<RouteRuntimeStatus>(_entries.Count);
        foreach (RouteRuntimeEntry entry in _entries.Values)
        {
            list.Add(ToStatus(entry));
        }

        list.Sort(static (a, b) => string.CompareOrdinal(a.Id, b.Id));
        return list;
    }

    public PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, 200);

        string? afterId = DecodeCursor(cursor);
        IReadOnlyList<RouteRuntimeStatus> all = GetAllRoutes();

        var items = new List<RouteRuntimeStatus>(Math.Min(limit, all.Count));
        string? nextCursor = null;

        foreach (RouteRuntimeStatus route in all)
        {
            if (afterId is not null && string.CompareOrdinal(route.Id, afterId) <= 0)
            {
                continue;
            }

            if (items.Count < limit)
            {
                items.Add(route);
            }
            else
            {
                nextCursor = EncodeCursor(items[^1].Id);
                break;
            }
        }

        return new PagedResult<RouteRuntimeStatus>(items, nextCursor);
    }

    public void SyncFromConfig(TunnelConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        switch (config)
        {
            case GatewayConfig gateway:
                SyncGatewayRoutes(gateway);
                break;
            case ClientConfig client:
                SyncClientMappings(client);
                break;
            default:
                throw new ArgumentException($"Unsupported configuration type '{config.GetType().Name}'.", nameof(config));
        }
    }

    public void UpdateListenerState(string routeId, ListenerState state, string? localEndpoint, ErrorCode? errorCode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        RouteRuntimeEntry entry = GetOrCreateEntry(routeId);
        lock (entry.Sync)
        {
            entry.ListenerState = state;
            entry.LocalEndpoint = localEndpoint;
            entry.LastErrorCode = errorCode;
        }
    }

    public void UpdateReachability(
        string routeId,
        ReachabilityState reachability,
        ReachabilitySource source,
        DateTimeOffset observedAtUtc,
        ErrorCode? errorCode = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        RouteRuntimeEntry entry = GetOrCreateEntry(routeId);
        lock (entry.Sync)
        {
            entry.Reachability = reachability;
            entry.ReachabilitySource = source;
            entry.LastCheckedAt = observedAtUtc.ToUniversalTime();
            entry.LastErrorCode = errorCode;
        }
    }

    public void UpdateDrainState(string routeId, bool draining, DateTimeOffset? drainUntilUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        RouteRuntimeEntry entry = GetOrCreateEntry(routeId);
        lock (entry.Sync)
        {
            entry.Draining = draining;
            entry.DrainUntil = draining ? drainUntilUtc?.ToUniversalTime() : null;
        }
    }

    private void SyncGatewayRoutes(GatewayConfig gateway)
    {
        var activeIds = new HashSet<string>(StringComparer.Ordinal);

        foreach (RouteConfig route in gateway.Routes)
        {
            activeIds.Add(route.Id);
            RouteRuntimeEntry entry = GetOrCreateEntry(route.Id);

            lock (entry.Sync)
            {
                bool targetChanged = entry.TargetHost is not null &&
                    (!string.Equals(entry.TargetHost, route.Host, StringComparison.OrdinalIgnoreCase) ||
                     entry.TargetPort != route.Port);

                entry.Label = route.Label;
                entry.Environment = route.Environment;
                entry.Enabled = route.Enabled;
                entry.Protected = route.Protected;
                entry.Quota = route.Quota;
                entry.RouteId = route.Id;
                entry.ProfileId = null;
                entry.LocalEndpoint = null;
                entry.SqlExpectedServerName = null;
                entry.TargetHost = route.Host;
                entry.TargetPort = route.Port;

                if (!route.Enabled)
                {
                    entry.ListenerState = ListenerState.Disabled;
                }
                else if (entry.ListenerState == ListenerState.Disabled)
                {
                    entry.ListenerState = ListenerState.Starting;
                }

                if (targetChanged)
                {
                    entry.Reachability = ReachabilityState.Unknown;
                    entry.ReachabilitySource = ReachabilitySource.None;
                    entry.LastCheckedAt = null;
                    entry.LastErrorCode = null;
                }
            }
        }

        RemoveDeletedEntries(activeIds);
    }

    private void SyncClientMappings(ClientConfig client)
    {
        var activeIds = new HashSet<string>(StringComparer.Ordinal);

        foreach (MappingConfig mapping in client.Mappings)
        {
            activeIds.Add(mapping.Id);
            RouteRuntimeEntry entry = GetOrCreateEntry(mapping.Id);

            lock (entry.Sync)
            {
                bool targetChanged =
                    !string.Equals(entry.RouteId, mapping.RouteId, StringComparison.Ordinal) ||
                    !string.Equals(entry.ProfileId, mapping.ProfileId, StringComparison.Ordinal);

                entry.Label = mapping.Label;
                entry.Environment = mapping.Environment;
                entry.Enabled = mapping.Enabled;
                entry.ProfileId = mapping.ProfileId;
                entry.RouteId = mapping.RouteId;
                entry.LocalEndpoint = $"{mapping.BindAddress}:{mapping.LocalPort}";
                entry.SqlExpectedServerName = mapping.SqlExpectedServerName;
                entry.Protected = null;
                entry.Quota = null;

                if (!mapping.Enabled)
                {
                    entry.ListenerState = ListenerState.Disabled;
                }
                else if (entry.ListenerState == ListenerState.Disabled)
                {
                    entry.ListenerState = ListenerState.Starting;
                }

                if (targetChanged)
                {
                    entry.Reachability = ReachabilityState.Unknown;
                    entry.ReachabilitySource = ReachabilitySource.None;
                    entry.LastCheckedAt = null;
                    entry.LastErrorCode = null;
                }
            }
        }

        RemoveDeletedEntries(activeIds);
    }

    private void RemoveDeletedEntries(HashSet<string> activeIds)
    {
        foreach (string existingId in _entries.Keys)
        {
            if (!activeIds.Contains(existingId))
            {
                _entries.TryRemove(existingId, out _);
            }
        }
    }

    private RouteRuntimeEntry GetOrCreateEntry(string routeId) =>
        _entries.GetOrAdd(routeId, static id => new RouteRuntimeEntry(id));

    private RouteRuntimeStatus ToStatus(RouteRuntimeEntry entry)
    {
        DateTimeOffset nowUtc = _clock.UtcNow;
        int activeSessions = _activeSessionCountProvider?.Invoke(entry.Id) ?? 0;

        string label;
        RouteEnvironment environment;
        bool enabled;
        ListenerState listenerState;
        ReachabilityState reachability;
        DateTimeOffset? lastCheckedAt;
        string? localEndpoint;
        ErrorCode? lastErrorCode;
        bool draining;
        DateTimeOffset? drainUntil;
        ReachabilitySource reachabilitySource;
        string? profileId;
        string? routeId;
        bool? isProtected;
        int? quota;
        string? sqlExpectedServerName;

        lock (entry.Sync)
        {
            if (entry.Draining && entry.DrainUntil.HasValue && nowUtc >= entry.DrainUntil.Value)
            {
                entry.Draining = false;
                entry.DrainUntil = null;
            }

            label = entry.Label;
            environment = entry.Environment;
            enabled = entry.Enabled;
            listenerState = entry.ListenerState;
            reachability = entry.Reachability;
            lastCheckedAt = entry.LastCheckedAt;
            localEndpoint = entry.LocalEndpoint;
            lastErrorCode = entry.LastErrorCode;
            draining = entry.Draining;
            drainUntil = entry.DrainUntil;
            reachabilitySource = entry.ReachabilitySource;
            profileId = entry.ProfileId;
            routeId = entry.RouteId;
            isProtected = entry.Protected;
            quota = entry.Quota;
            sqlExpectedServerName = entry.SqlExpectedServerName;
        }

        if (_circuitBreakerRegistry is not null &&
            _circuitBreakerRegistry.GetState(entry.Id).Status == CircuitBreakerStatus.Open)
        {
            reachability = ReachabilityState.CircuitOpen;
        }
        else if (lastCheckedAt.HasValue &&
                 reachability is ReachabilityState.Reachable or ReachabilityState.Unavailable or ReachabilityState.Denied &&
                 (nowUtc - lastCheckedAt.Value) > _staleThreshold)
        {
            reachability = ReachabilityState.Stale;
        }

        return new RouteRuntimeStatus(
            Id: entry.Id,
            Label: label,
            Environment: environment,
            Enabled: enabled,
            ListenerState: listenerState,
            Reachability: reachability,
            LastCheckedAt: lastCheckedAt,
            ActiveSessions: activeSessions,
            LocalEndpoint: localEndpoint,
            LastErrorCode: lastErrorCode,
            Draining: draining,
            DrainUntil: drainUntil,
            ReachabilitySource: reachabilitySource,
            ProfileId: profileId,
            RouteId: routeId,
            Protected: isProtected,
            Quota: quota,
            SqlExpectedServerName: sqlExpectedServerName);
    }

    private static string EncodeCursor(string id) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(id));

    private static string? DecodeCursor(string? cursor)
    {
        if (string.IsNullOrEmpty(cursor))
        {
            return null;
        }

        try
        {
            byte[] bytes = Convert.FromBase64String(cursor);
            return Encoding.UTF8.GetString(bytes);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid route pagination cursor.", nameof(cursor), ex);
        }
    }

    private sealed class RouteRuntimeEntry(string id)
    {
        public Lock Sync { get; } = new();

        public string Id { get; } = id;

        public string Label { get; set; } = id;

        public RouteEnvironment Environment { get; set; } = RouteEnvironment.Dev;

        public bool Enabled { get; set; } = true;

        public ListenerState ListenerState { get; set; } = ListenerState.Starting;

        public ReachabilityState Reachability { get; set; } = ReachabilityState.Unknown;

        public ReachabilitySource ReachabilitySource { get; set; } = ReachabilitySource.None;

        public DateTimeOffset? LastCheckedAt { get; set; }

        public string? LocalEndpoint { get; set; }

        public ErrorCode? LastErrorCode { get; set; }

        public bool Draining { get; set; }

        public DateTimeOffset? DrainUntil { get; set; }

        public string? ProfileId { get; set; }

        public string? RouteId { get; set; } = id;

        public bool? Protected { get; set; }

        public int? Quota { get; set; }

        public string? SqlExpectedServerName { get; set; }

        public string? TargetHost { get; set; }

        public int? TargetPort { get; set; }
    }
}
