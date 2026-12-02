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

    public PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null) =>
        OffsetCursorCodec.PaginateAfterKey(
            GetAllRoutes(),
            limit,
            cursor,
            static (string decoded, out string key) =>
            {
                key = decoded;
                return true;
            },
            static (route, afterId) => string.CompareOrdinal(route.Id, afterId),
            static route => OffsetCursorCodec.EncodeUtf8Base64(route.Id),
            "Invalid route pagination cursor.");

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

internal static class OffsetCursorCodec
{
    public const int MaxLimit = 200;

    public delegate bool TryParseCursorPayload<TKey>(string decodedPayload, out TKey key);

    public static void ValidateLimit(int limit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, MaxLimit);
    }

    public static string EncodeUtf8Base64(string payload) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));

    public static (bool HasKey, TKey Key) DecodeKeysetCursor<TKey>(
        int limit,
        string? cursor,
        TryParseCursorPayload<TKey> tryParse,
        string invalidCursorMessage)
    {
        ValidateLimit(limit);

        if (string.IsNullOrEmpty(cursor))
        {
            return (false, default!);
        }

        string decoded;
        try
        {
            byte[] bytes = Convert.FromBase64String(cursor);
            decoded = Encoding.UTF8.GetString(bytes);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException(invalidCursorMessage, nameof(cursor), ex);
        }

        if (!tryParse(decoded, out TKey key))
        {
            throw new ArgumentException(invalidCursorMessage, nameof(cursor));
        }

        return (true, key);
    }

    public static PagedResult<TItem> SliceAfterKey<TItem, TKey>(
        IReadOnlyList<TItem> sortedItems,
        int limit,
        (bool HasKey, TKey Key) cursorState,
        Func<TItem, TKey, int> compareItemToKey,
        Func<TItem, string> encodeItemCursor)
    {
        var page = new List<TItem>(Math.Min(limit, sortedItems.Count));
        string? nextCursor = null;

        for (int i = 0; i < sortedItems.Count; i++)
        {
            TItem item = sortedItems[i];
            if (cursorState.HasKey && compareItemToKey(item, cursorState.Key) <= 0)
            {
                continue;
            }

            if (page.Count < limit)
            {
                page.Add(item);
            }
            else
            {
                nextCursor = encodeItemCursor(page[^1]);
                break;
            }
        }

        return new PagedResult<TItem>(page, nextCursor);
    }

    public static PagedResult<TItem> PaginateAfterKey<TItem, TKey>(
        IReadOnlyList<TItem> sortedItems,
        int limit,
        string? cursor,
        TryParseCursorPayload<TKey> tryParse,
        Func<TItem, TKey, int> compareItemToKey,
        Func<TItem, string> encodeItemCursor,
        string invalidCursorMessage)
    {
        (bool HasKey, TKey Key) cursorState = DecodeKeysetCursor(limit, cursor, tryParse, invalidCursorMessage);
        return SliceAfterKey(sortedItems, limit, cursorState, compareItemToKey, encodeItemCursor);
    }
}
