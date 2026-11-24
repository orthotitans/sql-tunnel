namespace SqlTunnel.Core.Sessions;

using System.Globalization;
using System.Net;
using System.Text;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;

/// <summary>
/// Thread-safe session capacity, quota, drain, and lifecycle registry implementing exact-once lease reconciliation.
/// </summary>
public sealed class SessionRegistry : ISessionRegistry
{
    public static readonly TimeSpan MaxDrainDuration = TimeSpan.FromSeconds(3600);

    private readonly IClock _clock;
    private readonly IRouteRegistry? _routeRegistry;
    private readonly SourceRateLimiter? _rateLimiter;
    private readonly Lock _sync = new();
    private readonly Dictionary<Guid, SessionLease> _sessions = [];
    private readonly Dictionary<string, int> _identityCounts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _routeCounts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _drains = new(StringComparer.Ordinal);

    private int _maxSessions;
    private int _maxPending;
    private int _maxPerIdentity;
    private long _pendingCount;
    private long _totalBytesUp;
    private long _totalBytesDown;

    public SessionRegistry(
        int maxSessions = 100,
        int maxPending = 20,
        int maxPerIdentity = 20,
        IClock? clock = null,
        IRouteRegistry? routeRegistry = null,
        SourceRateLimiter? rateLimiter = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxSessions, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxPending, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxPerIdentity, 1);

        _maxSessions = maxSessions;
        _maxPending = maxPending;
        _maxPerIdentity = maxPerIdentity;
        _clock = clock ?? SystemClock.Instance;
        _routeRegistry = routeRegistry;
        _rateLimiter = rateLimiter;
    }

    public long ActiveCount
    {
        get
        {
            lock (_sync)
            {
                return _sessions.Count;
            }
        }
    }

    public long PendingCount => Volatile.Read(ref _pendingCount);

    public long TotalBytesUp => Math.Min(SessionLease.MaxSafeCounterValue, Interlocked.Read(ref _totalBytesUp));

    public long TotalBytesDown => Math.Min(SessionLease.MaxSafeCounterValue, Interlocked.Read(ref _totalBytesDown));

    public int GetRouteSessionCount(string routeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        lock (_sync)
        {
            return _routeCounts.GetValueOrDefault(routeId);
        }
    }

    public int GetIdentitySessionCount(string identityId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identityId);

        lock (_sync)
        {
            return _identityCounts.GetValueOrDefault(identityId);
        }
    }

    public void UpdateLimits(int maxSessions, int maxPending, int maxPerIdentity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxSessions, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxPending, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxPerIdentity, 1);

        lock (_sync)
        {
            _maxSessions = maxSessions;
            _maxPending = maxPending;
            _maxPerIdentity = maxPerIdentity;
        }
    }

    public bool TryReservePending(IPAddress sourceAddress, out IDisposable? pendingLease) =>
        TryReservePending(sourceAddress, out pendingLease, out _);

    public bool TryReservePending(IPAddress sourceAddress, out IDisposable? pendingLease, out ErrorCode? failureCode)
    {
        ArgumentNullException.ThrowIfNull(sourceAddress);

        pendingLease = null;
        failureCode = null;

        if (_rateLimiter is not null && !_rateLimiter.TryAcquire(sourceAddress))
        {
            failureCode = ErrorCode.RateLimited;
            return false;
        }

        lock (_sync)
        {
            if (_pendingCount >= _maxPending)
            {
                failureCode = ErrorCode.CapacityExceeded;
                return false;
            }

            Interlocked.Increment(ref _pendingCount);
        }

        pendingLease = new PendingLease(this);
        return true;
    }

    public bool TryReserveSession(
        Guid sessionId,
        Guid correlationId,
        string routeId,
        string? identityId,
        string? fingerprintSha256,
        long policyGeneration,
        int? routeQuota,
        out ISessionLease? lease) =>
        TryReserveSession(
            sessionId,
            correlationId,
            routeId,
            identityId,
            fingerprintSha256,
            policyGeneration,
            routeQuota,
            sourceIp: null,
            targetEndpoint: null,
            out lease,
            out _);

    public bool TryReserveSession(
        Guid sessionId,
        Guid correlationId,
        string routeId,
        string? identityId,
        string? fingerprintSha256,
        long policyGeneration,
        int? routeQuota,
        IPAddress? sourceIp,
        string? targetEndpoint,
        out ISessionLease? lease,
        out ErrorCode? failureCode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);
        if (sessionId == Guid.Empty)
        {
            throw new ArgumentException("Session ID cannot be empty.", nameof(sessionId));
        }

        if (routeQuota.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(routeQuota.Value, 1);
        }

        lease = null;
        failureCode = null;
        DateTimeOffset nowUtc = _clock.UtcNow;
        List<SessionLease>? expiredDrainSessions = null;
        List<string>? expiredDrainRoutes = null;
        SessionLease? created = null;

        lock (_sync)
        {
            SweepExpiredDrainsLocked(nowUtc, ref expiredDrainSessions, ref expiredDrainRoutes);

            if (_drains.TryGetValue(routeId, out DateTimeOffset drainUntil) && nowUtc < drainUntil)
            {
                failureCode = ErrorCode.CapacityExceeded;
            }
            else if (_sessions.ContainsKey(sessionId))
            {
                failureCode = ErrorCode.Conflict;
            }
            else if (_sessions.Count >= _maxSessions)
            {
                failureCode = ErrorCode.CapacityExceeded;
            }
            else if (identityId is not null && _identityCounts.GetValueOrDefault(identityId) >= _maxPerIdentity)
            {
                failureCode = ErrorCode.CapacityExceeded;
            }
            else if (routeQuota.HasValue && _routeCounts.GetValueOrDefault(routeId) >= routeQuota.Value)
            {
                failureCode = ErrorCode.CapacityExceeded;
            }
            else
            {
                created = new SessionLease(
                    this,
                    sessionId,
                    correlationId,
                    routeId,
                    identityId,
                    fingerprintSha256,
                    sourceIp,
                    targetEndpoint,
                    policyGeneration,
                    nowUtc);

                _sessions.Add(sessionId, created);
                _routeCounts[routeId] = _routeCounts.GetValueOrDefault(routeId) + 1;
                if (identityId is not null)
                {
                    _identityCounts[identityId] = _identityCounts.GetValueOrDefault(identityId) + 1;
                }
            }
        }

        CancelSessionsAndSyncDrains(expiredDrainSessions, expiredDrainRoutes);

        if (created is null)
        {
            return false;
        }

        lease = created;
        return true;
    }

    public bool IsRouteDraining(string routeId, DateTimeOffset nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        List<SessionLease>? expiredDrainSessions = null;
        List<string>? expiredDrainRoutes = null;
        bool draining;

        lock (_sync)
        {
            SweepExpiredDrainsLocked(nowUtc, ref expiredDrainSessions, ref expiredDrainRoutes);
            draining = _drains.TryGetValue(routeId, out DateTimeOffset until) && nowUtc < until;
        }

        CancelSessionsAndSyncDrains(expiredDrainSessions, expiredDrainRoutes);
        return draining;
    }

    public void EnforceExpiredDrains()
    {
        DateTimeOffset nowUtc = _clock.UtcNow;
        List<SessionLease>? expiredDrainSessions = null;
        List<string>? expiredDrainRoutes = null;

        lock (_sync)
        {
            SweepExpiredDrainsLocked(nowUtc, ref expiredDrainSessions, ref expiredDrainRoutes);
        }

        CancelSessionsAndSyncDrains(expiredDrainSessions, expiredDrainRoutes);
    }

    public Task<bool> BeginDrainAsync(string routeId, TimeSpan duration, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);
        if (duration <= TimeSpan.Zero || duration > MaxDrainDuration)
        {
            throw new ArgumentOutOfRangeException(
                nameof(duration),
                duration,
                $"Drain duration must be greater than zero and at most {MaxDrainDuration.TotalSeconds} seconds.");
        }

        DateTimeOffset drainUntil = _clock.UtcNow.Add(duration);
        lock (_sync)
        {
            _drains[routeId] = drainUntil;
        }

        _routeRegistry?.UpdateDrainState(routeId, draining: true, drainUntil);
        return Task.FromResult(true);
    }

    public Task<bool> TerminateSessionAsync(Guid sessionId, string actorSid, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        SessionLease? target;
        lock (_sync)
        {
            _sessions.TryGetValue(sessionId, out target);
        }

        if (target is null)
        {
            return Task.FromResult(false);
        }

        target.Cancel();
        return Task.FromResult(true);
    }

    public Task RevokeByRouteAsync(string routeId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        CancelMatching(s => string.Equals(s.RouteId, routeId, StringComparison.Ordinal));
        return Task.CompletedTask;
    }

    public Task RevokeByFingerprintAsync(string fingerprintSha256, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprintSha256);

        string normalized = PolicyEngine.NormalizeFingerprint(fingerprintSha256);
        CancelMatching(s => string.Equals(s.FingerprintSha256, normalized, StringComparison.Ordinal));
        return Task.CompletedTask;
    }

    public Task RevokeByIdentityAsync(string identityId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(identityId);

        CancelMatching(s => string.Equals(s.IdentityId, identityId, StringComparison.Ordinal));
        return Task.CompletedTask;
    }

    public void RevokeFingerprintsImmediate(IReadOnlySet<string> normalizedFingerprints)
    {
        ArgumentNullException.ThrowIfNull(normalizedFingerprints);
        if (normalizedFingerprints.Count == 0)
        {
            return;
        }

        CancelMatching(s => s.FingerprintSha256 is not null && normalizedFingerprints.Contains(s.FingerprintSha256));
    }

    public void ApplyPolicyReload(
        PolicyReloadDiff diff,
        IReadOnlyList<IpCidr> newAllowedSourceCidrs,
        IReadOnlyDictionary<string, IReadOnlyList<IpCidr>> newRouteCidrs)
    {
        ArgumentNullException.ThrowIfNull(diff);
        ArgumentNullException.ThrowIfNull(newAllowedSourceCidrs);
        ArgumentNullException.ThrowIfNull(newRouteCidrs);

        if (!diff.HasAnyChanges)
        {
            return;
        }

        CancelMatching(session => ShouldCancelOnReload(session, diff, newAllowedSourceCidrs, newRouteCidrs));
    }

    public PagedResult<SessionSnapshot> ListSessions(int limit = 50, string? cursor = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, 200);

        (long Ticks, Guid Id)? after = DecodeCursor(cursor);

        List<SessionSnapshot> snapshots;
        lock (_sync)
        {
            snapshots = new List<SessionSnapshot>(_sessions.Count);
            foreach (SessionLease lease in _sessions.Values)
            {
                snapshots.Add(lease.ToSnapshot());
            }
        }

        snapshots.Sort(static (a, b) =>
        {
            int timeCompare = a.StartedAt.UtcTicks.CompareTo(b.StartedAt.UtcTicks);
            return timeCompare != 0 ? timeCompare : a.Id.CompareTo(b.Id);
        });

        var page = new List<SessionSnapshot>(Math.Min(limit, snapshots.Count));
        string? nextCursor = null;

        foreach (SessionSnapshot snapshot in snapshots)
        {
            if (after.HasValue)
            {
                long ticks = snapshot.StartedAt.UtcTicks;
                if (ticks < after.Value.Ticks ||
                    (ticks == after.Value.Ticks && snapshot.Id.CompareTo(after.Value.Id) <= 0))
                {
                    continue;
                }
            }

            if (page.Count < limit)
            {
                page.Add(snapshot);
            }
            else
            {
                nextCursor = EncodeCursor(page[^1].StartedAt.UtcTicks, page[^1].Id);
                break;
            }
        }

        return new PagedResult<SessionSnapshot>(page, nextCursor);
    }

    internal void RecordBytesUp(long bytes)
    {
        if (Volatile.Read(ref _totalBytesUp) < SessionLease.MaxSafeCounterValue)
        {
            Interlocked.Add(ref _totalBytesUp, Math.Min(bytes, SessionLease.MaxSafeCounterValue));
        }
    }

    internal void RecordBytesDown(long bytes)
    {
        if (Volatile.Read(ref _totalBytesDown) < SessionLease.MaxSafeCounterValue)
        {
            Interlocked.Add(ref _totalBytesDown, Math.Min(bytes, SessionLease.MaxSafeCounterValue));
        }
    }

    internal void ReleasePending() => Interlocked.Decrement(ref _pendingCount);

    internal void ReleaseSession(SessionLease lease)
    {
        lock (_sync)
        {
            if (!_sessions.Remove(lease.SessionId))
            {
                return;
            }

            if (_routeCounts.TryGetValue(lease.RouteId, out int routeCount))
            {
                if (routeCount <= 1)
                {
                    _routeCounts.Remove(lease.RouteId);
                }
                else
                {
                    _routeCounts[lease.RouteId] = routeCount - 1;
                }
            }

            if (lease.IdentityId is not null &&
                _identityCounts.TryGetValue(lease.IdentityId, out int identityCount))
            {
                if (identityCount <= 1)
                {
                    _identityCounts.Remove(lease.IdentityId);
                }
                else
                {
                    _identityCounts[lease.IdentityId] = identityCount - 1;
                }
            }
        }
    }

    private void CancelMatching(Func<SessionLease, bool> predicate)
    {
        List<SessionLease>? toCancel = null;

        lock (_sync)
        {
            foreach (SessionLease lease in _sessions.Values)
            {
                if (predicate(lease))
                {
                    toCancel ??= [];
                    toCancel.Add(lease);
                }
            }
        }

        if (toCancel is not null)
        {
            foreach (SessionLease lease in toCancel)
            {
                lease.Cancel();
            }
        }
    }

    private void SweepExpiredDrainsLocked(
        DateTimeOffset nowUtc,
        ref List<SessionLease>? sessionsToCancel,
        ref List<string>? expiredRoutes)
    {
        if (_drains.Count == 0)
        {
            return;
        }

        foreach ((string routeId, DateTimeOffset drainUntil) in _drains)
        {
            if (nowUtc >= drainUntil)
            {
                expiredRoutes ??= [];
                expiredRoutes.Add(routeId);
            }
        }

        if (expiredRoutes is null)
        {
            return;
        }

        foreach (string routeId in expiredRoutes)
        {
            _drains.Remove(routeId);

            foreach (SessionLease lease in _sessions.Values)
            {
                if (string.Equals(lease.RouteId, routeId, StringComparison.Ordinal))
                {
                    sessionsToCancel ??= [];
                    sessionsToCancel.Add(lease);
                }
            }
        }
    }

    private void CancelSessionsAndSyncDrains(List<SessionLease>? sessionsToCancel, List<string>? expiredRoutes)
    {
        if (sessionsToCancel is not null)
        {
            foreach (SessionLease lease in sessionsToCancel)
            {
                lease.Cancel();
            }
        }

        if (expiredRoutes is not null && _routeRegistry is not null)
        {
            foreach (string routeId in expiredRoutes)
            {
                _routeRegistry.UpdateDrainState(routeId, draining: false, drainUntilUtc: null);
            }
        }
    }

    private static bool ShouldCancelOnReload(
        SessionLease session,
        PolicyReloadDiff diff,
        IReadOnlyList<IpCidr> newAllowedSourceCidrs,
        IReadOnlyDictionary<string, IReadOnlyList<IpCidr>> newRouteCidrs)
    {
        if (diff.DisabledOrDeletedRouteIds.Contains(session.RouteId))
        {
            return true;
        }

        if (session.IdentityId is not null && diff.RevokedIdentityIds.Contains(session.IdentityId))
        {
            return true;
        }

        if (session.FingerprintSha256 is not null && diff.RevokedFingerprints.Contains(session.FingerprintSha256))
        {
            return true;
        }

        if (session.IdentityId is not null &&
            diff.RevokedIdentityRouteGrants.Contains(new IdentityRouteGrant(session.IdentityId, session.RouteId)))
        {
            return true;
        }

        if (diff.SourceCidrsTightened &&
            (session.SourceIp is null || !IsAddressAllowed(session.SourceIp, newAllowedSourceCidrs)))
        {
            return true;
        }

        if (diff.TightenedRouteTargetCidrIds.Contains(session.RouteId))
        {
            if (!newRouteCidrs.TryGetValue(session.RouteId, out IReadOnlyList<IpCidr>? routeCidrs) ||
                !TryExtractTargetIp(session.TargetEndpoint, out IPAddress? targetIp) ||
                !IsAddressAllowed(targetIp!, routeCidrs))
            {
                return true;
            }
        }

        if (diff.ChangedTargetRouteIds.Contains(session.RouteId) &&
            session.State == SessionState.Connecting)
        {
            return true;
        }

        return false;
    }

    private static bool IsAddressAllowed(IPAddress address, IReadOnlyList<IpCidr> cidrs)
    {
        foreach (IpCidr cidr in cidrs)
        {
            if (cidr.Contains(address))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryExtractTargetIp(string? targetEndpoint, out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrWhiteSpace(targetEndpoint))
        {
            return false;
        }

        if (IPEndPoint.TryParse(targetEndpoint, out IPEndPoint? endpoint))
        {
            address = IpCidr.NormalizeAddress(endpoint.Address);
            return true;
        }

        if (IPAddress.TryParse(targetEndpoint, out IPAddress? parsed))
        {
            address = IpCidr.NormalizeAddress(parsed);
            return true;
        }

        return false;
    }

    private static string EncodeCursor(long utcTicks, Guid id)
    {
        string raw = string.Create(CultureInfo.InvariantCulture, $"{utcTicks}:{id:N}");
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
    }

    private static (long Ticks, Guid Id)? DecodeCursor(string? cursor)
    {
        if (string.IsNullOrEmpty(cursor))
        {
            return null;
        }

        try
        {
            string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(cursor));
            int sep = decoded.IndexOf(':', StringComparison.Ordinal);
            if (sep <= 0 || sep == decoded.Length - 1)
            {
                throw new ArgumentException("Invalid session pagination cursor.", nameof(cursor));
            }

            if (!long.TryParse(decoded.AsSpan(0, sep), NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks) ||
                !Guid.TryParseExact(decoded.AsSpan(sep + 1), "N", out Guid id))
            {
                throw new ArgumentException("Invalid session pagination cursor.", nameof(cursor));
            }

            return (ticks, id);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid session pagination cursor.", nameof(cursor), ex);
        }
    }

    private sealed class PendingLease(SessionRegistry registry) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                registry.ReleasePending();
            }
        }
    }
}
