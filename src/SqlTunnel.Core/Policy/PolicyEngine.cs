namespace SqlTunnel.Core.Policy;

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Net;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Sessions;

/// <summary>
/// Lock-free immutable-snapshot policy store with async reader/writer barrier and surgical live-reload revocation.
/// </summary>
public sealed class PolicyEngine : IPolicyStore
{
    private readonly IClock _clock;
    private readonly ISessionRegistry? _sessionRegistry;
    private readonly IRouteRegistry? _routeRegistry;
    private readonly ICircuitBreakerRegistry? _circuitBreakerRegistry;
    private readonly Action<PolicyReloadDiff>? _onPolicyReload;
    private readonly AsyncPolicyBarrier _barrier = new();
    private readonly Lock _publishSync = new();

    private PolicyState? _state;
    private ImmutableHashSet<string> _revokedFingerprints = ImmutableHashSet<string>.Empty.WithComparer(StringComparer.Ordinal);

    public PolicyEngine(
        ISessionRegistry? sessionRegistry = null,
        IRouteRegistry? routeRegistry = null,
        ICircuitBreakerRegistry? circuitBreakerRegistry = null,
        IClock? clock = null,
        Action<PolicyReloadDiff>? onPolicyReload = null)
    {
        _sessionRegistry = sessionRegistry;
        _routeRegistry = routeRegistry;
        _circuitBreakerRegistry = circuitBreakerRegistry;
        _clock = clock ?? SystemClock.Instance;
        _onPolicyReload = onPolicyReload;
    }

    public long CurrentGeneration => Volatile.Read(ref _state)?.Snapshot.Generation ?? 0;

    public TunnelConfig? CurrentConfig => Volatile.Read(ref _state)?.Snapshot.Config;

    public PolicySnapshot? GetSnapshot() => Volatile.Read(ref _state)?.Snapshot;

    public IReadOnlySet<string> GetAllowedClientFingerprints() =>
        Volatile.Read(ref _state)?.AllowedClientFingerprints ?? FrozenSet<string>.Empty;

    public bool IsRouteEnabled(string routeId)
    {
        if (string.IsNullOrWhiteSpace(routeId))
        {
            return false;
        }

        PolicyState? state = Volatile.Read(ref _state);
        return state is not null &&
               state.Routes.TryGetValue(routeId, out RouteEntry? route) &&
               route.Enabled;
    }

    public bool TryGetRouteTarget(string routeId, out RouteTargetSnapshot? target)
    {
        target = null;
        if (string.IsNullOrWhiteSpace(routeId))
        {
            return false;
        }

        PolicyState? state = Volatile.Read(ref _state);
        if (state is null || !state.Routes.TryGetValue(routeId, out RouteEntry? route) || !route.Enabled || route.Target is null)
        {
            return false;
        }

        target = route.Target;
        return true;
    }

    public bool TryAuthorizeIdentity(string fingerprintSha256, string routeId, out string? identityId)
    {
        identityId = null;
        if (string.IsNullOrWhiteSpace(fingerprintSha256) || string.IsNullOrWhiteSpace(routeId))
        {
            return false;
        }

        string normalizedFingerprint = NormalizeFingerprint(fingerprintSha256);
        if (IsFingerprintRevoked(normalizedFingerprint))
        {
            return false;
        }

        PolicyState? state = Volatile.Read(ref _state);
        if (state is null)
        {
            return false;
        }

        if (!state.Routes.TryGetValue(routeId, out RouteEntry? route) || !route.Enabled)
        {
            return false;
        }

        if (!state.IdentitiesByFingerprint.TryGetValue(normalizedFingerprint, out IdentityEntry? identity) ||
            !identity.Enabled ||
            !identity.AllowedRouteIds.Contains(routeId))
        {
            return false;
        }

        identityId = identity.Id;
        return true;
    }

    public bool IsFingerprintRevoked(string fingerprintSha256)
    {
        if (string.IsNullOrWhiteSpace(fingerprintSha256))
        {
            return true;
        }

        string normalized = NormalizeFingerprint(fingerprintSha256);
        return Volatile.Read(ref _revokedFingerprints).Contains(normalized);
    }

    public bool IsSourceAddressAllowed(IPAddress sourceAddress)
    {
        ArgumentNullException.ThrowIfNull(sourceAddress);

        PolicyState? state = Volatile.Read(ref _state);
        if (state is null || state.AllowedSourceCidrs.Count == 0)
        {
            return false;
        }

        foreach (IpCidr cidr in state.AllowedSourceCidrs)
        {
            if (cidr.Contains(sourceAddress))
            {
                return true;
            }
        }

        return false;
    }

    public PolicyAuthorizationResult AuthorizeConnection(
        IPAddress sourceIp,
        string fingerprintSha256,
        string routeId,
        bool checkCircuitBreakerAttempt = true)
    {
        ArgumentNullException.ThrowIfNull(sourceIp);
        return AuthorizeConnectionCore(
            sourceIp,
            fingerprintSha256,
            routeId,
            checkCircuitBreakerAttempt,
            expectedGeneration: null);
    }

    public PolicyAuthorizationResult AuthorizeConnection(
        IPAddress? sourceIp,
        string fingerprintSha256,
        string routeId,
        bool checkCircuitBreakerAttempt,
        long? expectedGeneration) =>
        AuthorizeConnectionCore(
            sourceIp,
            fingerprintSha256,
            routeId,
            checkCircuitBreakerAttempt,
            expectedGeneration);

    private PolicyAuthorizationResult AuthorizeConnectionCore(
        IPAddress? sourceIp,
        string fingerprintSha256,
        string routeId,
        bool checkCircuitBreakerAttempt,
        long? expectedGeneration)
    {
        PolicyState? state = Volatile.Read(ref _state);
        if (state is null)
        {
            return PolicyAuthorizationResult.Denied(0, ErrorCode.RouteDenied, "Policy snapshot has not been published.");
        }

        long generation = state.Snapshot.Generation;

        if (expectedGeneration.HasValue && generation != expectedGeneration.Value)
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Policy generation changed.");
        }

        if (sourceIp is not null && !IsAddressInList(sourceIp, state.AllowedSourceCidrs))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.AccessDenied, "Source IP is not in allowedSourceCidrs.");
        }

        if (string.IsNullOrWhiteSpace(fingerprintSha256) || string.IsNullOrWhiteSpace(routeId))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Route or identity denied.");
        }

        string normalizedFingerprint = NormalizeFingerprint(fingerprintSha256);
        if (Volatile.Read(ref _revokedFingerprints).Contains(normalizedFingerprint))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Route or identity denied.");
        }

        if (!state.Routes.TryGetValue(routeId, out RouteEntry? route) ||
            !route.Enabled ||
            route.Target is null ||
            !state.IdentitiesByFingerprint.TryGetValue(normalizedFingerprint, out IdentityEntry? identity) ||
            !identity.Enabled ||
            !identity.AllowedRouteIds.Contains(routeId))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Route or identity denied.");
        }

        DateTimeOffset nowUtc = _clock.UtcNow;
        if (IsDraining(routeId, nowUtc))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.CapacityExceeded, "Route is currently draining.");
        }

        if (_circuitBreakerRegistry is not null &&
            IsCircuitBreakerActive(state.Snapshot.EffectiveFeatures))
        {
            bool allowedByBreaker = checkCircuitBreakerAttempt
                ? _circuitBreakerRegistry.AllowAttempt(routeId, nowUtc)
                : _circuitBreakerRegistry.GetState(routeId).Status != CircuitBreakerStatus.Open;

            if (!allowedByBreaker)
            {
                return PolicyAuthorizationResult.Denied(generation, ErrorCode.CircuitOpen, "Route circuit breaker is open.");
            }
        }

        return PolicyAuthorizationResult.Allowed(generation, identity.Id, route.Target);
    }

    public ValueTask<IDisposable> AcquireReadBarrierAsync(CancellationToken cancellationToken) =>
        _barrier.AcquireReadAsync(cancellationToken);

    public ValueTask<IDisposable> AcquireWriteBarrierAsync(CancellationToken cancellationToken) =>
        _barrier.AcquireWriteAsync(cancellationToken);

    public void Publish(TunnelConfig config, long generation)
    {
        ArgumentNullException.ThrowIfNull(config);

        PolicyState? previousState;
        PolicyState nextState;
        PolicyReloadDiff? diff = null;

        lock (_publishSync)
        {
            previousState = _state;
            long currentGeneration = previousState?.Snapshot.Generation ?? 0;
            if (generation <= currentGeneration)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(generation),
                    generation,
                    $"Policy generation must be strictly greater than current generation {currentGeneration}.");
            }

            nextState = BuildState(config, generation);

            if (previousState is not null &&
                previousState.Snapshot.Config is GatewayConfig &&
                config is GatewayConfig)
            {
                diff = ComputeDiff(previousState, nextState);
            }

            Interlocked.Exchange(ref _state, nextState);
        }

        if (_routeRegistry is RouteRegistry concreteRouteRegistry)
        {
            concreteRouteRegistry.SyncFromConfig(config);
        }

        if (_circuitBreakerRegistry is CircuitBreakerRegistry concreteBreaker)
        {
            if (config.Features.CircuitBreaker)
            {
                concreteBreaker.SetEnabled(true);
            }

            if (config is GatewayConfig)
            {
                concreteBreaker.PruneRoutes(nextState.RouteIds);
            }
        }

        if (_sessionRegistry is SessionRegistry concreteSessions)
        {
            concreteSessions.UpdateLimits(config.Limits.MaxSessions, config.Limits.MaxPending, config.Limits.MaxPerIdentity);
        }

        if (diff is not null)
        {
            ApplyReloadRevocations(diff, nextState);
            _onPolicyReload?.Invoke(diff);
        }
    }

    public void MarkSecurityRevoked(IReadOnlyCollection<string> revokedFingerprints)
    {
        ArgumentNullException.ThrowIfNull(revokedFingerprints);

        HashSet<string>? normalizedSet = NormalizeFingerprintSet(revokedFingerprints);
        if (normalizedSet is null)
        {
            return;
        }

        ImmutableInterlocked.Update(
            ref _revokedFingerprints,
            static (current, toAdd) => current.Union(toAdd),
            normalizedSet);

        CancelSessionsForFingerprints(normalizedSet);
    }

    public void ClearSecurityRevoked(IReadOnlyCollection<string> fingerprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);

        HashSet<string>? normalizedSet = NormalizeFingerprintSet(fingerprints);
        if (normalizedSet is null)
        {
            return;
        }

        ImmutableInterlocked.Update(
            ref _revokedFingerprints,
            static (current, toRemove) => current.Except(toRemove),
            normalizedSet);
    }

    public void ClearAllSecurityRevocations()
    {
        Interlocked.Exchange(
            ref _revokedFingerprints,
            ImmutableHashSet<string>.Empty.WithComparer(StringComparer.Ordinal));
    }

    public void DisconnectTransientRevalidationFailure(IReadOnlyCollection<string> fingerprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);

        HashSet<string>? normalizedSet = NormalizeFingerprintSet(fingerprints);
        if (normalizedSet is null)
        {
            return;
        }

        CancelSessionsForFingerprints(normalizedSet);
    }

    private static HashSet<string>? NormalizeFingerprintSet(IReadOnlyCollection<string> fingerprints)
    {
        if (fingerprints.Count == 0)
        {
            return null;
        }

        var normalizedSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string fp in fingerprints)
        {
            if (!string.IsNullOrWhiteSpace(fp))
            {
                normalizedSet.Add(NormalizeFingerprint(fp));
            }
        }

        return normalizedSet.Count == 0 ? null : normalizedSet;
    }

    private void CancelSessionsForFingerprints(HashSet<string> normalizedSet)
    {
        if (_sessionRegistry is SessionRegistry concreteSessions)
        {
            concreteSessions.RevokeFingerprintsImmediate(normalizedSet);
        }
        else if (_sessionRegistry is not null)
        {
            foreach (string fp in normalizedSet)
            {
                ObserveRevocationTask(_sessionRegistry.RevokeByFingerprintAsync(fp, CancellationToken.None));
            }
        }
    }

    private bool IsDraining(string routeId, DateTimeOffset nowUtc)
    {
        if (_sessionRegistry is not null && _sessionRegistry.IsRouteDraining(routeId, nowUtc))
        {
            return true;
        }

        if (_routeRegistry is not null)
        {
            RouteRuntimeStatus? status = _routeRegistry.GetRoute(routeId);
            if (status is { Draining: true } && (!status.DrainUntil.HasValue || nowUtc < status.DrainUntil.Value))
            {
                return true;
            }
        }

        return false;
    }

    private bool IsCircuitBreakerActive(FeaturesConfig effectiveFeatures) =>
        effectiveFeatures.CircuitBreaker ||
        (_circuitBreakerRegistry is CircuitBreakerRegistry concrete && concrete.IsEnabled);

    private void ApplyReloadRevocations(PolicyReloadDiff diff, PolicyState nextState)
    {
        if (_sessionRegistry is null || !diff.HasAnyChanges)
        {
            return;
        }

        if (_sessionRegistry is SessionRegistry concreteSessions)
        {
            Dictionary<string, IReadOnlyList<IpCidr>> routeCidrs = new(StringComparer.Ordinal);
            foreach ((string routeId, RouteEntry entry) in nextState.Routes)
            {
                routeCidrs[routeId] = entry.AllowedCidrs;
            }

            concreteSessions.ApplyPolicyReload(diff, nextState.AllowedSourceCidrs, routeCidrs);
            return;
        }

        foreach (string routeId in diff.DisabledOrDeletedRouteIds)
        {
            ObserveRevocationTask(_sessionRegistry.RevokeByRouteAsync(routeId, CancellationToken.None));
        }

        foreach (string identityId in diff.RevokedIdentityIds)
        {
            ObserveRevocationTask(_sessionRegistry.RevokeByIdentityAsync(identityId, CancellationToken.None));
        }

        foreach (string fp in diff.RevokedFingerprints)
        {
            ObserveRevocationTask(_sessionRegistry.RevokeByFingerprintAsync(fp, CancellationToken.None));
        }

        foreach (IdentityRouteGrant grant in diff.RevokedIdentityRouteGrants)
        {
            ObserveRevocationTask(_sessionRegistry.RevokeByIdentityAsync(grant.IdentityId, CancellationToken.None));
        }
    }

    private static void ObserveRevocationTask(Task task)
    {
        if (task.IsCompletedSuccessfully)
        {
            return;
        }

        _ = task.ContinueWith(
            static t => { _ = t.Exception; },
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static PolicyState BuildState(TunnelConfig config, long generation)
    {
        var snapshot = new PolicySnapshot(
            generation,
            config.Revision,
            config.Role,
            config.Features,
            config);

        if (config is GatewayConfig gateway)
        {
            var sourceCidrs = ParseCidrs(gateway.Listener.AllowedSourceCidrs);
            var routes = new Dictionary<string, RouteEntry>(gateway.Routes.Count, StringComparer.Ordinal);
            foreach (RouteConfig route in gateway.Routes)
            {
                var target = new RouteTargetSnapshot(
                    route.Id,
                    route.Host,
                    route.Port,
                    route.AllowedCidrs,
                    route.Protected,
                    route.Quota);

                routes[route.Id] = new RouteEntry(
                    route.Id,
                    route.Enabled,
                    route.Host,
                    route.Port,
                    ParseCidrs(route.AllowedCidrs),
                    target);
            }

            var identitiesById = new Dictionary<string, IdentityEntry>(gateway.Identities.Count, StringComparer.Ordinal);
            var identitiesByFp = new Dictionary<string, IdentityEntry>(StringComparer.Ordinal);
            var allowedClientFingerprints = new HashSet<string>(StringComparer.Ordinal);

            foreach (IdentityConfig identity in gateway.Identities)
            {
                var fps = new HashSet<string>(StringComparer.Ordinal);
                foreach (string fp in identity.Fingerprints)
                {
                    if (string.IsNullOrWhiteSpace(fp))
                    {
                        continue;
                    }

                    string normalizedFp = NormalizeFingerprint(fp);
                    fps.Add(normalizedFp);
                    if (identity.Enabled)
                    {
                        allowedClientFingerprints.Add(normalizedFp);
                    }
                }

                var allowedRoutes = new HashSet<string>(identity.AllowedRouteIds, StringComparer.Ordinal);
                var entry = new IdentityEntry(
                    identity.Id,
                    identity.Enabled,
                    fps.ToFrozenSet(StringComparer.Ordinal),
                    allowedRoutes.ToFrozenSet(StringComparer.Ordinal));

                identitiesById[identity.Id] = entry;
                foreach (string fp in entry.Fingerprints)
                {
                    identitiesByFp[fp] = entry;
                }
            }

            FrozenDictionary<string, RouteEntry> frozenRoutes = routes.ToFrozenDictionary(StringComparer.Ordinal);
            return new PolicyState(
                snapshot,
                sourceCidrs,
                frozenRoutes,
                routes.Keys.ToFrozenSet(StringComparer.Ordinal),
                identitiesById.ToFrozenDictionary(StringComparer.Ordinal),
                identitiesByFp.ToFrozenDictionary(StringComparer.Ordinal),
                allowedClientFingerprints.ToFrozenSet(StringComparer.Ordinal));
        }

        if (config is ClientConfig client)
        {
            var routes = new Dictionary<string, RouteEntry>(client.Mappings.Count, StringComparer.Ordinal);
            foreach (MappingConfig mapping in client.Mappings)
            {
                routes[mapping.Id] = new RouteEntry(
                    mapping.Id,
                    mapping.Enabled,
                    mapping.BindAddress,
                    mapping.LocalPort,
                    [],
                    null);
            }

            FrozenDictionary<string, RouteEntry> frozenRoutes = routes.ToFrozenDictionary(StringComparer.Ordinal);
            return new PolicyState(
                snapshot,
                [],
                frozenRoutes,
                routes.Keys.ToFrozenSet(StringComparer.Ordinal),
                FrozenDictionary<string, IdentityEntry>.Empty,
                FrozenDictionary<string, IdentityEntry>.Empty,
                FrozenSet<string>.Empty);
        }

        throw new ArgumentException($"Unsupported configuration type '{config.GetType().Name}'.", nameof(config));
    }

    private static PolicyReloadDiff ComputeDiff(PolicyState oldState, PolicyState newState)
    {
        var revokedIdentityIds = new HashSet<string>(StringComparer.Ordinal);
        var revokedFingerprints = new HashSet<string>(StringComparer.Ordinal);
        var revokedGrants = new HashSet<IdentityRouteGrant>();
        var disabledOrDeletedRoutes = new HashSet<string>(StringComparer.Ordinal);
        var tightenedRouteTargetCidrs = new HashSet<string>(StringComparer.Ordinal);
        var newRouteTargetCidrs = new Dictionary<string, IReadOnlyList<IpCidr>>(StringComparer.Ordinal);
        var changedTargetRoutes = new HashSet<string>(StringComparer.Ordinal);

        foreach ((string fp, IdentityEntry oldIdentity) in oldState.IdentitiesByFingerprint)
        {
            if (!oldIdentity.Enabled)
            {
                continue;
            }

            if (!newState.IdentitiesByFingerprint.TryGetValue(fp, out IdentityEntry? newIdentity) ||
                !newIdentity.Enabled)
            {
                revokedFingerprints.Add(fp);
            }
        }

        foreach ((string id, IdentityEntry oldIdentity) in oldState.IdentitiesById)
        {
            if (!oldIdentity.Enabled)
            {
                continue;
            }

            if (!newState.IdentitiesById.TryGetValue(id, out IdentityEntry? newIdentity) ||
                !newIdentity.Enabled)
            {
                revokedIdentityIds.Add(id);
                continue;
            }

            foreach (string oldRouteId in oldIdentity.AllowedRouteIds)
            {
                if (!newIdentity.AllowedRouteIds.Contains(oldRouteId))
                {
                    revokedGrants.Add(new IdentityRouteGrant(id, oldRouteId));
                }
            }
        }

        foreach ((string routeId, RouteEntry oldRoute) in oldState.Routes)
        {
            if (!oldRoute.Enabled)
            {
                continue;
            }

            if (!newState.Routes.TryGetValue(routeId, out RouteEntry? newRoute) || !newRoute.Enabled)
            {
                disabledOrDeletedRoutes.Add(routeId);
                continue;
            }

            if (IpCidr.AreCidrsTightened(oldRoute.AllowedCidrs, newRoute.AllowedCidrs))
            {
                tightenedRouteTargetCidrs.Add(routeId);
                newRouteTargetCidrs[routeId] = newRoute.AllowedCidrs;
            }

            if (!string.Equals(oldRoute.Host, newRoute.Host, StringComparison.OrdinalIgnoreCase) ||
                oldRoute.Port != newRoute.Port)
            {
                changedTargetRoutes.Add(routeId);
            }
        }

        bool sourceCidrsTightened = IpCidr.AreCidrsTightened(
            oldState.AllowedSourceCidrs,
            newState.AllowedSourceCidrs);

        return new PolicyReloadDiff(
            oldState.Snapshot.Generation,
            newState.Snapshot.Generation,
            revokedIdentityIds,
            revokedFingerprints,
            revokedGrants,
            disabledOrDeletedRoutes,
            sourceCidrsTightened,
            newState.AllowedSourceCidrs,
            tightenedRouteTargetCidrs,
            newRouteTargetCidrs,
            changedTargetRoutes);
    }

    private static ImmutableArray<IpCidr> ParseCidrs(IReadOnlyList<string> rawCidrs)
    {
        ImmutableArray<IpCidr>.Builder builder = ImmutableArray.CreateBuilder<IpCidr>(rawCidrs.Count);
        foreach (string raw in rawCidrs)
        {
            if (IpCidr.TryParse(raw, out IpCidr cidr))
            {
                builder.Add(cidr);
            }
        }

        return builder.ToImmutable();
    }

    private static bool IsAddressInList(IPAddress address, IReadOnlyList<IpCidr> cidrs)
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

    internal static string NormalizeFingerprint(string fingerprintSha256)
    {
        ReadOnlySpan<char> trimmed = fingerprintSha256.AsSpan().Trim();
        if (trimmed.Length == fingerprintSha256.Length)
        {
            bool hasLower = false;
            foreach (char c in trimmed)
            {
                if (char.IsLower(c))
                {
                    hasLower = true;
                    break;
                }
            }

            if (!hasLower)
            {
                return fingerprintSha256;
            }
        }

        if (trimmed.Length <= 128)
        {
            Span<char> buffer = stackalloc char[trimmed.Length];
            trimmed.ToUpperInvariant(buffer);
            return new string(buffer);
        }

        return trimmed.ToString().ToUpperInvariant();
    }

    private sealed record RouteEntry(
        string Id,
        bool Enabled,
        string Host,
        int Port,
        IReadOnlyList<IpCidr> AllowedCidrs,
        RouteTargetSnapshot? Target);

    private sealed record IdentityEntry(
        string Id,
        bool Enabled,
        FrozenSet<string> Fingerprints,
        FrozenSet<string> AllowedRouteIds);

    private sealed record PolicyState(
        PolicySnapshot Snapshot,
        IReadOnlyList<IpCidr> AllowedSourceCidrs,
        FrozenDictionary<string, RouteEntry> Routes,
        FrozenSet<string> RouteIds,
        FrozenDictionary<string, IdentityEntry> IdentitiesById,
        FrozenDictionary<string, IdentityEntry> IdentitiesByFingerprint,
        FrozenSet<string> AllowedClientFingerprints);

    /// <summary>
    /// Writer-preferring asynchronous reader-writer barrier with cancellation support.
    /// </summary>
    private sealed class AsyncPolicyBarrier
    {
        private readonly Lock _sync = new();
        private readonly Queue<Waiter> _waitingWriters = new();
        private readonly Queue<Waiter> _waitingReaders = new();
        private int _activeReaders;
        private bool _writerActive;

        public ValueTask<IDisposable> AcquireReadAsync(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<IDisposable>(cancellationToken);
            }

            lock (_sync)
            {
                if (!_writerActive && _waitingWriters.Count == 0)
                {
                    _activeReaders++;
                    return ValueTask.FromResult<IDisposable>(new Releaser(this, isWrite: false));
                }

                var waiter = new Waiter(isWrite: false);
                _waitingReaders.Enqueue(waiter);
                waiter.AttachCancellation(cancellationToken);
                return new ValueTask<IDisposable>(waiter.Completion.Task);
            }
        }

        public ValueTask<IDisposable> AcquireWriteAsync(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<IDisposable>(cancellationToken);
            }

            lock (_sync)
            {
                if (!_writerActive && _activeReaders == 0)
                {
                    _writerActive = true;
                    return ValueTask.FromResult<IDisposable>(new Releaser(this, isWrite: true));
                }

                var waiter = new Waiter(isWrite: true);
                _waitingWriters.Enqueue(waiter);
                waiter.AttachCancellation(cancellationToken);
                return new ValueTask<IDisposable>(waiter.Completion.Task);
            }
        }

        private void Release(bool isWrite)
        {
            List<Waiter>? toGrant = null;

            lock (_sync)
            {
                if (isWrite)
                {
                    _writerActive = false;
                }
                else
                {
                    _activeReaders--;
                }

                if (_activeReaders == 0 && !_writerActive)
                {
                    while (_waitingWriters.TryDequeue(out Waiter? nextWriter))
                    {
                        if (nextWriter.TryMarkGranted())
                        {
                            _writerActive = true;
                            toGrant = [nextWriter];
                            break;
                        }
                    }

                    if (!_writerActive && _waitingReaders.Count > 0)
                    {
                        toGrant = new List<Waiter>(_waitingReaders.Count);
                        while (_waitingReaders.TryDequeue(out Waiter? nextReader))
                        {
                            if (nextReader.TryMarkGranted())
                            {
                                _activeReaders++;
                                toGrant.Add(nextReader);
                            }
                        }
                    }
                }
            }

            if (toGrant is not null)
            {
                foreach (Waiter waiter in toGrant)
                {
                    waiter.Complete(this);
                }
            }
        }

        private sealed class Waiter(bool isWrite)
        {
            private CancellationTokenRegistration _registration;
            private int _state; // 0 = pending, 1 = granted, 2 = cancelled

            public bool IsWrite { get; } = isWrite;

            public TaskCompletionSource<IDisposable> Completion { get; } =
                new(TaskCreationOptions.RunContinuationsAsynchronously);

            public void AttachCancellation(CancellationToken cancellationToken)
            {
                if (!cancellationToken.CanBeCanceled)
                {
                    return;
                }

                CancellationTokenRegistration reg = cancellationToken.Register(
                    static state => ((Waiter)state!).TryCancel(),
                    this);

                _registration = reg;
                Interlocked.MemoryBarrier();
                if (Volatile.Read(ref _state) != 0)
                {
                    reg.Dispose();
                }
            }

            public bool TryMarkGranted() => Interlocked.CompareExchange(ref _state, 1, 0) == 0;

            public void Complete(AsyncPolicyBarrier barrier)
            {
                _registration.Dispose();
                Completion.TrySetResult(new Releaser(barrier, IsWrite));
            }

            private void TryCancel()
            {
                if (Interlocked.CompareExchange(ref _state, 2, 0) == 0)
                {
                    _registration.Dispose();
                    Completion.TrySetCanceled();
                }
            }
        }

        private sealed class Releaser(AsyncPolicyBarrier barrier, bool isWrite) : IDisposable
        {
            private int _disposed;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    barrier.Release(isWrite);
                }
            }
        }
    }
}
