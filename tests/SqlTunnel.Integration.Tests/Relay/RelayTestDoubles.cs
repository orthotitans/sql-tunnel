namespace SqlTunnel.Integration.Tests.Relay;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Relay;

internal sealed class TestDnsResolver : IDnsResolver
{
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve;

    public TestDnsResolver(Func<string, CancellationToken, Task<IPAddress[]>> resolve)
    {
        _resolve = resolve;
    }

    public int CallCount { get; private set; }

    public Task<IPAddress[]> ResolveAsync(string canonicalHost, CancellationToken cancellationToken)
    {
        CallCount++;
        return _resolve(canonicalHost, cancellationToken);
    }
}

internal sealed class SocketAuthenticatedDuplex : IAuthenticatedDuplex
{
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private int _disposed;

    public SocketAuthenticatedDuplex(
        Socket socket,
        string? peerIdentityId = "id-1",
        string? peerFingerprintSha256 = "AABBCCDD",
        TransportKind transport = TransportKind.TcpTls,
        IPAddress? remoteAddressOverride = null)
    {
        _socket = socket;
        _stream = new NetworkStream(socket, ownsSocket: true);
        ConnectionId = Guid.NewGuid();
        PeerIdentityId = peerIdentityId;
        PeerFingerprintSha256 = peerFingerprintSha256;
        var remote = socket.RemoteEndPoint as IPEndPoint;
        RemoteAddress = remoteAddressOverride ?? remote?.Address ?? IPAddress.Loopback;
        RemotePort = remote?.Port ?? 0;
        Transport = transport;
    }

    public Guid ConnectionId { get; }

    public string? PeerIdentityId { get; }

    public string? PeerFingerprintSha256 { get; }

    public IPAddress RemoteAddress { get; }

    public int RemotePort { get; }

    public TransportKind Transport { get; }

    public Stream Stream => _stream;

    public bool WritesCompleted { get; private set; }

    public Task CompleteWritesAsync(CancellationToken cancellationToken)
    {
        WritesCompleted = true;
        try
        {
            _socket.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        return Task.CompletedTask;
    }

    public void Abort()
    {
        try
        {
            _socket.Close(0);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stream.DisposeAsync().ConfigureAwait(false);
    }

    public static async Task<(SocketAuthenticatedDuplex Client, SocketAuthenticatedDuplex Server)> CreateConnectedPairAsync(
        string? peerIdentityId = "id-1",
        string? peerFingerprintSha256 = "AABBCCDD",
        IPAddress? serverObservedRemoteAddress = null)
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        var endpoint = (IPEndPoint)listener.LocalEndPoint!;

        var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        Task connectTask = clientSocket.ConnectAsync(endpoint);
        Socket serverSocket = await listener.AcceptAsync().ConfigureAwait(false);
        await connectTask.ConfigureAwait(false);

        clientSocket.NoDelay = true;
        serverSocket.NoDelay = true;

        return (
            new SocketAuthenticatedDuplex(clientSocket, peerIdentityId, peerFingerprintSha256),
            new SocketAuthenticatedDuplex(serverSocket, peerIdentityId, peerFingerprintSha256, remoteAddressOverride: serverObservedRemoteAddress));
    }
}

internal sealed class StubPolicyStore : IPolicyStore, IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly HashSet<string> _revokedFingerprints = new(StringComparer.OrdinalIgnoreCase);
    private TunnelConfig? _config;
    private long _generation = 1;

    public StubPolicyStore(TunnelConfig? initialConfig = null, long generation = 1)
    {
        _config = initialConfig;
        _generation = generation;
    }

    public long CurrentGeneration => Volatile.Read(ref _generation);

    public TunnelConfig? CurrentConfig => Volatile.Read(ref _config);

    public PolicySnapshot? GetSnapshot()
    {
        TunnelConfig? cfg = CurrentConfig;
        if (cfg is null)
        {
            return null;
        }

        return new PolicySnapshot(CurrentGeneration, cfg.Revision, cfg.Role, cfg.Features, cfg);
    }

    public bool IsRouteEnabled(string routeId)
    {
        if (CurrentConfig is GatewayConfig gw)
        {
            return gw.Routes.Any(r => string.Equals(r.Id, routeId, StringComparison.Ordinal) && r.Enabled);
        }

        return false;
    }

    public bool TryGetRouteTarget(string routeId, out RouteTargetSnapshot? target)
    {
        if (CurrentConfig is GatewayConfig gw)
        {
            RouteConfig? route = gw.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.Ordinal));
            if (route is not null)
            {
                target = new RouteTargetSnapshot(route.Id, route.Host, route.Port, route.AllowedCidrs, route.Protected, route.Quota);
                return true;
            }
        }

        target = null;
        return false;
    }

    public bool TryAuthorizeIdentity(string fingerprintSha256, string routeId, out string? identityId)
    {
        if (CurrentConfig is GatewayConfig gw && !_revokedFingerprints.Contains(fingerprintSha256))
        {
            foreach (IdentityConfig identity in gw.Identities)
            {
                if (identity.Enabled &&
                    identity.Fingerprints.Any(fp => string.Equals(fp, fingerprintSha256, StringComparison.OrdinalIgnoreCase)) &&
                    identity.AllowedRouteIds.Contains(routeId, StringComparer.Ordinal))
                {
                    identityId = identity.Id;
                    return true;
                }
            }
        }

        identityId = null;
        return false;
    }

    public bool IsFingerprintRevoked(string fingerprintSha256) =>
        _revokedFingerprints.Contains(fingerprintSha256);

    public async ValueTask<IDisposable> AcquireReadBarrierAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Releaser(_gate);
    }

    public async ValueTask<IDisposable> AcquireWriteBarrierAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Releaser(_gate);
    }

    public void Publish(TunnelConfig config, long generation)
    {
        Volatile.Write(ref _config, config);
        Interlocked.Exchange(ref _generation, generation);
    }

    public void MarkSecurityRevoked(IReadOnlyCollection<string> revokedFingerprints)
    {
        foreach (string fp in revokedFingerprints)
        {
            _revokedFingerprints.Add(fp);
        }

        Interlocked.Increment(ref _generation);
    }

    public void Dispose() => _gate.Dispose();

    private sealed class Releaser(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }
}

internal sealed class StubRouteRegistry : IRouteRegistry
{
    private readonly ConcurrentDictionary<string, RouteRuntimeStatus> _routes = new(StringComparer.Ordinal);

    public RouteRuntimeStatus? GetRoute(string routeId) =>
        _routes.TryGetValue(routeId, out RouteRuntimeStatus? status) ? status : null;

    public PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null) =>
        new([.. _routes.Values.OrderBy(static r => r.Id, StringComparer.Ordinal).Take(limit)], null);

    public IReadOnlyList<RouteRuntimeStatus> GetAllRoutes() =>
        [.. _routes.Values.OrderBy(static r => r.Id, StringComparer.Ordinal)];

    public void UpdateListenerState(string routeId, ListenerState state, string? localEndpoint, ErrorCode? errorCode)
    {
        _routes.AddOrUpdate(
            routeId,
            id => new RouteRuntimeStatus(id, id, RouteEnvironment.Test, true, state, ReachabilityState.Unknown, null, 0, localEndpoint, errorCode),
            (_, existing) => existing with { ListenerState = state, LocalEndpoint = localEndpoint, LastErrorCode = errorCode });
    }

    public void UpdateReachability(string routeId, ReachabilityState reachability, ReachabilitySource source, DateTimeOffset observedAtUtc, ErrorCode? errorCode = null)
    {
        _routes.AddOrUpdate(
            routeId,
            id => new RouteRuntimeStatus(id, id, RouteEnvironment.Test, true, ListenerState.Bound, reachability, observedAtUtc, 0, null, errorCode, ReachabilitySource: source),
            (_, existing) => existing with
            {
                Reachability = reachability,
                ReachabilitySource = source,
                LastCheckedAt = observedAtUtc,
                LastErrorCode = errorCode
            });
    }

    public void UpdateDrainState(string routeId, bool draining, DateTimeOffset? drainUntilUtc)
    {
        _routes.AddOrUpdate(
            routeId,
            id => new RouteRuntimeStatus(id, id, RouteEnvironment.Test, true, ListenerState.Bound, ReachabilityState.Unknown, null, 0, null, null, draining, drainUntilUtc),
            (_, existing) => existing with { Draining = draining, DrainUntil = drainUntilUtc });
    }
}

internal sealed class StubSessionRegistry : ISessionRegistry
{
    private readonly ConcurrentDictionary<Guid, StubSessionLease> _sessions = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _drainingRoutes = new(StringComparer.Ordinal);
    private readonly int _maxSessions;
    private long _totalBytesUp;
    private long _totalBytesDown;

    public StubSessionRegistry(int maxSessions = 100)
    {
        _maxSessions = maxSessions;
    }

    public long ActiveCount => _sessions.Count;

    public long PendingCount => 0;

    public long TotalBytesUp => Interlocked.Read(ref _totalBytesUp);

    public long TotalBytesDown => Interlocked.Read(ref _totalBytesDown);

    public long DisposedLeaseCount => Interlocked.Read(ref _disposedLeaseCount);

    private long _disposedLeaseCount;

    public bool TryReservePending(IPAddress sourceAddress, out IDisposable? pendingLease)
    {
        pendingLease = new DummyDisposable();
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
        out ISessionLease? lease)
    {
        if (_sessions.Count >= _maxSessions)
        {
            lease = null;
            return false;
        }

        var created = new StubSessionLease(this, sessionId, correlationId, routeId, identityId);
        if (_sessions.TryAdd(sessionId, created))
        {
            lease = created;
            return true;
        }

        created.DisposeAsync().AsTask().GetAwaiter().GetResult();
        lease = null;
        return false;
    }

    public bool IsRouteDraining(string routeId, DateTimeOffset nowUtc) =>
        _drainingRoutes.TryGetValue(routeId, out DateTimeOffset until) && nowUtc < until;

    public Task<bool> BeginDrainAsync(string routeId, TimeSpan duration, CancellationToken cancellationToken)
    {
        _drainingRoutes[routeId] = DateTimeOffset.UtcNow.Add(duration);
        return Task.FromResult(true);
    }

    public Task<bool> TerminateSessionAsync(Guid sessionId, string actorSid, CancellationToken cancellationToken)
    {
        if (_sessions.TryGetValue(sessionId, out StubSessionLease? lease))
        {
            lease.CancelSession();
            return Task.FromResult(true);
        }

        return Task.FromResult(false);
    }

    public Task RevokeByRouteAsync(string routeId, CancellationToken cancellationToken)
    {
        foreach (StubSessionLease lease in _sessions.Values.Where(s => string.Equals(s.RouteId, routeId, StringComparison.Ordinal)))
        {
            lease.CancelSession();
        }

        return Task.CompletedTask;
    }

    public Task RevokeByFingerprintAsync(string fingerprintSha256, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task RevokeByIdentityAsync(string identityId, CancellationToken cancellationToken) => Task.CompletedTask;

    public PagedResult<SessionSnapshot> ListSessions(int limit = 50, string? cursor = null) =>
        new([.. _sessions.Values.Take(limit).Select(static s => s.ToSnapshot())], null);

    private void Remove(Guid sessionId)
    {
        _sessions.TryRemove(sessionId, out _);
        Interlocked.Increment(ref _disposedLeaseCount);
    }

    private void AddUp(long bytes) => Interlocked.Add(ref _totalBytesUp, bytes);

    private void AddDown(long bytes) => Interlocked.Add(ref _totalBytesDown, bytes);

    private sealed class DummyDisposable : IDisposable
    {
        public void Dispose()
        {
        }
    }

    private sealed class StubSessionLease : ISessionLease
    {
        private readonly StubSessionRegistry _owner;
        private readonly CancellationTokenSource _cts = new();
        private SessionState _state = SessionState.Connecting;
        private long _up;
        private long _down;
        private int _disposed;

        public StubSessionLease(StubSessionRegistry owner, Guid sessionId, Guid correlationId, string routeId, string? identityId)
        {
            _owner = owner;
            SessionId = sessionId;
            CorrelationId = correlationId;
            RouteId = routeId;
            IdentityId = identityId;
            StartedAt = DateTimeOffset.UtcNow;
        }

        public Guid SessionId { get; }

        public Guid CorrelationId { get; }

        public string RouteId { get; }

        public string? IdentityId { get; }

        public DateTimeOffset StartedAt { get; }

        public CancellationToken SessionToken => _cts.Token;

        public void TransitionToForwarding() => _state = SessionState.Forwarding;

        public void TransitionToClosing() => _state = SessionState.Closing;

        public void RecordBytesUp(long bytes)
        {
            Interlocked.Add(ref _up, bytes);
            _owner.AddUp(bytes);
        }

        public void RecordBytesDown(long bytes)
        {
            Interlocked.Add(ref _down, bytes);
            _owner.AddDown(bytes);
        }

        public void CancelSession() => _cts.Cancel();

        public SessionSnapshot ToSnapshot() =>
            new(SessionId, CorrelationId, RouteId, IdentityId, _state, StartedAt, Interlocked.Read(ref _up), Interlocked.Read(ref _down));

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _owner.Remove(SessionId);
                _cts.Dispose();
            }

            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class StubCircuitBreakerRegistry : ICircuitBreakerRegistry
{
    private readonly ConcurrentDictionary<string, int> _failures = new(StringComparer.Ordinal);
    private readonly HashSet<string> _openRoutes = new(StringComparer.Ordinal);

    public void ForceOpen(string routeId) => _openRoutes.Add(routeId);

    public CircuitBreakerSnapshot GetState(string routeId) =>
        new(
            routeId,
            _openRoutes.Contains(routeId) ? CircuitBreakerStatus.Open : CircuitBreakerStatus.Closed,
            _failures.GetValueOrDefault(routeId),
            null);

    public bool AllowAttempt(string routeId, DateTimeOffset nowUtc) => !_openRoutes.Contains(routeId);

    public void RecordSuccess(string routeId, DateTimeOffset nowUtc)
    {
        _failures[routeId] = 0;
        _openRoutes.Remove(routeId);
    }

    public void RecordTransientFailure(string routeId, DateTimeOffset nowUtc)
    {
        int count = _failures.AddOrUpdate(routeId, 1, static (_, c) => c + 1);
        if (count >= 5)
        {
            _openRoutes.Add(routeId);
        }
    }

    public void Reset(string routeId)
    {
        _failures[routeId] = 0;
        _openRoutes.Remove(routeId);
    }
}

internal sealed class StubTransportConnector : ITransportConnector
{
    private readonly Func<ProfileConfig, IPAddress?, CancellationToken, Task<IAuthenticatedDuplex>> _connect;

    public StubTransportConnector(Func<ProfileConfig, IPAddress?, CancellationToken, Task<IAuthenticatedDuplex>> connect)
    {
        _connect = connect;
    }

    public Task<IAuthenticatedDuplex> ConnectAsync(ProfileConfig profile, IPAddress? resolvedGatewayAddress, CancellationToken cancellationToken) =>
        _connect(profile, resolvedGatewayAddress, cancellationToken);
}

internal sealed class StubNetworkChangeSource : INetworkChangeSource
{
    public event EventHandler? NetworkChanged;

    public void Raise() => NetworkChanged?.Invoke(this, EventArgs.Empty);

    public void Dispose()
    {
    }
}

internal sealed class StubAuditSink : IAuditSink
{
    private readonly ConcurrentQueue<AuditEvent> _events = new();

    public bool IsHealthy => true;

    public IReadOnlyList<AuditEvent> Events => [.. _events];

    public Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        _events.Enqueue(auditEvent);
        return Task.CompletedTask;
    }

    public Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken) =>
        Task.FromResult(Array.Empty<byte>());
}

internal sealed class StubLogEventStore : ILogEventStore
{
    private readonly ConcurrentQueue<LogEventRecord> _events = new();
    private long _seq;

    public bool IsHealthy => true;

    public IReadOnlyList<LogEventRecord> Events => [.. _events];

    public void Record(LogEventRecord logEvent)
    {
        long seq = Interlocked.Increment(ref _seq);
        _events.Enqueue(logEvent with { SequenceNumber = seq });
    }

    public PagedResult<LogEventRecord> Query(LogQueryFilter filter, int limit = 50, string? cursor = null) =>
        new([.. _events.Take(limit)], null);

    public Task<byte[]> ExportSupportBundleAsync(
        StatusSnapshot status,
        ConfigSummarySnapshot summary,
        long maxBytes,
        CancellationToken cancellationToken) =>
        Task.FromResult(Array.Empty<byte>());
}

internal static class TestConfigFactory
{
    public const string SampleFingerprint = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    public static GatewayConfig CreateGatewayConfig(
        IReadOnlyList<RouteConfig>? routes = null,
        IReadOnlyList<IdentityConfig>? identities = null,
        FeaturesConfig? features = null,
        LimitsConfig? limits = null,
        int probeIntervalSeconds = 60)
    {
        var trust = new TrustConfig([SampleFingerprint], RevocationModeSetting.Online);
        var cert = new CertificateRef(CertificateStoreLocation.CurrentUser, SampleFingerprint);
        return new GatewayConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-test",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admin", "Operator"),
            Limits = limits ?? new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features ?? FeaturesConfig.DefaultP0,
            Listener = new ListenerConfig("127.0.0.1", 7443, TransportKind.TcpTls, ["127.0.0.1/32"], cert, trust),
            Routes = routes ?? [],
            Identities = identities ??
            [
                new IdentityConfig("id-1", true, [SampleFingerprint], ["sql-a"])
            ],
            ProbeIntervalSeconds = probeIntervalSeconds
        };
    }

    public static ClientConfig CreateClientConfig(
        IReadOnlyList<ProfileConfig> profiles,
        IReadOnlyList<MappingConfig> mappings,
        bool localTrustAccepted = true,
        FeaturesConfig? features = null,
        LimitsConfig? limits = null)
    {
        return new ClientConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "cl-test",
            Management = new ManagementConfig(false, "127.0.0.1", 8788, "Admin", "Operator"),
            Limits = limits ?? new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features ?? FeaturesConfig.DefaultP0,
            LocalTrustAccepted = localTrustAccepted,
            Profiles = profiles,
            Mappings = mappings
        };
    }

    public static ProfileConfig CreateProfile(string id, string host = "127.0.0.1", int port = 7443) =>
        new(
            id,
            $"Profile {id}",
            host,
            port,
            TransportKind.TcpTls,
            "gateway.test.internal",
            new CertificateRef(CertificateStoreLocation.CurrentUser, SampleFingerprint),
            new TrustConfig([SampleFingerprint], RevocationModeSetting.Online));
}
