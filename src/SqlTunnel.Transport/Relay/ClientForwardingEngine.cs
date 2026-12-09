namespace SqlTunnel.Transport.Relay;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Protocol;
using SqlTunnel.Transport.Tls;

public sealed record ClientForwardingOptions
{
    public RelayOptions? RelayOptions { get; init; }

    public TimeSpan? SetupDeadlineOverride { get; init; }

    public TimeSpan CredentialRevalidationInterval { get; init; } = TimeSpan.FromSeconds(60);

    public Func<IAuthenticatedDuplex, string, CancellationToken, ValueTask<bool>>? ActiveCredentialValidator { get; init; }

    public Func<IAuthenticatedDuplex, ProfileConfig, CancellationToken, ValueTask<bool>>? ActiveServerCertificateValidator { get; init; }

    public IReadOnlyList<TimeSpan> ListenerRetryBackoff { get; init; } =
    [
        TimeSpan.FromSeconds(1),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(4),
        TimeSpan.FromSeconds(8),
        TimeSpan.FromSeconds(16),
        TimeSpan.FromSeconds(30)
    ];

    public double RetryJitterFraction { get; init; } = 0.20;
}

public sealed class ClientForwardingEngine : IAsyncDisposable
{
    private readonly ITransportConnector _connector;
    private readonly IRouteRegistry _routeRegistry;
    private readonly BoundedDuplexRelay _relay;
    private readonly IDnsResolver _dnsResolver;
    private readonly ISessionRegistry? _sessionRegistry;
    private readonly IClock _clock;
    private readonly ILogEventStore? _logStore;
    private readonly ClientForwardingOptions _options;

    private readonly ConcurrentDictionary<string, MappingListenerSupervisor> _supervisors = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, Task> _activeConnections = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly Lock _ctsSync = new();
    private CancellationTokenSource? _engineCts;
    private ClientConfig? _currentConfig;
    private int _disposed;

    public ClientForwardingEngine(
        ITransportConnector connector,
        IRouteRegistry routeRegistry,
        BoundedDuplexRelay relay,
        IDnsResolver? dnsResolver = null,
        ISessionRegistry? sessionRegistry = null,
        IClock? clock = null,
        ILogEventStore? logStore = null,
        ClientForwardingOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(connector);
        ArgumentNullException.ThrowIfNull(routeRegistry);
        ArgumentNullException.ThrowIfNull(relay);

        _connector = connector;
        _routeRegistry = routeRegistry;
        _relay = relay;
        _dnsResolver = dnsResolver ?? SystemDnsResolver.Instance;
        _sessionRegistry = sessionRegistry;
        _clock = clock ?? SystemClock.Instance;
        _logStore = logStore;
        _options = options ?? new ClientForwardingOptions();
    }

    public int ActiveConnectionCount => _activeConnections.Count;

    public async Task StartAsync(ClientConfig config, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            CancellationTokenSource engineCts;
            lock (_ctsSync)
            {
                if (_engineCts is not null)
                {
                    throw new InvalidOperationException("ClientForwardingEngine is already started.");
                }

                _engineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                engineCts = _engineCts;
                _currentConfig = config;
            }

            await ApplyConfigAsync(config, engineCts.Token).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task ReconfigureAsync(ClientConfig config, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            CancellationToken engineToken;
            lock (_ctsSync)
            {
                if (_engineCts is null)
                {
                    throw new InvalidOperationException("ClientForwardingEngine is not running.");
                }

                _currentConfig = config;
                engineToken = _engineCts.Token;
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(engineToken, cancellationToken);
            await ApplyConfigAsync(config, linked.Token).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public void TriggerListenerReconciliation()
    {
        foreach (MappingListenerSupervisor supervisor in _supervisors.Values)
        {
            supervisor.WakeRetry();
        }
    }

    public IPEndPoint? GetBoundEndpoint(string mappingId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mappingId);
        return _supervisors.TryGetValue(mappingId, out MappingListenerSupervisor? supervisor)
            ? supervisor.BoundEndpoint
            : null;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource? ctsToCancel;
        lock (_ctsSync)
        {
            ctsToCancel = _engineCts;
        }

        if (ctsToCancel is not null)
        {
            try
            {
                await ctsToCancel.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        await _lifecycleGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            CancellationTokenSource? cts;
            lock (_ctsSync)
            {
                cts = _engineCts;
                _engineCts = null;
            }

            if (cts is not null)
            {
                await cts.CancelAsync().ConfigureAwait(false);
                cts.Dispose();
            }

            foreach (MappingListenerSupervisor supervisor in _supervisors.Values)
            {
                await supervisor.StopAsync().ConfigureAwait(false);
            }

            _supervisors.Clear();
        }
        finally
        {
            _lifecycleGate.Release();
        }

        Task[] remaining = [.. _activeConnections.Values];
        if (remaining.Length > 0)
        {
            using var drainWaitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            {
                await Task.WhenAll(remaining).WaitAsync(drainWaitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        _lifecycleGate.Dispose();
    }

    private async Task ApplyConfigAsync(ClientConfig config, CancellationToken engineToken)
    {
        if (!config.LocalTrustAccepted)
        {
            foreach (MappingListenerSupervisor existing in _supervisors.Values)
            {
                await existing.StopAsync().ConfigureAwait(false);
            }

            _supervisors.Clear();
            foreach (MappingConfig mapping in config.Mappings)
            {
                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.Disabled, null, ErrorCode.InvalidConfig);
            }

            Log(LogSeverity.Warning, "CLIENT_TRUST_NOT_ACCEPTED", "Client localTrustAccepted is false; no local listeners started.", null, null, ErrorCode.InvalidConfig);
            return;
        }

        var desiredIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (MappingConfig mapping in config.Mappings)
        {
            desiredIds.Add(mapping.Id);
        }

        // Stop removed mappings.
        foreach (KeyValuePair<string, MappingListenerSupervisor> kvp in _supervisors)
        {
            if (!desiredIds.Contains(kvp.Key) && _supervisors.TryRemove(kvp.Key, out MappingListenerSupervisor? removed))
            {
                await removed.StopAsync().ConfigureAwait(false);
            }
        }

        var profileLookup = new Dictionary<string, ProfileConfig>(StringComparer.Ordinal);
        foreach (ProfileConfig profile in config.Profiles)
        {
            profileLookup[profile.Id] = profile;
        }

        foreach (MappingConfig mapping in config.Mappings)
        {
            if (!mapping.Enabled)
            {
                if (_supervisors.TryRemove(mapping.Id, out MappingListenerSupervisor? disabledSupervisor))
                {
                    await disabledSupervisor.StopAsync().ConfigureAwait(false);
                }

                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.Disabled, null, null);
                continue;
            }

            if (!IPAddress.TryParse(mapping.BindAddress, out IPAddress? bindIp) || !IPAddress.IsLoopback(bindIp))
            {
                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.BindFailed, null, ErrorCode.InvalidConfig);
                continue;
            }

            if (bindIp.AddressFamily == AddressFamily.InterNetworkV6 && !config.Features.Ipv6)
            {
                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.BindFailed, null, ErrorCode.FeatureDisabled);
                continue;
            }

            if (!profileLookup.TryGetValue(mapping.ProfileId, out ProfileConfig? profile))
            {
                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.BindFailed, null, ErrorCode.InvalidConfig);
                continue;
            }

            if (config.Profiles.Count > 1 && !config.Features.MultipleGateways)
            {
                _routeRegistry.UpdateListenerState(mapping.Id, ListenerState.BindFailed, null, ErrorCode.FeatureDisabled);
                continue;
            }

            if (_supervisors.TryGetValue(mapping.Id, out MappingListenerSupervisor? existing))
            {
                if (existing.Matches(mapping, profile, config))
                {
                    existing.UpdateSnapshot(mapping, profile, config);
                    existing.WakeRetry();
                    continue;
                }

                if (_supervisors.TryRemove(mapping.Id, out MappingListenerSupervisor? replaced))
                {
                    await replaced.StopAsync().ConfigureAwait(false);
                }
            }

            var supervisor = new MappingListenerSupervisor(
                mapping,
                bindIp,
                profile,
                config,
                _routeRegistry,
                _options,
                (socket, snapshot, token) => AcceptConnection(socket, snapshot.Mapping, snapshot.Profile, snapshot.Config, token));

            if (_supervisors.TryAdd(mapping.Id, supervisor))
            {
                supervisor.Start(engineToken);
            }
        }
    }

    private void AcceptConnection(
        Socket localSocket,
        MappingConfig mapping,
        ProfileConfig profile,
        ClientConfig config,
        CancellationToken engineToken)
    {
        Guid connectionTrackingId = Guid.NewGuid();
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _activeConnections[connectionTrackingId] = completion.Task;

        _ = Task.Run(
            async () =>
            {
                try
                {
                    await HandleLocalConnectionAsync(localSocket, mapping, profile, config, engineToken).ConfigureAwait(false);
                }
                finally
                {
                    _activeConnections.TryRemove(connectionTrackingId, out _);
                    completion.TrySetResult();
                }
            },
            CancellationToken.None);
    }

    private async Task HandleLocalConnectionAsync(
        Socket localSocket,
        MappingConfig mapping,
        ProfileConfig profile,
        ClientConfig config,
        CancellationToken engineToken)
    {
        Guid correlationId = Guid.NewGuid();
        IAuthenticatedDuplex? upstream = null;
        ISessionLease? sessionLease = null;

        TimeSpan setupDeadline = _options.SetupDeadlineOverride
            ?? TimeSpan.FromSeconds(config.Limits.ClientSetupSeconds);

        using var setupCts = CancellationTokenSource.CreateLinkedTokenSource(engineToken);
        if (setupDeadline > TimeSpan.Zero && setupDeadline != Timeout.InfiniteTimeSpan)
        {
            setupCts.CancelAfter(setupDeadline);
        }

        try
        {
            PolicyCheckedTargetDialer.ConfigureTcpSocket(localSocket, config.Limits);

            if (_sessionRegistry is not null &&
                (!_sessionRegistry.TryReserveSession(
                    Guid.NewGuid(),
                    correlationId,
                    mapping.Id,
                    profile.Id,
                    null,
                    config.Revision,
                    null,
                    out sessionLease) || sessionLease is null))
            {
                Log(LogSeverity.Warning, "CLIENT_CAPACITY_EXCEEDED", "Client rejected local connection due to session capacity limit.", mapping.Id, correlationId, ErrorCode.CapacityExceeded);
                SocketConfiguration.AbortSocket(localSocket);
                return;
            }

            IPAddress resolvedGatewayIp = await ResolveGatewayAddressAsync(profile.Host, config.Features.Ipv6, setupCts.Token).ConfigureAwait(false);

            upstream = await _connector.ConnectAsync(profile, resolvedGatewayIp, setupCts.Token).ConfigureAwait(false);

            byte[] requestBytes = Stg1WireCodec.EncodeRequest(mapping.RouteId, correlationId);
            await upstream.Stream.WriteAsync(requestBytes, setupCts.Token).ConfigureAwait(false);
            await upstream.Stream.FlushAsync(setupCts.Token).ConfigureAwait(false);

            (bool readOk, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(upstream.Stream, setupCts.Token).ConfigureAwait(false);
            if (!readOk || !Stg1Constants.IsAck(status, reason))
            {
                ErrorCode mapped = Stg1Constants.MapResponseToErrorCode(status, reason);
                ReachabilityState reachability = mapped == ErrorCode.RouteDenied
                    ? ReachabilityState.Denied
                    : mapped == ErrorCode.CircuitOpen
                        ? ReachabilityState.CircuitOpen
                        : ReachabilityState.Unavailable;

                _routeRegistry.UpdateReachability(mapping.Id, reachability, ReachabilitySource.Observed, _clock.UtcNow, mapped);
                Log(LogSeverity.Warning, "CLIENT_TUNNEL_REJECTED", $"Upstream rejected STG1 route ({status}/{reason}).", mapping.Id, correlationId, mapped);
                return;
            }

            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Reachable, ReachabilitySource.Observed, _clock.UtcNow);
            sessionLease?.TransitionToForwarding();

            RelayResult result;
            CancellationTokenSource? relayMonitorCts = null;
            Task? revalidationTask = null;
            TimeSpan revalidationInterval = _options.CredentialRevalidationInterval;
            bool hasRevalidationHook =
                revalidationInterval > TimeSpan.Zero &&
                revalidationInterval != Timeout.InfiniteTimeSpan &&
                (_options.ActiveServerCertificateValidator is not null || _options.ActiveCredentialValidator is not null);

            if (hasRevalidationHook)
            {
                relayMonitorCts = sessionLease is not null
                    ? CancellationTokenSource.CreateLinkedTokenSource(engineToken, sessionLease.SessionToken)
                    : CancellationTokenSource.CreateLinkedTokenSource(engineToken);
                revalidationTask = RunActiveServerRevalidationAsync(
                    upstream,
                    localSocket,
                    mapping.Id,
                    profile,
                    correlationId,
                    sessionLease,
                    relayMonitorCts);
            }

            try
            {
                RelayOptions relayOptions = _options.RelayOptions ?? new RelayOptions
                {
                    HalfCloseDrainTimeout = TimeSpan.FromSeconds(config.Limits.HalfCloseDrainSeconds),
                    StopDrainTimeout = TimeSpan.FromSeconds(config.Limits.StopDrainSeconds)
                };

                result = await _relay.RelayAsync(
                    localSocket,
                    upstream,
                    sessionLease,
                    relayOptions,
                    engineToken).ConfigureAwait(false);
            }
            finally
            {
                if (relayMonitorCts is not null)
                {
                    await relayMonitorCts.CancelAsync().ConfigureAwait(false);
                    if (revalidationTask is not null)
                    {
                        await revalidationTask.ConfigureAwait(false);
                    }

                    relayMonitorCts.Dispose();
                }
            }

            Log(
                LogSeverity.Info,
                "CLIENT_SESSION_CLOSED",
                $"Client session closed ({result.TerminationReason}); up={result.BytesUp}, down={result.BytesDown}.",
                mapping.Id,
                correlationId,
                null);
        }
        catch (OperationCanceledException)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.GatewayUnreachable);
            upstream?.Abort();
        }
        catch (TransportException ex)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ex.ErrorCode);
            string eventId = ex.ErrorCode == ErrorCode.TlsValidationFailed ? "CLIENT_UPSTREAM_ERROR" : "CLIENT_CONNECT_FAILED";
            Log(LogSeverity.Warning, eventId, ex.Message, mapping.Id, correlationId, ex.ErrorCode);
            upstream?.Abort();
        }
        catch (Stg1ProtocolException ex)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ex.ErrorCode);
            Log(LogSeverity.Warning, "CLIENT_PROTOCOL_ERROR", ex.Message, mapping.Id, correlationId, ex.ErrorCode);
            upstream?.Abort();
        }
        catch (Exception ex) when (ex is AuthenticationException or CryptographicException)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.TlsValidationFailed);
            Log(LogSeverity.Warning, "CLIENT_UPSTREAM_ERROR", "Upstream TLS validation failed.", mapping.Id, correlationId, ErrorCode.TlsValidationFailed);
            upstream?.Abort();
        }
        catch (Exception ex) when (ex is IOException or SocketException or TimeoutException or WebSocketException)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.GatewayUnreachable);
            Log(LogSeverity.Warning, "CLIENT_CONNECT_FAILED", "Upstream gateway connection failed.", mapping.Id, correlationId, ErrorCode.GatewayUnreachable);
            upstream?.Abort();
        }
        catch (Exception)
        {
            _routeRegistry.UpdateReachability(mapping.Id, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.InternalError);
            Log(LogSeverity.Warning, "CLIENT_UPSTREAM_ERROR", "Upstream transport setup failed.", mapping.Id, correlationId, ErrorCode.InternalError);
            upstream?.Abort();
        }
        finally
        {
            if (sessionLease is not null)
            {
                await sessionLease.DisposeAsync().ConfigureAwait(false);
            }

            if (upstream is not null)
            {
                await upstream.DisposeAsync().ConfigureAwait(false);
            }

            try
            {
                localSocket.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private async Task RunActiveServerRevalidationAsync(
        IAuthenticatedDuplex upstream,
        Socket localSocket,
        string mappingId,
        ProfileConfig profile,
        Guid correlationId,
        ISessionLease? sessionLease,
        CancellationTokenSource relayMonitorCts)
    {
        TimeSpan interval = _options.CredentialRevalidationInterval;
        if (interval <= TimeSpan.Zero || interval == Timeout.InfiniteTimeSpan)
        {
            return;
        }

        try
        {
            using var timer = new PeriodicTimer(interval);
            while (await timer.WaitForNextTickAsync(relayMonitorCts.Token).ConfigureAwait(false))
            {
                bool valid = sessionLease is null || !sessionLease.SessionToken.IsCancellationRequested;
                if (valid && _options.ActiveCredentialValidator is not null)
                {
                    valid = await _options.ActiveCredentialValidator(upstream, mappingId, relayMonitorCts.Token).ConfigureAwait(false);
                }

                if (valid && _options.ActiveServerCertificateValidator is not null)
                {
                    valid = await _options.ActiveServerCertificateValidator(upstream, profile, relayMonitorCts.Token).ConfigureAwait(false);
                }

                if (!valid)
                {
                    Log(
                        LogSeverity.Warning,
                        "CLIENT_CREDENTIAL_REVOKED",
                        "Active server certificate revalidation failed; terminating active session.",
                        mappingId,
                        correlationId,
                        ErrorCode.TlsValidationFailed);
                    _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.TlsValidationFailed);

                    if (_sessionRegistry is not null && sessionLease is not null)
                    {
                        await _sessionRegistry.TerminateSessionAsync(sessionLease.SessionId, "system:revalidation", CancellationToken.None).ConfigureAwait(false);
                    }

                    upstream.Abort();
                    SocketConfiguration.AbortSocket(localSocket);
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or CryptographicException)
        {
        }
    }

    private async Task<IPAddress> ResolveGatewayAddressAsync(string host, bool allowIpv6, CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(host.Trim(), out IPAddress? literal))
        {
            IPAddress normalizedLiteral = SourceCidrFilter.NormalizeAddress(literal);
            if (normalizedLiteral.AddressFamily == AddressFamily.InterNetworkV6 && !allowIpv6)
            {
                throw new TransportException(
                    ErrorCode.FeatureDisabled,
                    "IPv6 gateway endpoint is disabled because features.ipv6 is false.");
            }

            return normalizedLiteral;
        }

        string canonical = host.Trim().ToLowerInvariant();
        IPAddress[] addresses = await _dnsResolver.ResolveAsync(canonical, cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < addresses.Length; i++)
        {
            IPAddress candidate = SourceCidrFilter.NormalizeAddress(addresses[i]);
            if (candidate.AddressFamily == AddressFamily.InterNetwork ||
                (allowIpv6 && candidate.AddressFamily == AddressFamily.InterNetworkV6))
            {
                return candidate;
            }
        }

        throw new TransportException(
            ErrorCode.GatewayUnreachable,
            addresses.Length == 0
                ? $"Gateway DNS resolution for '{canonical}' returned no addresses."
                : $"Gateway DNS resolution for '{canonical}' returned no permitted addresses.");
    }

    private void Log(
        LogSeverity severity,
        string eventId,
        string message,
        string? routeId,
        Guid? correlationId,
        ErrorCode? errorCode)
    {
        _logStore?.Record(new LogEventRecord(
            _clock.UtcNow,
            eventId,
            severity,
            message,
            routeId,
            correlationId,
            errorCode));
    }

    internal sealed record ListenerSnapshot(MappingConfig Mapping, ProfileConfig Profile, ClientConfig Config);

    private sealed class MappingListenerSupervisor : IAsyncDisposable
    {
        private readonly string _mappingId;
        private readonly IPAddress _bindAddress;
        private readonly IRouteRegistry _routeRegistry;
        private readonly ClientForwardingOptions _options;
        private readonly Action<Socket, ListenerSnapshot, CancellationToken> _onAccepted;

        private readonly CancellationTokenSource _stopCts = new();
        private readonly SemaphoreSlim _wakeSignal = new(0, 1);
        private ListenerSnapshot _snapshot;
        private Task? _loopTask;
        private Socket? _activeSocket;
        private volatile IPEndPoint? _boundEndpoint;
        private int _stopped;

        public MappingListenerSupervisor(
            MappingConfig mapping,
            IPAddress bindAddress,
            ProfileConfig profile,
            ClientConfig config,
            IRouteRegistry routeRegistry,
            ClientForwardingOptions options,
            Action<Socket, ListenerSnapshot, CancellationToken> onAccepted)
        {
            _mappingId = mapping.Id;
            _bindAddress = bindAddress;
            _snapshot = new ListenerSnapshot(mapping, profile, config);
            _routeRegistry = routeRegistry;
            _options = options;
            _onAccepted = onAccepted;
        }

        public IPEndPoint? BoundEndpoint => _boundEndpoint;

        public bool Matches(MappingConfig mapping, ProfileConfig profile, ClientConfig config)
        {
            ListenerSnapshot current = Volatile.Read(ref _snapshot);
            MappingConfig currentMapping = current.Mapping;
            ProfileConfig currentProfile = current.Profile;
            ClientConfig currentConfig = current.Config;

            return string.Equals(currentMapping.Id, mapping.Id, StringComparison.Ordinal) &&
                   string.Equals(currentMapping.RouteId, mapping.RouteId, StringComparison.Ordinal) &&
                   string.Equals(currentMapping.ProfileId, mapping.ProfileId, StringComparison.Ordinal) &&
                   string.Equals(currentMapping.SecondaryProfileId, mapping.SecondaryProfileId, StringComparison.Ordinal) &&
                   BindAddressesEqual(currentMapping.BindAddress, mapping.BindAddress) &&
                   currentMapping.LocalPort == mapping.LocalPort &&
                   currentMapping.Enabled == mapping.Enabled &&
                   string.Equals(currentMapping.SqlExpectedServerName, mapping.SqlExpectedServerName, StringComparison.Ordinal) &&
                   string.Equals(currentMapping.SqlServerSpn, mapping.SqlServerSpn, StringComparison.Ordinal) &&
                   string.Equals(currentProfile.Id, profile.Id, StringComparison.Ordinal) &&
                   string.Equals(currentProfile.Host, profile.Host, StringComparison.OrdinalIgnoreCase) &&
                   currentProfile.Port == profile.Port &&
                   currentProfile.Transport == profile.Transport &&
                   string.Equals(currentProfile.ExpectedServerName, profile.ExpectedServerName, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(currentProfile.WebSocketPath, profile.WebSocketPath, StringComparison.Ordinal) &&
                   CertificatesEqual(currentProfile.Certificate, profile.Certificate) &&
                   TrustConfigsEqual(currentProfile.Trust, profile.Trust) &&
                   currentConfig.LocalTrustAccepted == config.LocalTrustAccepted &&
                   currentConfig.Limits == config.Limits &&
                   currentConfig.Features.Ipv6 == config.Features.Ipv6 &&
                   currentConfig.Features.WebSocket == config.Features.WebSocket &&
                   currentConfig.Features.MultipleGateways == config.Features.MultipleGateways &&
                   currentConfig.Features.SecondaryGateway == config.Features.SecondaryGateway;
        }

        public void UpdateSnapshot(MappingConfig mapping, ProfileConfig profile, ClientConfig config) =>
            Volatile.Write(ref _snapshot, new ListenerSnapshot(mapping, profile, config));

        private static bool BindAddressesEqual(string left, string right)
        {
            if (string.Equals(left, right, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return IPAddress.TryParse(left, out IPAddress? leftIp) &&
                   IPAddress.TryParse(right, out IPAddress? rightIp) &&
                   leftIp.Equals(rightIp);
        }

        private static bool CertificatesEqual(CertificateRef left, CertificateRef right) =>
            left.Store == right.Store &&
            string.Equals(left.FingerprintSha256, right.FingerprintSha256, StringComparison.OrdinalIgnoreCase);

        private static bool TrustConfigsEqual(TrustConfig left, TrustConfig right) =>
            left.RevocationMode == right.RevocationMode &&
            left.TrustedRootFingerprints.Count == right.TrustedRootFingerprints.Count &&
            left.TrustedRootFingerprints.SequenceEqual(right.TrustedRootFingerprints, StringComparer.OrdinalIgnoreCase);

        public void Start(CancellationToken engineToken)
        {
            _loopTask = RunAsync(engineToken);
        }

        public void WakeRetry()
        {
            try
            {
                _wakeSignal.Release();
            }
            catch (SemaphoreFullException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public async Task StopAsync()
        {
            if (Interlocked.Exchange(ref _stopped, 1) != 0)
            {
                return;
            }

            await _stopCts.CancelAsync().ConfigureAwait(false);
            try
            {
                _activeSocket?.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            if (_loopTask is not null)
            {
                try
                {
                    await _loopTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }

            _stopCts.Dispose();
            _wakeSignal.Dispose();
        }

        public ValueTask DisposeAsync() => new(StopAsync());

        private async Task RunAsync(CancellationToken engineToken)
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(engineToken, _stopCts.Token);
            CancellationToken token = linkedCts.Token;
            int attempt = 0;

            while (!token.IsCancellationRequested)
            {
                Socket? listenerSocket = null;
                try
                {
                    ListenerSnapshot bindSnapshot = Volatile.Read(ref _snapshot);
                    _routeRegistry.UpdateListenerState(_mappingId, ListenerState.Starting, null, null);

                    listenerSocket = new Socket(_bindAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    if (_bindAddress.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        listenerSocket.DualMode = false;
                    }

                    listenerSocket.ExclusiveAddressUse = true;
                    listenerSocket.Bind(new IPEndPoint(_bindAddress, bindSnapshot.Mapping.LocalPort));
                    listenerSocket.Listen(bindSnapshot.Config.Limits.AcceptBacklog);

                    _activeSocket = listenerSocket;
                    var bound = (IPEndPoint)listenerSocket.LocalEndPoint!;
                    _boundEndpoint = bound;
                    attempt = 0;

                    string endpointString = bound.AddressFamily == AddressFamily.InterNetworkV6
                        ? $"[{bound.Address}]:{bound.Port}"
                        : $"{bound.Address}:{bound.Port}";
                    _routeRegistry.UpdateListenerState(_mappingId, ListenerState.Bound, endpointString, null);

                    while (!token.IsCancellationRequested)
                    {
                        Socket accepted = await listenerSocket.AcceptAsync(token).ConfigureAwait(false);
                        _onAccepted(accepted, Volatile.Read(ref _snapshot), engineToken);
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException)
                {
                    _boundEndpoint = null;
                    _routeRegistry.UpdateListenerState(_mappingId, ListenerState.BindFailed, null, ErrorCode.BindFailed);
                }
                catch (ObjectDisposedException) when (token.IsCancellationRequested)
                {
                    break;
                }
                finally
                {
                    _activeSocket = null;
                    _boundEndpoint = null;
                    listenerSocket?.Dispose();
                }

                if (token.IsCancellationRequested)
                {
                    break;
                }

                TimeSpan delay = ComputeBackoffDelay(attempt);
                attempt++;
                try
                {
                    await _wakeSignal.WaitAsync(delay, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }

            _routeRegistry.UpdateListenerState(_mappingId, ListenerState.Disabled, null, null);
        }

        private TimeSpan ComputeBackoffDelay(int attempt)
        {
            IReadOnlyList<TimeSpan> schedule = _options.ListenerRetryBackoff;
            if (schedule.Count == 0)
            {
                return TimeSpan.FromSeconds(1);
            }

            int index = Math.Min(attempt, schedule.Count - 1);
            TimeSpan baseDelay = schedule[index];
            double jitterFraction = Math.Clamp(_options.RetryJitterFraction, 0.0, 0.5);
            if (jitterFraction <= 0.0)
            {
                return baseDelay;
            }

            double factor = 1.0 + ((Random.Shared.NextDouble() * 2.0) - 1.0) * jitterFraction;
            long ticks = Math.Max(1, (long)(baseDelay.Ticks * factor));
            return TimeSpan.FromTicks(ticks);
        }
    }
}
