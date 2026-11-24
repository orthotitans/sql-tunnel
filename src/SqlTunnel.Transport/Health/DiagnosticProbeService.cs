namespace SqlTunnel.Transport.Health;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Protocol;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;

public sealed class DiagnosticProbeException : Exception
{
    public DiagnosticProbeException(ErrorCode errorCode, Guid correlationId, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
        CorrelationId = correlationId;
    }

    public ErrorCode ErrorCode { get; }

    public Guid CorrelationId { get; }
}

public sealed record DiagnosticProbeOptions
{
    public TimeSpan ThrottleWindow { get; init; } = TimeSpan.FromSeconds(10);

    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(20);

    public TimeSpan? PeriodicIntervalOverride { get; init; }

    public double PeriodicJitterFraction { get; init; } = 0.10;
}

public sealed class DiagnosticProbeService : IDiagnosticProbe, IAsyncDisposable
{
    private readonly IPolicyStore _policyStore;
    private readonly IRouteRegistry _routeRegistry;
    private readonly IClock _clock;
    private readonly PolicyCheckedTargetDialer? _targetDialer;
    private readonly ITransportConnector? _connector;
    private readonly IDnsResolver _dnsResolver;
    private readonly ICertificateInventory? _certificateInventory;
    private readonly DiagnosticProbeOptions _options;

    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastProbeByRoute = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Task<DiagnosticResult>> _inFlightProbes = new(StringComparer.Ordinal);
    private readonly Lock _throttleGate = new();
    private readonly Lock _periodicGate = new();
    private CancellationTokenSource? _periodicCts;
    private Task? _periodicTask;
    private int _disposed;

    public DiagnosticProbeService(
        IPolicyStore policyStore,
        IRouteRegistry routeRegistry,
        PolicyCheckedTargetDialer? targetDialer = null,
        ITransportConnector? connector = null,
        IClock? clock = null,
        IDnsResolver? dnsResolver = null,
        ICertificateInventory? certificateInventory = null,
        DiagnosticProbeOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(policyStore);
        ArgumentNullException.ThrowIfNull(routeRegistry);

        _policyStore = policyStore;
        _routeRegistry = routeRegistry;
        _targetDialer = targetDialer;
        _connector = connector;
        _clock = clock ?? SystemClock.Instance;
        _dnsResolver = dnsResolver ?? SystemDnsResolver.Instance;
        _certificateInventory = certificateInventory;
        _options = options ?? new DiagnosticProbeOptions();
    }

    public Task<DiagnosticResult> ProbeRouteAsync(
        string routeId,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        Guid effectiveCorrelationId = correlationId == Guid.Empty ? Guid.NewGuid() : correlationId;
        TunnelConfig config = _policyStore.CurrentConfig
            ?? throw new DiagnosticProbeException(ErrorCode.NotFound, effectiveCorrelationId, "No active configuration is loaded.");

        ValidateRouteExistsAndEnabled(config, routeId, effectiveCorrelationId);

        Task<DiagnosticResult>? existingInFlight;
        lock (_throttleGate)
        {
            if (_inFlightProbes.TryGetValue(routeId, out existingInFlight))
            {
                return existingInFlight;
            }

            DateTimeOffset now = _clock.UtcNow;
            if (_lastProbeByRoute.TryGetValue(routeId, out DateTimeOffset lastProbe) &&
                now - lastProbe < _options.ThrottleWindow)
            {
                throw new DiagnosticProbeException(
                    ErrorCode.RateLimited,
                    effectiveCorrelationId,
                    $"Probe for route '{routeId}' is throttled; minimum interval is {(int)_options.ThrottleWindow.TotalSeconds}s.");
            }

            _lastProbeByRoute[routeId] = now;
            var tcs = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            _inFlightProbes[routeId] = tcs.Task;
            _ = ExecuteProbeAndCleanupAsync(config, routeId, effectiveCorrelationId, tcs, cancellationToken);
            return tcs.Task;
        }
    }

    public void StartPeriodicProbing(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_periodicGate)
        {
            if (_periodicCts is not null)
            {
                return;
            }

            _periodicCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _periodicTask = RunPeriodicLoopAsync(_periodicCts.Token);
        }
    }

    public async Task StopPeriodicProbingAsync()
    {
        CancellationTokenSource? cts;
        Task? task;

        lock (_periodicGate)
        {
            cts = _periodicCts;
            task = _periodicTask;
            _periodicCts = null;
            _periodicTask = null;
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
            cts.Dispose();
        }

        if (task is not null)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    public async Task<int> RunPeriodicProbeCycleAsync(CancellationToken cancellationToken)
    {
        TunnelConfig? config = _policyStore.CurrentConfig;
        if (config is null || !config.Features.PeriodicProbes)
        {
            return 0;
        }

        IReadOnlyList<string> routeIds = config switch
        {
            GatewayConfig gw => gw.Routes.Where(static r => r.Enabled).Select(static r => r.Id).ToArray(),
            ClientConfig cl => cl.Mappings.Where(static m => m.Enabled).Select(static m => m.Id).ToArray(),
            _ => []
        };

        int executed = 0;
        foreach (string id in routeIds)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await ProbeRouteAsync(id, Guid.NewGuid(), cancellationToken).ConfigureAwait(false);
                executed++;
            }
            catch (DiagnosticProbeException)
            {
            }
            catch (TransportException)
            {
            }
            catch (Stg1ProtocolException)
            {
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
            }
        }

        return executed;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopPeriodicProbingAsync().ConfigureAwait(false);
    }

    private async Task ExecuteProbeAndCleanupAsync(
        TunnelConfig config,
        string routeId,
        Guid correlationId,
        TaskCompletionSource<DiagnosticResult> tcs,
        CancellationToken cancellationToken)
    {
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (_options.ProbeTimeout > TimeSpan.Zero && _options.ProbeTimeout != Timeout.InfiniteTimeSpan)
            {
                timeoutCts.CancelAfter(_options.ProbeTimeout);
            }

            DiagnosticResult result = config switch
            {
                GatewayConfig gw => await ProbeGatewayRouteAsync(gw, routeId, correlationId, timeoutCts.Token).ConfigureAwait(false),
                ClientConfig cl => await ProbeClientMappingAsync(cl, routeId, correlationId, timeoutCts.Token).ConfigureAwait(false),
                _ => throw new DiagnosticProbeException(ErrorCode.InvalidConfig, correlationId, "Unsupported configuration role.")
            };

            _inFlightProbes.TryRemove(routeId, out _);
            tcs.TrySetResult(result);
        }
        catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
        {
            _inFlightProbes.TryRemove(routeId, out _);
            tcs.TrySetCanceled(ex.CancellationToken);
        }
        catch (Exception ex)
        {
            _inFlightProbes.TryRemove(routeId, out _);
            tcs.TrySetException(ex);
        }
    }

    private static void ValidateRouteExistsAndEnabled(TunnelConfig config, string routeId, Guid correlationId)
    {
        switch (config)
        {
            case GatewayConfig gw:
                RouteConfig route = gw.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.Ordinal))
                    ?? throw new DiagnosticProbeException(ErrorCode.NotFound, correlationId, $"Route '{routeId}' not found.");
                if (!route.Enabled)
                {
                    throw new DiagnosticProbeException(ErrorCode.RouteDenied, correlationId, $"Route '{routeId}' is disabled.");
                }

                break;

            case ClientConfig cl:
                MappingConfig mapping = cl.Mappings.FirstOrDefault(m => string.Equals(m.Id, routeId, StringComparison.Ordinal))
                    ?? throw new DiagnosticProbeException(ErrorCode.NotFound, correlationId, $"Mapping '{routeId}' not found.");
                if (!mapping.Enabled)
                {
                    throw new DiagnosticProbeException(ErrorCode.RouteDenied, correlationId, $"Mapping '{routeId}' is disabled.");
                }

                break;

            default:
                throw new DiagnosticProbeException(ErrorCode.InvalidConfig, correlationId, "Unsupported configuration role.");
        }
    }

    private async Task<DiagnosticResult> ProbeGatewayRouteAsync(
        GatewayConfig config,
        string routeId,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        RouteConfig route = config.Routes.First(r => string.Equals(r.Id, routeId, StringComparison.Ordinal));
        var stages = new List<DiagnosticStageResult>(7);

        // Stage 1: LocalListener (config + certificate readiness)
        long s1Start = _clock.GetTimestamp();
        (bool localOk, ErrorCode? localErr, string localDetail) = await CheckLocalConfigAndCertAsync(
            config.Listener.Certificate,
            cancellationToken).ConfigureAwait(false);
        long s1Ms = ToDurationMs(_clock.GetElapsedTime(s1Start));

        if (!localOk)
        {
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.LocalListener, DiagnosticStageState.Failed, s1Ms, localErr, localDetail));
            AddSkippedStages(stages, DiagnosticStageId.GatewayTcp);
            _routeRegistry.UpdateReachability(routeId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, localErr);
            return new DiagnosticResult(correlationId, routeId, _clock.UtcNow, stages);
        }

        stages.Add(new DiagnosticStageResult(DiagnosticStageId.LocalListener, DiagnosticStageState.Passed, s1Ms, null, localDetail));

        // Stage 2 & 3: GatewayTcp & Tls are client-inbound hops; not observable from gateway self-probe.
        stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Unknown, 0, null, "Client-to-gateway TCP reachability is not observable from gateway."));
        stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Unknown, 0, null, "Client-to-gateway TLS handshake is not observable from gateway."));

        // Stage 4: Authorization (route enabled and policy active)
        stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, 0, null, "Gateway route is enabled and active in policy store."));

        PolicyCheckedTargetDialer dialer = _targetDialer ?? new PolicyCheckedTargetDialer(_dnsResolver);

        // Stage 5: DestinationDns + CIDR policy
        long s5Start = _clock.GetTimestamp();
        TargetPolicyCheckResult dnsCheck = await dialer.ResolveAndValidateAsync(route.Host, route.AllowedCidrs, cancellationToken).ConfigureAwait(false);
        long s5Ms = ToDurationMs(_clock.GetElapsedTime(s5Start));

        if (!dnsCheck.Succeeded)
        {
            ErrorCode dnsCode = dnsCheck.ErrorCode ?? ErrorCode.DnsFailed;
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Failed, s5Ms, dnsCode, dnsCheck.Detail));
            AddSkippedStages(stages, DiagnosticStageId.DestinationTcp);

            ReachabilityState reachability = dnsCode == ErrorCode.TargetPolicyFailed
                ? ReachabilityState.Denied
                : ReachabilityState.Unavailable;
            _routeRegistry.UpdateReachability(routeId, reachability, ReachabilitySource.Probe, _clock.UtcNow, dnsCode);
            return new DiagnosticResult(correlationId, routeId, _clock.UtcNow, stages);
        }

        stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, s5Ms, null, dnsCheck.Detail));

        // Stage 6: DestinationTcp connect & immediate clean close
        long s6Start = _clock.GetTimestamp();
        TargetDialResult tcpResult = await PolicyCheckedTargetDialer.ConnectValidatedAsync(
            dnsCheck.ValidatedAddresses,
            route.Port,
            config.Limits,
            cancellationToken,
            cancellationToken).ConfigureAwait(false);
        long s6Ms = ToDurationMs(_clock.GetElapsedTime(s6Start));

        if (!tcpResult.Succeeded || tcpResult.Socket is null)
        {
            ErrorCode tcpCode = tcpResult.ErrorCode ?? ErrorCode.TargetUnavailable;
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Failed, s6Ms, tcpCode, tcpResult.Detail));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
            _routeRegistry.UpdateReachability(routeId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, tcpCode);
            return new DiagnosticResult(correlationId, routeId, _clock.UtcNow, stages);
        }

        tcpResult.Socket.Dispose();
        stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Passed, s6Ms, null, tcpResult.Detail));

        // Stage 7: SqlAuth always skipped
        stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
        _routeRegistry.UpdateReachability(routeId, ReachabilityState.Reachable, ReachabilitySource.Probe, _clock.UtcNow);
        return new DiagnosticResult(correlationId, routeId, _clock.UtcNow, stages);
    }

    private async Task<DiagnosticResult> ProbeClientMappingAsync(
        ClientConfig config,
        string mappingId,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        MappingConfig mapping = config.Mappings.First(m => string.Equals(m.Id, mappingId, StringComparison.Ordinal));
        var stages = new List<DiagnosticStageResult>(7);

        // Stage 1: LocalListener & config/cert validation
        long s1Start = _clock.GetTimestamp();
        ProfileConfig? profile = config.Profiles.FirstOrDefault(p => string.Equals(p.Id, mapping.ProfileId, StringComparison.Ordinal));
        RouteRuntimeStatus? runtimeStatus = _routeRegistry.GetRoute(mapping.Id);

        ErrorCode? s1Error = null;
        string s1Detail = "Local listener and client configuration are valid.";
        if (!config.LocalTrustAccepted)
        {
            s1Error = ErrorCode.InvalidConfig;
            s1Detail = "Client localTrustAccepted is false.";
        }
        else if (profile is null)
        {
            s1Error = ErrorCode.InvalidConfig;
            s1Detail = "Referenced gateway profile was not found.";
        }
        else if (!IPAddress.TryParse(mapping.BindAddress, out IPAddress? bindIp) || !IPAddress.IsLoopback(bindIp))
        {
            s1Error = ErrorCode.InvalidConfig;
            s1Detail = "Client mapping bindAddress must be loopback.";
        }
        else if (runtimeStatus is not null && runtimeStatus.ListenerState == ListenerState.BindFailed)
        {
            s1Error = runtimeStatus.LastErrorCode ?? ErrorCode.BindFailed;
            s1Detail = "Local loopback listener failed to bind.";
        }
        else
        {
            (bool certOk, ErrorCode? certErr, string certDetail) = await CheckLocalConfigAndCertAsync(profile.Certificate, cancellationToken).ConfigureAwait(false);
            if (!certOk)
            {
                s1Error = certErr;
                s1Detail = certDetail;
            }
        }

        long s1Ms = ToDurationMs(_clock.GetElapsedTime(s1Start));
        if (s1Error is not null || profile is null)
        {
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.LocalListener, DiagnosticStageState.Failed, s1Ms, s1Error, s1Detail));
            AddSkippedStages(stages, DiagnosticStageId.GatewayTcp);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, s1Error);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }

        stages.Add(new DiagnosticStageResult(DiagnosticStageId.LocalListener, DiagnosticStageState.Passed, s1Ms, null, s1Detail));

        if (_connector is null)
        {
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Unknown, 0, null, "No transport connector is configured."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Unknown, 0, null, "No transport connector is configured."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Unknown, 0, null, "No transport connector is configured."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Unknown, 0, null, "No transport connector is configured."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Unknown, 0, null, "No transport connector is configured."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }

        // Stage 2 & 3: GatewayTcp + Tls via ITransportConnector
        long s2Start = _clock.GetTimestamp();
        IPAddress? resolvedGatewayIp = null;
        try
        {
            if (IPAddress.TryParse(profile.Host.Trim(), out IPAddress? literal))
            {
                IPAddress normalizedLiteral = SourceCidrFilter.NormalizeAddress(literal);
                if (normalizedLiteral.AddressFamily == AddressFamily.InterNetworkV6 && !config.Features.Ipv6)
                {
                    long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Failed, failMs, ErrorCode.FeatureDisabled, "IPv6 gateway endpoint is disabled because features.ipv6 is false."));
                    AddSkippedStages(stages, DiagnosticStageId.Tls);
                    _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.FeatureDisabled);
                    return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
                }

                resolvedGatewayIp = normalizedLiteral;
            }
            else
            {
                IPAddress[] addrs = await _dnsResolver.ResolveAsync(profile.Host.Trim().ToLowerInvariant(), cancellationToken).ConfigureAwait(false);
                for (int i = 0; i < addrs.Length; i++)
                {
                    IPAddress candidate = SourceCidrFilter.NormalizeAddress(addrs[i]);
                    if (candidate.AddressFamily == AddressFamily.InterNetwork ||
                        (config.Features.Ipv6 && candidate.AddressFamily == AddressFamily.InterNetworkV6))
                    {
                        resolvedGatewayIp = candidate;
                        break;
                    }
                }

                if (resolvedGatewayIp is null)
                {
                    long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
                    string detail = addrs.Length == 0
                        ? "Gateway DNS resolution returned no addresses."
                        : "Gateway DNS resolution returned no permitted addresses.";
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Failed, failMs, ErrorCode.GatewayUnreachable, detail));
                    AddSkippedStages(stages, DiagnosticStageId.Tls);
                    _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.GatewayUnreachable);
                    return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
                }
            }
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or TimeoutException)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Failed, failMs, ErrorCode.GatewayUnreachable, "Gateway DNS resolution failed."));
            AddSkippedStages(stages, DiagnosticStageId.Tls);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.GatewayUnreachable);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }

        IAuthenticatedDuplex? duplex = null;
        try
        {
            duplex = await _connector.ConnectAsync(profile, resolvedGatewayIp, cancellationToken).ConfigureAwait(false);
            long connectMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Passed, connectMs, null, "Gateway TCP endpoint reachable."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Passed, 0, null, "TLS/mTLS handshake and ALPN succeeded."));
        }
        catch (TransportException ex)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            if (ex.ErrorCode is ErrorCode.TlsValidationFailed or ErrorCode.ProtocolInvalid or ErrorCode.ProtocolUnsupported or ErrorCode.OriginDenied)
            {
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Passed, failMs, null, "Gateway TCP endpoint reachable."));
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Failed, 0, ex.ErrorCode, ex.Message));
                AddSkippedStages(stages, DiagnosticStageId.Authorization);
            }
            else
            {
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Failed, failMs, ex.ErrorCode, ex.Message));
                AddSkippedStages(stages, DiagnosticStageId.Tls);
            }

            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ex.ErrorCode);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (Stg1ProtocolException ex)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Passed, failMs, null, "Gateway TCP endpoint reachable."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Failed, 0, ex.ErrorCode, ex.Message));
            AddSkippedStages(stages, DiagnosticStageId.Authorization);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ex.ErrorCode);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (Exception ex) when (ex is AuthenticationException or CryptographicException)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Passed, failMs, null, "Gateway TCP endpoint reachable."));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Failed, 0, ErrorCode.TlsValidationFailed, "Gateway TLS/mTLS validation failed."));
            AddSkippedStages(stages, DiagnosticStageId.Authorization);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.TlsValidationFailed);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException or OperationCanceledException)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s2Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Failed, failMs, ErrorCode.GatewayUnreachable, "Gateway TCP connection failed."));
            AddSkippedStages(stages, DiagnosticStageId.Tls);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.GatewayUnreachable);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }

        // Stage 4..6: Send STG1 probe and infer gateway stages from response, then close cleanly without SQL bytes.
        long s4Start = _clock.GetTimestamp();
        try
        {
            byte[] requestBytes = Stg1WireCodec.EncodeRequest(mapping.RouteId, correlationId);
            await duplex.Stream.WriteAsync(requestBytes, cancellationToken).ConfigureAwait(false);
            await duplex.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);

            (bool readOk, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(duplex.Stream, cancellationToken).ConfigureAwait(false);
            long stgMs = ToDurationMs(_clock.GetElapsedTime(s4Start));

            try
            {
                await duplex.CompleteWritesAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }

            if (!readOk)
            {
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Failed, stgMs, ErrorCode.ProtocolInvalid, "Gateway closed before STG1 response."));
                AddSkippedStages(stages, DiagnosticStageId.DestinationDns);
                _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.ProtocolInvalid);
                return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
            }

            if (Stg1Constants.IsAck(status, reason))
            {
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, stgMs, null, "STG1 route authorization succeeded."));
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, 0, null, "Gateway validated destination DNS and CIDR policy."));
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Passed, 0, null, "Gateway connected to destination TCP endpoint."));
                stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
                _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Reachable, ReachabilitySource.Probe, _clock.UtcNow);
                return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
            }

            ErrorCode mapped = Stg1Constants.MapResponseToErrorCode(status, reason);
            switch (mapped)
            {
                case ErrorCode.RouteDenied:
                case ErrorCode.CapacityExceeded:
                case ErrorCode.ProtocolInvalid:
                case ErrorCode.ProtocolUnsupported:
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Failed, stgMs, mapped, $"Gateway rejected STG1 request ({mapped})."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Skipped, 0, null, "Skipped after authorization failure."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Skipped, 0, null, "Skipped after authorization failure."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
                    _routeRegistry.UpdateReachability(mappingId, mapped == ErrorCode.RouteDenied ? ReachabilityState.Denied : ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, mapped);
                    break;

                case ErrorCode.DnsFailed:
                case ErrorCode.TargetPolicyFailed:
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, stgMs, null, "STG1 route authorization succeeded."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Failed, 0, mapped, $"Gateway target DNS/policy check failed ({mapped})."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Skipped, 0, null, "Skipped after destination DNS/policy failure."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
                    _routeRegistry.UpdateReachability(mappingId, mapped == ErrorCode.TargetPolicyFailed ? ReachabilityState.Denied : ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, mapped);
                    break;

                case ErrorCode.CircuitOpen:
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, stgMs, null, "STG1 route authorization succeeded."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Unknown, 0, null, "Destination DNS was not queried because circuit breaker is open."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Failed, 0, ErrorCode.CircuitOpen, "Gateway circuit breaker is open."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
                    _routeRegistry.UpdateReachability(mappingId, ReachabilityState.CircuitOpen, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.CircuitOpen);
                    break;

                default:
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, stgMs, null, "STG1 route authorization succeeded."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, 0, null, "Gateway validated destination DNS and CIDR policy."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Failed, 0, mapped, $"Gateway destination TCP connection failed ({mapped})."));
                    stages.Add(new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL authentication probe skipped by policy."));
                    _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, mapped);
                    break;
            }

            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (Stg1ProtocolException ex)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s4Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Failed, failMs, ex.ErrorCode, ex.Message));
            AddSkippedStages(stages, DiagnosticStageId.DestinationDns);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ex.ErrorCode);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (TransportException ex)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s4Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Failed, failMs, ex.ErrorCode, ex.Message));
            AddSkippedStages(stages, DiagnosticStageId.DestinationDns);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ex.ErrorCode);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        catch (Exception ex) when (ex is IOException or SocketException or TimeoutException or OperationCanceledException)
        {
            long failMs = ToDurationMs(_clock.GetElapsedTime(s4Start));
            stages.Add(new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Failed, failMs, ErrorCode.ProtocolInvalid, "Gateway connection failed during STG1 probe."));
            AddSkippedStages(stages, DiagnosticStageId.DestinationDns);
            _routeRegistry.UpdateReachability(mappingId, ReachabilityState.Unavailable, ReachabilitySource.Probe, _clock.UtcNow, ErrorCode.ProtocolInvalid);
            return new DiagnosticResult(correlationId, mappingId, _clock.UtcNow, stages);
        }
        finally
        {
            await duplex.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<(bool Ok, ErrorCode? Code, string Detail)> CheckLocalConfigAndCertAsync(
        CertificateRef certRef,
        CancellationToken cancellationToken)
    {
        if (_certificateInventory is null)
        {
            return (true, null, "Configuration is valid.");
        }

        CertificateMetadata? metadata = await _certificateInventory
            .FindByFingerprintAsync(certRef.Store, certRef.FingerprintSha256, cancellationToken)
            .ConfigureAwait(false);

        if (metadata is null || !metadata.HasAccessibleKey || !metadata.Eligible)
        {
            return (false, ErrorCode.TlsValidationFailed, "Configured certificate is missing, ineligible, or its private key is inaccessible.");
        }

        return (true, null, "Configuration and certificate readiness verified.");
    }

    private async Task RunPeriodicLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TimeSpan interval = GetEffectivePeriodicInterval();
            double jitterFraction = Math.Clamp(_options.PeriodicJitterFraction, 0.0, 0.25);
            double factor = 1.0 + ((Random.Shared.NextDouble() * 2.0) - 1.0) * jitterFraction;
            TimeSpan delay = TimeSpan.FromTicks(Math.Max(1, (long)(interval.Ticks * factor)));

            try
            {
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await RunPeriodicProbeCycleAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception)
            {
                // Keep periodic probe loop alive across unexpected transient probe failures.
            }
        }
    }

    private TimeSpan GetEffectivePeriodicInterval()
    {
        if (_options.PeriodicIntervalOverride is { } overrideInterval)
        {
            return overrideInterval;
        }

        int seconds = _policyStore.CurrentConfig is GatewayConfig gw
            ? Math.Clamp(gw.ProbeIntervalSeconds, 60, 3600)
            : 60;
        return TimeSpan.FromSeconds(seconds);
    }

    private static void AddSkippedStages(List<DiagnosticStageResult> stages, DiagnosticStageId startingStage)
    {
        ReadOnlySpan<DiagnosticStageId> allStages =
        [
            DiagnosticStageId.LocalListener,
            DiagnosticStageId.GatewayTcp,
            DiagnosticStageId.Tls,
            DiagnosticStageId.Authorization,
            DiagnosticStageId.DestinationDns,
            DiagnosticStageId.DestinationTcp,
            DiagnosticStageId.SqlAuth
        ];

        bool emit = false;
        foreach (DiagnosticStageId stage in allStages)
        {
            if (stage == startingStage)
            {
                emit = true;
            }

            if (emit)
            {
                string detail = stage == DiagnosticStageId.SqlAuth
                    ? "SQL authentication probe skipped by policy."
                    : "Skipped due to prior stage failure.";
                stages.Add(new DiagnosticStageResult(stage, DiagnosticStageState.Skipped, 0, null, detail));
            }
        }
    }

    private static long ToDurationMs(TimeSpan elapsed) =>
        Math.Max(0L, (long)elapsed.TotalMilliseconds);
}
