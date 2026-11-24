namespace SqlTunnel.Transport.Relay;

using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public sealed record GatewayForwardingOptions
{
    public TimeSpan CredentialRevalidationInterval { get; init; } = TimeSpan.FromSeconds(60);

    public Func<IAuthenticatedDuplex, string, CancellationToken, ValueTask<bool>>? ActiveCredentialValidator { get; init; }

    public RelayOptions? RelayOptions { get; init; }

    public TimeSpan? SetupDeadlineOverride { get; init; }

    public TimeSpan? RequestDeadlineOverride { get; init; }
}

public sealed class GatewayForwardingEngine
{
    private readonly IPolicyStore _policyStore;
    private readonly ISessionRegistry _sessionRegistry;
    private readonly IRouteRegistry _routeRegistry;
    private readonly ICircuitBreakerRegistry _circuitBreakerRegistry;
    private readonly PolicyCheckedTargetDialer _targetDialer;
    private readonly BoundedDuplexRelay _relay;
    private readonly IClock _clock;
    private readonly ILogEventStore? _logStore;
    private readonly GatewayForwardingOptions _options;

    public GatewayForwardingEngine(
        IPolicyStore policyStore,
        ISessionRegistry sessionRegistry,
        IRouteRegistry routeRegistry,
        ICircuitBreakerRegistry circuitBreakerRegistry,
        PolicyCheckedTargetDialer targetDialer,
        BoundedDuplexRelay relay,
        IClock? clock = null,
        ILogEventStore? logStore = null,
        GatewayForwardingOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(policyStore);
        ArgumentNullException.ThrowIfNull(sessionRegistry);
        ArgumentNullException.ThrowIfNull(routeRegistry);
        ArgumentNullException.ThrowIfNull(circuitBreakerRegistry);
        ArgumentNullException.ThrowIfNull(targetDialer);
        ArgumentNullException.ThrowIfNull(relay);

        _policyStore = policyStore;
        _sessionRegistry = sessionRegistry;
        _routeRegistry = routeRegistry;
        _circuitBreakerRegistry = circuitBreakerRegistry;
        _targetDialer = targetDialer;
        _relay = relay;
        _clock = clock ?? SystemClock.Instance;
        _logStore = logStore;
        _options = options ?? new GatewayForwardingOptions();
    }

    public async Task HandleConnectionAsync(IAuthenticatedDuplex duplex, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(duplex);

        LimitsConfig? limits = _policyStore.CurrentConfig?.Limits;
        TimeSpan setupDeadline = _options.SetupDeadlineOverride
            ?? TimeSpan.FromSeconds(limits?.GatewaySetupSeconds ?? Stg1Constants.DefaultGatewaySetupSeconds);
        TimeSpan requestDeadline = _options.RequestDeadlineOverride
            ?? TimeSpan.FromSeconds(limits?.RequestSeconds ?? Stg1Constants.DefaultRequestSeconds);

        using var setupCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (setupDeadline > TimeSpan.Zero && setupDeadline != Timeout.InfiniteTimeSpan)
        {
            setupCts.CancelAfter(setupDeadline);
        }

        ISessionLease? sessionLease = null;
        Socket? targetSocket = null;
        string? routeId = null;
        Guid correlationId = Guid.Empty;

        try
        {
            // 1. Read STG1 request bounded by request deadline & overall setup deadline.
            Stg1ReadResult readResult;
            using (var requestCts = CancellationTokenSource.CreateLinkedTokenSource(setupCts.Token))
            {
                if (requestDeadline > TimeSpan.Zero && requestDeadline != Timeout.InfiniteTimeSpan)
                {
                    requestCts.CancelAfter(requestDeadline);
                }

                try
                {
                    readResult = await Stg1WireCodec.ReadRequestAsync(duplex.Stream, requestCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    Log(LogSeverity.Warning, "GW_REQ_TIMEOUT", "Gateway STG1 request timed out.", null, null, ErrorCode.ProtocolInvalid);
                    duplex.Abort();
                    return;
                }
                catch (IOException)
                {
                    duplex.Abort();
                    return;
                }
            }

            if (readResult.Outcome == Stg1ReadOutcome.EndOfStream)
            {
                return;
            }

            if (readResult.Outcome != Stg1ReadOutcome.Success || readResult.Request is null)
            {
                await TryWriteResponseAsync(duplex.Stream, readResult.FailureStatus, readResult.FailureReason, setupCts.Token).ConfigureAwait(false);
                Log(LogSeverity.Warning, "GW_REQ_INVALID", "Gateway rejected invalid STG1 request.", null, null, readResult.ErrorCode);
                return;
            }

            routeId = readResult.Request.RouteId;
            correlationId = readResult.Request.CorrelationId;

            string? normalizedFingerprint = string.IsNullOrWhiteSpace(duplex.PeerFingerprintSha256)
                ? null
                : duplex.PeerFingerprintSha256.Trim().ToUpperInvariant();

            Guid sessionId = Guid.NewGuid();
            long reservedPolicyGeneration;
            RouteTargetSnapshot? targetSnapshot;
            bool circuitBreakerEnabled;
            LimitsConfig? activeLimits;

            // 2. Authorize route, peer identity, breaker, and reserve capacity under read barrier.
            using (await _policyStore.AcquireReadBarrierAsync(setupCts.Token).ConfigureAwait(false))
            {
                PolicySnapshot? policySnapshot = _policyStore.GetSnapshot();
                reservedPolicyGeneration = policySnapshot?.Generation ?? _policyStore.CurrentGeneration;
                activeLimits = policySnapshot?.Config.Limits ?? limits;
                circuitBreakerEnabled = policySnapshot?.EffectiveFeatures.CircuitBreaker == true;

                if (normalizedFingerprint is null ||
                    _policyStore.IsFingerprintRevoked(normalizedFingerprint) ||
                    !_policyStore.IsRouteEnabled(routeId) ||
                    !_policyStore.TryAuthorizeIdentity(normalizedFingerprint, routeId, out string? identityId) ||
                    !_policyStore.TryGetRouteTarget(routeId, out targetSnapshot) ||
                    targetSnapshot is null)
                {
                    await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.Denied, (byte)Stg1Reason.Denied, setupCts.Token).ConfigureAwait(false);
                    Log(LogSeverity.Warning, "GW_ROUTE_DENIED", "Gateway denied route authorization.", routeId, correlationId, ErrorCode.RouteDenied);
                    return;
                }

                if (_sessionRegistry.IsRouteDraining(routeId, _clock.UtcNow))
                {
                    await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.Busy, setupCts.Token).ConfigureAwait(false);
                    Log(LogSeverity.Warning, "GW_ROUTE_DRAINING", "Gateway rejected admission because route is draining.", routeId, correlationId, ErrorCode.CapacityExceeded);
                    return;
                }

                if (circuitBreakerEnabled && !_circuitBreakerRegistry.AllowAttempt(routeId, _clock.UtcNow))
                {
                    _routeRegistry.UpdateReachability(routeId, ReachabilityState.CircuitOpen, ReachabilitySource.Observed, _clock.UtcNow, ErrorCode.CircuitOpen);
                    await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.CircuitOpen, setupCts.Token).ConfigureAwait(false);
                    Log(LogSeverity.Warning, "GW_CIRCUIT_OPEN", "Gateway rejected admission because circuit breaker is open.", routeId, correlationId, ErrorCode.CircuitOpen);
                    return;
                }

                if (!_sessionRegistry.TryReserveSession(
                    sessionId,
                    correlationId,
                    routeId,
                    identityId,
                    normalizedFingerprint,
                    reservedPolicyGeneration,
                    targetSnapshot.Quota,
                    out sessionLease) || sessionLease is null)
                {
                    await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.Busy, setupCts.Token).ConfigureAwait(false);
                    Log(LogSeverity.Warning, "GW_CAPACITY_EXCEEDED", "Gateway rejected admission due to session capacity limit.", routeId, correlationId, ErrorCode.CapacityExceeded);
                    return;
                }
            }

            // 3. Dial destination outside the policy barrier using validated IP literals.
            TargetDialResult dialResult;
            using (var dialCts = CancellationTokenSource.CreateLinkedTokenSource(setupCts.Token, sessionLease.SessionToken))
            {
                dialResult = await _targetDialer.DialAsync(targetSnapshot, activeLimits, dialCts.Token).ConfigureAwait(false);
            }

            if (!dialResult.Succeeded || dialResult.Socket is null)
            {
                ErrorCode failCode = dialResult.ErrorCode ?? ErrorCode.TargetUnavailable;
                if (circuitBreakerEnabled && IsTransientDialFailure(failCode))
                {
                    _circuitBreakerRegistry.RecordTransientFailure(routeId, _clock.UtcNow);
                }

                ReachabilityState reachability = failCode == ErrorCode.TargetPolicyFailed
                    ? ReachabilityState.Denied
                    : ReachabilityState.Unavailable;
                _routeRegistry.UpdateReachability(routeId, reachability, ReachabilitySource.Observed, _clock.UtcNow, failCode);

                await TryWriteResponseAsync(duplex.Stream, (byte)dialResult.Status, (byte)dialResult.Reason, setupCts.Token).ConfigureAwait(false);
                Log(LogSeverity.Warning, "GW_TARGET_DIAL_FAILED", dialResult.Detail, routeId, correlationId, failCode);
                return;
            }

            targetSocket = dialResult.Socket;

            // 4. Reacquire policy barrier before ACK to ensure no security/revocation race occurred during dial.
            using (await _policyStore.AcquireReadBarrierAsync(setupCts.Token).ConfigureAwait(false))
            {
                bool stillValid =
                    !sessionLease.SessionToken.IsCancellationRequested &&
                    !_policyStore.IsFingerprintRevoked(normalizedFingerprint) &&
                    _policyStore.IsRouteEnabled(routeId) &&
                    _policyStore.TryAuthorizeIdentity(normalizedFingerprint, routeId, out _) &&
                    !_sessionRegistry.IsRouteDraining(routeId, _clock.UtcNow) &&
                    _policyStore.CurrentGeneration == reservedPolicyGeneration;

                if (!stillValid)
                {
                    await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.Denied, (byte)Stg1Reason.Denied, setupCts.Token).ConfigureAwait(false);
                    Log(LogSeverity.Warning, "GW_POLICY_CHANGED", "Gateway revoked session during target setup.", routeId, correlationId, ErrorCode.RouteDenied);
                    return;
                }

                if (circuitBreakerEnabled)
                {
                    _circuitBreakerRegistry.RecordSuccess(routeId, _clock.UtcNow);
                }

                _routeRegistry.UpdateReachability(routeId, ReachabilityState.Reachable, ReachabilitySource.Observed, _clock.UtcNow);
                sessionLease.TransitionToForwarding();
            }

            // 5. Write STG1 ACK outside policy barrier.
            if (!await TryWriteResponseAsync(duplex.Stream, (byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, setupCts.Token).ConfigureAwait(false))
            {
                return;
            }

            // 6. Start active credential revalidation hook (60s default) alongside bounded duplex relay.
            using var relayMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, sessionLease.SessionToken);
            Task revalidationTask = RunActiveCredentialRevalidationAsync(
                duplex,
                routeId,
                normalizedFingerprint,
                sessionLease,
                relayMonitorCts);

            RelayOptions relayOptions = _options.RelayOptions ?? new RelayOptions
            {
                HalfCloseDrainTimeout = TimeSpan.FromSeconds(activeLimits?.HalfCloseDrainSeconds ?? Stg1Constants.DefaultHalfCloseDrainSeconds),
                StopDrainTimeout = TimeSpan.FromSeconds(activeLimits?.StopDrainSeconds ?? Stg1Constants.DefaultStopDrainSeconds)
            };

            RelayResult relayResult = await _relay.RelayAsync(
                duplex,
                targetSocket,
                sessionLease,
                relayOptions,
                cancellationToken).ConfigureAwait(false);

            await relayMonitorCts.CancelAsync().ConfigureAwait(false);
            await revalidationTask.ConfigureAwait(false);

            Log(
                LogSeverity.Info,
                "GW_SESSION_CLOSED",
                $"Session closed ({relayResult.TerminationReason}); up={relayResult.BytesUp}, down={relayResult.BytesDown}.",
                routeId,
                correlationId,
                null);
        }
        catch (OperationCanceledException)
        {
            duplex.Abort();
        }
        finally
        {
            targetSocket?.Dispose();
            if (sessionLease is not null)
            {
                await sessionLease.DisposeAsync().ConfigureAwait(false);
            }

            await duplex.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task RunActiveCredentialRevalidationAsync(
        IAuthenticatedDuplex duplex,
        string routeId,
        string normalizedFingerprint,
        ISessionLease sessionLease,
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
                bool valid =
                    !sessionLease.SessionToken.IsCancellationRequested &&
                    !_policyStore.IsFingerprintRevoked(normalizedFingerprint) &&
                    _policyStore.IsRouteEnabled(routeId) &&
                    _policyStore.TryAuthorizeIdentity(normalizedFingerprint, routeId, out _);

                if (valid && _options.ActiveCredentialValidator is not null)
                {
                    valid = await _options.ActiveCredentialValidator(duplex, routeId, relayMonitorCts.Token).ConfigureAwait(false);
                }

                if (!valid)
                {
                    Log(
                        LogSeverity.Warning,
                        "GW_CREDENTIAL_REVOKED",
                        "Active credential revalidation failed; terminating active session.",
                        routeId,
                        sessionLease.CorrelationId,
                        ErrorCode.RouteDenied);
                    await _sessionRegistry.TerminateSessionAsync(sessionLease.SessionId, "system:revalidation", CancellationToken.None).ConfigureAwait(false);
                    duplex.Abort();
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static bool IsTransientDialFailure(ErrorCode errorCode) =>
        errorCode is ErrorCode.DnsFailed
            or ErrorCode.TargetRefused
            or ErrorCode.TargetTimeout
            or ErrorCode.TargetUnavailable;

    private static async Task<bool> TryWriteResponseAsync(Stream stream, byte status, byte reason, CancellationToken cancellationToken)
    {
        byte[] response = [status, reason];
        try
        {
            await stream.WriteAsync(response, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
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
}
