namespace SqlTunnel.Gateway.Hosting;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;
using SqlTunnel.Transport.Wss;

public sealed class GatewayListenerManager : IAsyncDisposable
{
    private const int AuditQueueCapacity = 1024;
    private static readonly TimeSpan AuditWarningThrottle = TimeSpan.FromSeconds(30);
    private static readonly int[] BackoffSeconds = [1, 2, 4, 8, 16, 30];

    private readonly IClock _clock;
    private readonly IPolicyStore _policyStore;
    private readonly WindowsCertificateInventory _certificateInventory;
    private readonly TunnelCertificateValidator _certificateValidator;
    private readonly GatewayForwardingEngine _forwardingEngine;
    private readonly ILogEventStore _logStore;
    private readonly TunnelMetricsRegistry _metrics;
    private readonly IGatewayEventLogSink _eventLog;
    private readonly IAuditSink? _auditSink;
    private readonly ISessionRegistry? _sessionRegistry;
    private readonly SemaphoreSlim _reconcileGate = new(1, 1);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _recoveryWakeSync = new();
    private readonly Channel<AuditEvent>? _auditChannel;
    private readonly Task? _auditWorkerTask;

    private ITransportListener? _activeListener;
    private X509Certificate2? _activeServerCert;
    private GatewayConfig? _desiredConfig;
    private CancellationTokenSource? _lifecycleCts;
    private CancellationTokenSource? _recoveryStopCts;
    private CancellationTokenSource? _recoveryWakeCts;
    private Task? _recoveryTask;
    private long _droppedOrFailedAuditEvents;
    private long _lastAuditWarningTimestampTicks;
    private int _hasObservedAsyncAuditSink;
    private int _disposed;

    public GatewayListenerManager(
        IClock clock,
        IPolicyStore policyStore,
        WindowsCertificateInventory certificateInventory,
        TunnelCertificateValidator certificateValidator,
        GatewayForwardingEngine forwardingEngine,
        ILogEventStore logStore,
        TunnelMetricsRegistry metrics,
        IGatewayEventLogSink eventLog,
        IAuditSink? auditSink = null,
        ISessionRegistry? sessionRegistry = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _certificateInventory = certificateInventory ?? throw new ArgumentNullException(nameof(certificateInventory));
        _certificateValidator = certificateValidator ?? throw new ArgumentNullException(nameof(certificateValidator));
        _forwardingEngine = forwardingEngine ?? throw new ArgumentNullException(nameof(forwardingEngine));
        _logStore = logStore ?? throw new ArgumentNullException(nameof(logStore));
        _metrics = metrics ?? throw new ArgumentNullException(nameof(metrics));
        _eventLog = eventLog ?? throw new ArgumentNullException(nameof(eventLog));
        _auditSink = auditSink;
        _sessionRegistry = sessionRegistry;

        if (_auditSink is not null)
        {
            _auditChannel = Channel.CreateBounded<AuditEvent>(new BoundedChannelOptions(AuditQueueCapacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false
            });
            _auditWorkerTask = Task.Run(RunAuditWriterLoopAsync);
        }
    }

    public bool IsBound => _activeListener?.State == ListenerState.Bound;

    public ListenerState State => _activeListener?.State ?? _lastFailedState ?? ListenerState.Disabled;

    public IPEndPoint? BoundEndpoint => _activeListener?.BoundEndpoint;

    public ErrorCode? LastError => _activeListener?.LastError ?? _lastError;

    private ListenerState? _lastFailedState;
    private ErrorCode? _lastError;

    public Task ReconcileAsync(GatewayConfig config, CancellationToken cancellationToken) =>
        ReconcileAsync(config, throwOnFailure: false, cancellationToken);

    public async Task ReconcileAsync(GatewayConfig config, bool throwOnFailure, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _reconcileGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Task? recoveryToAwait = null;
            CancellationTokenSource? recoveryStopToDispose = null;

            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _lifecycleCts ??= new CancellationTokenSource();

                GatewayConfig? previousConfig = _desiredConfig;
                bool listenerChanged = previousConfig is null ||
                                       !ListenersEqual(previousConfig.Listener, config.Listener) ||
                                       previousConfig.Features.WebSocket != config.Features.WebSocket ||
                                       !LimitsEqual(previousConfig.Limits, config.Limits);

                if (!listenerChanged && _activeListener is { State: ListenerState.Bound })
                {
                    _desiredConfig = config;
                    return;
                }

                if (throwOnFailure)
                {
                    // Stage certificate & feature availability before disrupting the active listener.
                    ValidateStagedListenerPrerequisites(config);

                    if (_activeListener is not null &&
                        previousConfig is not null &&
                        EndpointChanged(previousConfig.Listener, config.Listener))
                    {
                        // Endpoint changed: bind new listener first while previous remains active.
                        (bool started, ITransportListener? nextListener, X509Certificate2? nextCert, TransportException? startError) =
                            await TryBuildAndStartListenerLockedAsync(config, cancellationToken).ConfigureAwait(false);

                        if (!started || nextListener is null)
                        {
                            throw startError ?? new TransportException(ErrorCode.BindFailed, "Failed to bind new gateway listener.");
                        }

                        TimeSpan drainTimeout = TimeSpan.FromSeconds(Math.Max(1, config.Limits.StopDrainSeconds));
                        await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);

                        _activeListener = nextListener;
                        _activeServerCert = nextCert;
                        _desiredConfig = config;
                        _lastFailedState = null;
                        _lastError = null;
                        (recoveryToAwait, recoveryStopToDispose) = DetachRecoveryLoopLocked();
                    }
                    else
                    {
                        if (_activeListener is not null)
                        {
                            TimeSpan drainTimeout = TimeSpan.FromSeconds(Math.Max(1, config.Limits.StopDrainSeconds));
                            await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);
                        }

                        (bool started, ITransportListener? nextListener, X509Certificate2? nextCert, TransportException? startError) =
                            await TryBuildAndStartListenerLockedAsync(config, cancellationToken).ConfigureAwait(false);

                        if (started && nextListener is not null)
                        {
                            _activeListener = nextListener;
                            _activeServerCert = nextCert;
                            _desiredConfig = config;
                            _lastFailedState = null;
                            _lastError = null;
                            (recoveryToAwait, recoveryStopToDispose) = DetachRecoveryLoopLocked();
                        }
                        else
                        {
                            if (previousConfig is not null)
                            {
                                (bool restored, ITransportListener? prevListener, X509Certificate2? prevCert, TransportException? restoreError) =
                                    await TryBuildAndStartListenerLockedAsync(previousConfig, CancellationToken.None).ConfigureAwait(false);

                                if (restored && prevListener is not null)
                                {
                                    _activeListener = prevListener;
                                    _activeServerCert = prevCert;
                                    _desiredConfig = previousConfig;
                                    _lastFailedState = null;
                                    _lastError = null;
                                    throw startError ?? new TransportException(ErrorCode.BindFailed, "Failed to activate new gateway listener; restored previous listener.");
                                }

                                _desiredConfig = previousConfig;
                                _lastFailedState = ListenerState.BindFailed;
                                _lastError = ErrorCode.RollbackFailed;
                                EnsureRecoveryLoopRunningLocked();
                                throw startError is not null
                                    ? new TransportException(
                                        ErrorCode.RollbackFailed,
                                        $"New listener activation failed ({startError.Message}) and restoring previous listener failed ({restoreError?.Message}).",
                                        startError)
                                    : new TransportException(
                                        ErrorCode.RollbackFailed,
                                        $"New listener activation failed and restoring previous listener failed ({restoreError?.Message}).");
                            }

                            _desiredConfig = config;
                            EnsureRecoveryLoopRunningLocked();
                            throw startError ?? new TransportException(ErrorCode.BindFailed, "Failed to activate gateway listener.");
                        }
                    }
                }
                else
                {
                    _desiredConfig = config;

                    if (_activeListener is not null)
                    {
                        TimeSpan drainTimeout = TimeSpan.FromSeconds(Math.Max(1, config.Limits.StopDrainSeconds));
                        await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);
                    }

                    (bool started, ITransportListener? nextListener, X509Certificate2? nextCert, _) =
                        await TryBuildAndStartListenerLockedAsync(config, cancellationToken).ConfigureAwait(false);

                    if (started && nextListener is not null)
                    {
                        _activeListener = nextListener;
                        _activeServerCert = nextCert;
                        _lastFailedState = null;
                        _lastError = null;
                        (recoveryToAwait, recoveryStopToDispose) = DetachRecoveryLoopLocked();
                    }
                    else
                    {
                        EnsureRecoveryLoopRunningLocked();
                    }
                }
            }
            finally
            {
                _gate.Release();
            }

            if (recoveryToAwait is not null)
            {
                await AwaitAndDisposeRecoveryTaskAsync(recoveryToAwait, recoveryStopToDispose).ConfigureAwait(false);
            }
            else
            {
                recoveryStopToDispose?.Dispose();
            }
        }
        finally
        {
            _reconcileGate.Release();
        }
    }

    public void TriggerEarlyRecovery()
    {
        if (Volatile.Read(ref _disposed) != 0 || IsBound)
        {
            return;
        }

        lock (_recoveryWakeSync)
        {
            try
            {
                _recoveryWakeCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public async Task StopAsync(TimeSpan drainTimeout, CancellationToken cancellationToken)
    {
        CancellationTokenSource? lifecycleCts;
        Task? recoveryTask;
        CancellationTokenSource? recoveryStopCts;

        await _reconcileGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                lifecycleCts = _lifecycleCts;
                _lifecycleCts = null;

                if (lifecycleCts is not null)
                {
                    await lifecycleCts.CancelAsync().ConfigureAwait(false);
                }

                (recoveryTask, recoveryStopCts) = DetachRecoveryLoopLocked();

                await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }

            if (recoveryTask is not null)
            {
                await AwaitAndDisposeRecoveryTaskAsync(recoveryTask, recoveryStopCts).ConfigureAwait(false);
            }
            else
            {
                recoveryStopCts?.Dispose();
            }

            lifecycleCts?.Dispose();
        }
        finally
        {
            _reconcileGate.Release();
        }
    }

    public bool ValidatePeerCertificate(
        X509Certificate2? certificate,
        X509Chain? chain,
        PeerCertificateValidationContext context) =>
        ValidatePeerCertificateCore(certificate, chain, context).IsValid;

    private CertificateValidationResult ValidatePeerCertificateCore(
        X509Certificate2? certificate,
        X509Chain? chain,
        PeerCertificateValidationContext context,
        bool emitAuditOnReject = true)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (certificate is null)
        {
            _metrics.RecordHandshakeRejected("missing_cert");
            const string msg = "Rejected client TLS connection without a peer certificate.";
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_TLS_PEER_REJECTED",
                LogSeverity.Warning,
                msg,
                RouteId: null,
                CorrelationId: null,
                ErrorCode: ErrorCode.TlsValidationFailed));
            if (emitAuditOnReject)
            {
                TryEnqueueAuditNonBlocking(
                    AuditActions.CertificateValidationFailed,
                    "missing-cert",
                    "rejected",
                    ErrorCode.TlsValidationFailed,
                    msg);
            }

            return CertificateValidationResult.Failed(null, msg, _clock.UtcNow);
        }

        string fingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(certificate);
        if (_policyStore.IsFingerprintRevoked(fingerprint))
        {
            _metrics.RecordHandshakeRejected("revoked");
            const string msg = "Rejected revoked client TLS certificate.";
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_TLS_PEER_REJECTED",
                LogSeverity.Warning,
                msg,
                RouteId: null,
                CorrelationId: null,
                ErrorCode: ErrorCode.TlsValidationFailed));
            if (emitAuditOnReject)
            {
                TryEnqueueAuditNonBlocking(
                    AuditActions.CertificateRevoked,
                    fingerprint,
                    "rejected",
                    ErrorCode.TlsValidationFailed,
                    msg);
            }

            return CertificateValidationResult.Failed(fingerprint, msg, _clock.UtcNow);
        }

        HashSet<string>? allowedFingerprints = GetAllowedClientFingerprints();
        List<X509Certificate2>? intermediates = null;
        if (chain is not null && chain.ChainElements.Count > 2)
        {
            intermediates = [];
            for (int i = 1; i < chain.ChainElements.Count - 1; i++)
            {
                intermediates.Add(chain.ChainElements[i].Certificate);
            }
        }

        var request = new CertificateValidationRequest(
            Certificate: certificate,
            Role: CertificateValidationRole.Client,
            Trust: context.Trust,
            AllowedLeafFingerprintsSha256: allowedFingerprints,
            IntermediateCertificates: intermediates);

        CertificateValidationResult result = _certificateValidator.Validate(request);
        if (!result.IsValid)
        {
            _metrics.RecordHandshakeRejected("cert_validation_failed");
            string msg = $"Rejected client TLS certificate ({result.FailureReason ?? "validation failed"}).";
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_TLS_PEER_REJECTED",
                LogSeverity.Warning,
                msg,
                RouteId: null,
                CorrelationId: null,
                ErrorCode: result.ErrorCode ?? ErrorCode.TlsValidationFailed));
            if (emitAuditOnReject)
            {
                TryEnqueueAuditNonBlocking(
                    AuditActions.CertificateValidationFailed,
                    fingerprint,
                    "rejected",
                    result.ErrorCode ?? ErrorCode.TlsValidationFailed,
                    msg);
            }
        }

        return result;
    }

    public ValueTask<bool> RevalidateActivePeerAsync(
        IAuthenticatedDuplex duplex,
        string routeId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (duplex is not TlsAuthenticatedDuplex { PeerCertificate: { } peerCert })
        {
            return ValueTask.FromResult(true);
        }

        var context = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: (_policyStore.CurrentConfig as GatewayConfig)?.Listener.Trust ?? new TrustConfig([], RevocationModeSetting.Online),
            RemoteAddress: duplex.RemoteAddress,
            RemotePort: duplex.RemotePort,
            Transport: duplex.Transport);

        return RevalidateActivePeerCertificateAsync(
            peerCert,
            duplex.PeerIdentityId,
            duplex.PeerFingerprintSha256,
            context,
            routeId,
            cancellationToken);
    }

    internal async ValueTask<bool> RevalidateActivePeerCertificateAsync(
        X509Certificate2 peerCert,
        string? peerIdentityId,
        string? peerFingerprintSha256,
        PeerCertificateValidationContext context,
        string routeId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (_policyStore.CurrentConfig is not GatewayConfig gw)
        {
            return true;
        }

        PeerCertificateValidationContext effectiveContext = context with { Trust = gw.Listener.Trust };

        CertificateValidationResult result;
        try
        {
            result = ValidatePeerCertificateCore(peerCert, chain: null, effectiveContext, emitAuditOnReject: false);
        }
        catch (Exception ex) when (ex is ObjectDisposedException or CryptographicException)
        {
            // Peer duplex was concurrently aborted/disposed; terminate revalidation cleanly without blacklisting.
            return false;
        }

        if (result.IsValid)
        {
            return true;
        }

        string target = peerIdentityId ?? peerFingerprintSha256 ?? routeId;
        bool explicitRevocation = IsExplicitRevocationFailure(result.FailureReason);

        if (explicitRevocation && !string.IsNullOrWhiteSpace(peerFingerprintSha256))
        {
            _policyStore.MarkSecurityRevoked([peerFingerprintSha256]);
            await TryRecordAuditAsync(
                AuditActions.CertificateRevoked,
                target,
                "revoked",
                ErrorCode.TlsValidationFailed,
                $"Active peer certificate revoked during revalidation ({result.FailureReason}).",
                CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            // Transient revocation network error or non-revocation validation failure:
            // terminate active session and audit, without permanently blacklisting the identity until restart.
            await TryRecordAuditAsync(
                AuditActions.SessionRevoked,
                target,
                "terminated",
                result.ErrorCode ?? ErrorCode.TlsValidationFailed,
                $"Active session terminated on credential revalidation ({result.FailureReason ?? "validation failed"}).",
                CancellationToken.None).ConfigureAwait(false);
        }

        return false;
    }

    public long DroppedOrFailedAuditCount => Interlocked.Read(ref _droppedOrFailedAuditEvents);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
        _auditChannel?.Writer.TryComplete();
        if (_auditWorkerTask is not null)
        {
            try
            {
                await _auditWorkerTask.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        _gate.Dispose();
        _reconcileGate.Dispose();
    }

    private void ValidateStagedListenerPrerequisites(GatewayConfig config)
    {
        if (config.Listener.Transport == TransportKind.WebSocket && !config.Features.WebSocket)
        {
            throw new TransportException(
                ErrorCode.FeatureDisabled,
                "WSS transport is disabled because features.webSocket is false.");
        }

        CertificateRef certRef = config.Listener.Certificate;
        using X509Certificate2? cert = _certificateInventory.TryLoadCertificate(certRef.Store, certRef.FingerprintSha256);
        if (cert is null)
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                $"Gateway server certificate '{certRef.FingerprintSha256}' was not found in store '{certRef.Store}'.");
        }

        if (!cert.HasPrivateKey)
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                $"Gateway server certificate '{certRef.FingerprintSha256}' has no accessible private key.");
        }
    }

    private async Task<(bool Succeeded, ITransportListener? Listener, X509Certificate2? ServerCert, TransportException? Error)>
        TryBuildAndStartListenerLockedAsync(GatewayConfig config, CancellationToken cancellationToken)
    {
        X509Certificate2? stagedCert = null;
        TlsTransportServerOptions serverOptions = BuildServerOptions(cert =>
        {
            stagedCert?.Dispose();
            stagedCert = cert;
        });

        ITransportListener listener;
        try
        {
            listener = CreateListener(config, serverOptions);
        }
        catch (TransportException ex)
        {
            _lastFailedState = ListenerState.BindFailed;
            _lastError = ex.ErrorCode;
            stagedCert?.Dispose();
            RecordBindFailure(config.Listener, ex);
            return (false, null, null, ex);
        }

        try
        {
            await listener.StartAsync(_forwardingEngine.HandleConnectionAsync, cancellationToken).ConfigureAwait(false);
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_LISTENER_BOUND",
                LogSeverity.Info,
                $"Gateway {config.Listener.Transport} listener bound at {listener.BoundEndpoint}.",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));
            _eventLog.WriteInformation(1002, $"Gateway listener bound at {listener.BoundEndpoint} ({config.Listener.Transport}).");
            return (true, listener, stagedCert, null);
        }
        catch (TransportException ex)
        {
            _lastFailedState = ListenerState.BindFailed;
            _lastError = ex.ErrorCode;
            await listener.DisposeAsync().ConfigureAwait(false);
            stagedCert?.Dispose();
            RecordBindFailure(config.Listener, ex);
            return (false, null, null, ex);
        }
        catch
        {
            await listener.DisposeAsync().ConfigureAwait(false);
            stagedCert?.Dispose();
            throw;
        }
    }

    private static ITransportListener CreateListener(GatewayConfig config, TlsTransportServerOptions serverOptions)
    {
        if (config.Listener.Transport == TransportKind.WebSocket)
        {
            if (!config.Features.WebSocket)
            {
                throw new TransportException(
                    ErrorCode.FeatureDisabled,
                    "WSS transport is disabled because features.webSocket is false.");
            }

            return new WssTransportListener(
                $"gw-{config.InstanceId}-wss",
                config.Listener,
                config.Limits,
                config.Features,
                serverOptions);
        }

        return new TlsTransportListener(
            $"gw-{config.InstanceId}-tls",
            config.Listener,
            config.Limits,
            serverOptions);
    }

    private TlsTransportServerOptions BuildServerOptions(Action<X509Certificate2> onCertificateLoaded)
    {
        return new TlsTransportServerOptions
        {
            Clock = _clock,
            CertificateResolver = certRef =>
            {
                X509Certificate2 cert = _certificateInventory.TryLoadCertificate(certRef.Store, certRef.FingerprintSha256)
                    ?? throw new TransportException(
                        ErrorCode.TlsValidationFailed,
                        $"Gateway server certificate '{certRef.FingerprintSha256}' was not found in store '{certRef.Store}'.");

                if (!cert.HasPrivateKey)
                {
                    cert.Dispose();
                    throw new TransportException(
                        ErrorCode.TlsValidationFailed,
                        $"Gateway server certificate '{certRef.FingerprintSha256}' has no accessible private key.");
                }

                onCertificateLoaded(cert);
                return cert;
            },
            PeerCertificateValidator = (cert, chain, _, ctx) => ValidatePeerCertificate(cert, chain, ctx),
            IdentityResolver = ResolvePeerIdentityId,
            OnPreTlsRejected = _ => _metrics.RecordHandshakeRejected("cidr_denied"),
            TryAdmitPendingConnection = _sessionRegistry is null
                ? null
                : ip => _sessionRegistry.TryReservePending(ip, out IDisposable? pendingLease)
                    ? pendingLease
                    : null,
            OnPendingRejected = _ => _metrics.RecordHandshakeRejected("pending_or_rate_limited")
        };
    }

    private string? ResolvePeerIdentityId(X509Certificate2 peerCert)
    {
        if (_policyStore.CurrentConfig is not GatewayConfig gw)
        {
            return null;
        }

        string fp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(peerCert);
        foreach (IdentityConfig identity in gw.Identities)
        {
            if (!identity.Enabled)
            {
                continue;
            }

            foreach (string configuredFp in identity.Fingerprints)
            {
                if (string.Equals(configuredFp.Trim(), fp, StringComparison.OrdinalIgnoreCase))
                {
                    return identity.Id;
                }
            }
        }

        return null;
    }

    private HashSet<string> GetAllowedClientFingerprints()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (_policyStore.CurrentConfig is not GatewayConfig gw)
        {
            return set;
        }

        foreach (IdentityConfig identity in gw.Identities)
        {
            if (!identity.Enabled)
            {
                continue;
            }

            foreach (string fp in identity.Fingerprints)
            {
                if (!string.IsNullOrWhiteSpace(fp))
                {
                    set.Add(fp.Trim().ToUpperInvariant());
                }
            }
        }

        return set;
    }

    private void EnsureRecoveryLoopRunningLocked()
    {
        if (_recoveryTask is not null && !_recoveryTask.IsCompleted)
        {
            return;
        }

        _recoveryStopCts?.Dispose();
        _recoveryStopCts = new CancellationTokenSource();
        CancellationToken lifecycleToken = _lifecycleCts?.Token ?? CancellationToken.None;
        _recoveryTask = RunRecoveryLoopAsync(lifecycleToken, _recoveryStopCts.Token);
    }

    private (Task? RecoveryTask, CancellationTokenSource? RecoveryStopCts) DetachRecoveryLoopLocked()
    {
        Task? task = _recoveryTask;
        CancellationTokenSource? stopCts = _recoveryStopCts;
        _recoveryTask = null;
        _recoveryStopCts = null;

        try
        {
            stopCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        lock (_recoveryWakeSync)
        {
            try
            {
                _recoveryWakeCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        return (task, stopCts);
    }

    private static async Task AwaitAndDisposeRecoveryTaskAsync(Task recoveryTask, CancellationTokenSource? recoveryStopCts)
    {
        try
        {
            await recoveryTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            recoveryStopCts?.Dispose();
        }
    }

    private async Task RunRecoveryLoopAsync(CancellationToken lifecycleToken, CancellationToken recoveryStopToken)
    {
        using var stopLinkedCts = CancellationTokenSource.CreateLinkedTokenSource(lifecycleToken, recoveryStopToken);
        CancellationToken stopToken = stopLinkedCts.Token;
        int attempt = 0;

        while (!stopToken.IsCancellationRequested)
        {
            int baseSeconds = BackoffSeconds[Math.Min(attempt, BackoffSeconds.Length - 1)];
            double jitter = 0.8 + (Random.Shared.NextDouble() * 0.4); // +/- 20%
            TimeSpan delay = TimeSpan.FromMilliseconds(Math.Max(100, baseSeconds * 1000.0 * jitter));

            var wakeCts = new CancellationTokenSource();
            lock (_recoveryWakeSync)
            {
                _recoveryWakeCts = wakeCts;
            }

            try
            {
                using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken, wakeCts.Token);
                try
                {
                    await Task.Delay(delay, delayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
                {
                    break;
                }
                catch (OperationCanceledException)
                {
                    // Early wake triggered (e.g. network change or config update).
                    attempt = 0;
                }
            }
            finally
            {
                lock (_recoveryWakeSync)
                {
                    if (ReferenceEquals(_recoveryWakeCts, wakeCts))
                    {
                        _recoveryWakeCts = null;
                    }
                }

                wakeCts.Dispose();
            }

            if (stopToken.IsCancellationRequested)
            {
                break;
            }

            await _gate.WaitAsync(stopToken).ConfigureAwait(false);
            try
            {
                if (stopToken.IsCancellationRequested || _activeListener is { State: ListenerState.Bound } || _desiredConfig is null)
                {
                    break;
                }

                (bool started, ITransportListener? nextListener, X509Certificate2? nextCert, _) =
                    await TryBuildAndStartListenerLockedAsync(_desiredConfig, stopToken).ConfigureAwait(false);

                if (started && nextListener is not null)
                {
                    _activeListener = nextListener;
                    _activeServerCert = nextCert;
                    _lastFailedState = null;
                    _lastError = null;
                    break;
                }
            }
            finally
            {
                _gate.Release();
            }

            attempt = Math.Min(attempt + 1, BackoffSeconds.Length - 1);
        }
    }

    private async Task StopCurrentListenerLockedAsync(TimeSpan drainTimeout, CancellationToken outerToken)
    {
        ITransportListener? listener = _activeListener;
        _activeListener = null;

        if (listener is not null)
        {
            using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(outerToken);
            if (drainTimeout > TimeSpan.Zero)
            {
                drainCts.CancelAfter(drainTimeout);
            }

            bool timedOut = false;
            try
            {
                await listener.StopAsync(drainCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!outerToken.IsCancellationRequested)
            {
                timedOut = true;
                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "GW_STOP_DRAIN_TIMEOUT",
                    LogSeverity.Warning,
                    $"Listener stop drain reached {drainTimeout.TotalSeconds:0.#}s deadline; forcing connection disposal.",
                    RouteId: null,
                    CorrelationId: null,
                    ErrorCode: null));
            }

            // Avoid blocking for a second StopDrainSeconds wait inside DisposeAsync when StopAsync already drained/timed out.
            if (!timedOut)
            {
                await listener.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                Task disposeTask = listener.DisposeAsync().AsTask();
                _ = disposeTask.ContinueWith(
                    static t => _ = t.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                await Task.WhenAny(disposeTask, Task.Delay(TimeSpan.FromMilliseconds(50), CancellationToken.None)).ConfigureAwait(false);
            }
        }

        DisposeActiveServerCert();
    }

    private void DisposeActiveServerCert()
    {
        _activeServerCert?.Dispose();
        _activeServerCert = null;
    }

    private void RecordBindFailure(ListenerConfig listener, TransportException ex)
    {
        string message = $"Gateway listener failed to bind {listener.BindAddress}:{listener.Port} ({ex.ErrorCode}): {ex.Message}";
        _logStore.Record(new LogEventRecord(
            _clock.UtcNow,
            "GW_LISTENER_BIND_FAILED",
            LogSeverity.Error,
            message,
            RouteId: null,
            CorrelationId: null,
            ErrorCode: ex.ErrorCode));
        _eventLog.WriteError(1003, message);
    }

    private void TryEnqueueAuditNonBlocking(
        string action,
        string target,
        string outcome,
        ErrorCode? errorCode,
        string detail)
    {
        if (_auditSink is null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        var auditEvent = new AuditEvent(
            Guid.NewGuid(),
            Guid.NewGuid(),
            _clock.UtcNow,
            "system",
            action,
            target,
            outcome,
            _policyStore.CurrentConfig?.Revision,
            errorCode,
            detail);

        // In-memory test doubles complete synchronously; invoke non-blockingly when idle and not a disk sink
        // so callers asserting immediate collection state stay deterministic without ever blocking ThreadPool.
        if (_auditSink is not JsonlAuditSink &&
            Volatile.Read(ref _hasObservedAsyncAuditSink) == 0 &&
            _auditChannel is { Reader.Count: 0 })
        {
            try
            {
                Task writeTask = _auditSink.WriteAsync(auditEvent, CancellationToken.None);
                if (writeTask.IsCompleted)
                {
                    if (writeTask.IsFaulted && writeTask.Exception?.InnerException is { } faultEx)
                    {
                        RecordAuditDropOrFailure($"Audit write failed synchronously ({faultEx.Message}).");
                    }

                    return;
                }

                Volatile.Write(ref _hasObservedAsyncAuditSink, 1);
                _ = ObserveAsyncAuditWriteAsync(writeTask);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException)
            {
                RecordAuditDropOrFailure($"Audit write threw synchronously ({ex.Message}).");
                return;
            }
        }

        if (_auditChannel is null || !_auditChannel.Writer.TryWrite(auditEvent))
        {
            RecordAuditDropOrFailure("Bounded TLS audit queue is full; audit event dropped.");
        }
    }

    private async Task ObserveAsyncAuditWriteAsync(Task writeTask)
    {
        try
        {
            await writeTask.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException)
        {
            RecordAuditDropOrFailure($"Async audit write failed ({ex.Message}).");
        }
    }

    private async Task RunAuditWriterLoopAsync()
    {
        if (_auditChannel is null || _auditSink is null)
        {
            return;
        }

        try
        {
            await foreach (AuditEvent auditEvent in _auditChannel.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await _auditSink.WriteAsync(auditEvent, cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException)
                {
                    RecordAuditDropOrFailure($"Queued audit write failed ({ex.Message}).");
                }
            }
        }
        catch (ChannelClosedException)
        {
        }
    }

    private void RecordAuditDropOrFailure(string reason)
    {
        long total = Interlocked.Increment(ref _droppedOrFailedAuditEvents);
        long nowTicks = _clock.UtcNow.UtcTicks;
        long previousTicks = Volatile.Read(ref _lastAuditWarningTimestampTicks);
        if (nowTicks - previousTicks < AuditWarningThrottle.Ticks ||
            Interlocked.CompareExchange(ref _lastAuditWarningTimestampTicks, nowTicks, previousTicks) != previousTicks)
        {
            return;
        }

        string message = $"{reason} Total dropped or failed audit events: {total}.";
        try
        {
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_AUDIT_WRITE_DEGRADED",
                LogSeverity.Warning,
                message,
                RouteId: null,
                CorrelationId: null,
                ErrorCode: ErrorCode.TlsValidationFailed));
            _eventLog.WriteWarning(1004, message);
        }
        catch (Exception)
        {
        }
    }

    private async Task TryRecordAuditAsync(
        string action,
        string target,
        string outcome,
        ErrorCode? errorCode,
        string detail,
        CancellationToken cancellationToken)
    {
        if (_auditSink is null)
        {
            return;
        }

        try
        {
            await _auditSink.WriteAsync(
                new AuditEvent(
                    Guid.NewGuid(),
                    Guid.NewGuid(),
                    _clock.UtcNow,
                    "system",
                    action,
                    target,
                    outcome,
                    _policyStore.CurrentConfig?.Revision,
                    errorCode,
                    detail),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException)
        {
            RecordAuditDropOrFailure($"Async audit write failed ({ex.Message}).");
        }
    }

    private static bool IsExplicitRevocationFailure(string? failureReason)
    {
        if (string.IsNullOrWhiteSpace(failureReason))
        {
            return false;
        }

        if (failureReason.Contains("RevocationStatusUnknown", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("OfflineRevocation", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("UnknownOrUnreachable", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("Revocation check failed closed", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("offline", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("unreachable", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("timed out", StringComparison.OrdinalIgnoreCase) ||
            failureReason.Contains("timeout", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return failureReason.Contains("revoked", StringComparison.OrdinalIgnoreCase);
    }

    private static bool EndpointChanged(ListenerConfig a, ListenerConfig b) =>
        !string.Equals(a.BindAddress, b.BindAddress, StringComparison.Ordinal) ||
        a.Port != b.Port;

    private static bool ListenersEqual(ListenerConfig a, ListenerConfig b) =>
        string.Equals(a.BindAddress, b.BindAddress, StringComparison.Ordinal) &&
        a.Port == b.Port &&
        a.Transport == b.Transport &&
        string.Equals(a.WebSocketPath, b.WebSocketPath, StringComparison.Ordinal) &&
        a.Certificate == b.Certificate &&
        a.Trust.RevocationMode == b.Trust.RevocationMode &&
        a.Trust.TrustedRootFingerprints.SequenceEqual(b.Trust.TrustedRootFingerprints, StringComparer.Ordinal) &&
        a.AllowedSourceCidrs.SequenceEqual(b.AllowedSourceCidrs, StringComparer.Ordinal);

    private static bool LimitsEqual(LimitsConfig a, LimitsConfig b) =>
        a == b;
}
