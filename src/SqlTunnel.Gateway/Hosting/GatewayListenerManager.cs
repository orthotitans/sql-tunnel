namespace SqlTunnel.Gateway.Hosting;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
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
    private static readonly int[] BackoffSeconds = [1, 2, 4, 8, 16, 30];

    private readonly IClock _clock;
    private readonly IPolicyStore _policyStore;
    private readonly WindowsCertificateInventory _certificateInventory;
    private readonly TunnelCertificateValidator _certificateValidator;
    private readonly GatewayForwardingEngine _forwardingEngine;
    private readonly ILogEventStore _logStore;
    private readonly TunnelMetricsRegistry _metrics;
    private readonly IGatewayEventLogSink _eventLog;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private ITransportListener? _activeListener;
    private X509Certificate2? _activeServerCert;
    private GatewayConfig? _desiredConfig;
    private CancellationTokenSource? _lifecycleCts;
    private CancellationTokenSource? _recoveryWakeCts;
    private Task? _recoveryTask;
    private int _disposed;

    public GatewayListenerManager(
        IClock clock,
        IPolicyStore policyStore,
        WindowsCertificateInventory certificateInventory,
        TunnelCertificateValidator certificateValidator,
        GatewayForwardingEngine forwardingEngine,
        ILogEventStore logStore,
        TunnelMetricsRegistry metrics,
        IGatewayEventLogSink eventLog)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _certificateInventory = certificateInventory ?? throw new ArgumentNullException(nameof(certificateInventory));
        _certificateValidator = certificateValidator ?? throw new ArgumentNullException(nameof(certificateValidator));
        _forwardingEngine = forwardingEngine ?? throw new ArgumentNullException(nameof(forwardingEngine));
        _logStore = logStore ?? throw new ArgumentNullException(nameof(logStore));
        _metrics = metrics ?? throw new ArgumentNullException(nameof(metrics));
        _eventLog = eventLog ?? throw new ArgumentNullException(nameof(eventLog));
    }

    public bool IsBound => _activeListener?.State == ListenerState.Bound;

    public ListenerState State => _activeListener?.State ?? _lastFailedState ?? ListenerState.Disabled;

    public IPEndPoint? BoundEndpoint => _activeListener?.BoundEndpoint;

    public ErrorCode? LastError => _activeListener?.LastError ?? _lastError;

    private ListenerState? _lastFailedState;
    private ErrorCode? _lastError;

    public async Task ReconcileAsync(GatewayConfig config, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(config);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _lifecycleCts ??= new CancellationTokenSource();

            bool listenerChanged = _desiredConfig is null ||
                                   !ListenersEqual(_desiredConfig.Listener, config.Listener) ||
                                   _desiredConfig.Features.WebSocket != config.Features.WebSocket ||
                                   !LimitsEqual(_desiredConfig.Limits, config.Limits);

            _desiredConfig = config;

            if (!listenerChanged && _activeListener is { State: ListenerState.Bound })
            {
                return;
            }

            if (_activeListener is not null)
            {
                TimeSpan drainTimeout = TimeSpan.FromSeconds(Math.Max(1, config.Limits.StopDrainSeconds));
                await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);
            }

            if (await TryStartListenerLockedAsync(config, cancellationToken).ConfigureAwait(false))
            {
                await StopRecoveryLoopLockedAsync().ConfigureAwait(false);
            }
            else
            {
                EnsureRecoveryLoopRunningLocked();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void TriggerEarlyRecovery()
    {
        if (Volatile.Read(ref _disposed) != 0 || IsBound)
        {
            return;
        }

        try
        {
            _recoveryWakeCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async Task StopAsync(TimeSpan drainTimeout, CancellationToken cancellationToken)
    {
        CancellationTokenSource? lifecycleCts;
        Task? recoveryTask;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lifecycleCts = _lifecycleCts;
            _lifecycleCts = null;
            recoveryTask = _recoveryTask;
            _recoveryTask = null;

            if (lifecycleCts is not null)
            {
                await lifecycleCts.CancelAsync().ConfigureAwait(false);
            }

            await StopCurrentListenerLockedAsync(drainTimeout, cancellationToken).ConfigureAwait(false);
            _recoveryWakeCts?.Dispose();
            _recoveryWakeCts = null;
        }
        finally
        {
            _gate.Release();
        }

        if (recoveryTask is not null)
        {
            try
            {
                await recoveryTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        lifecycleCts?.Dispose();
    }

    public bool ValidatePeerCertificate(
        X509Certificate2? certificate,
        X509Chain? chain,
        PeerCertificateValidationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (certificate is null)
        {
            _metrics.RecordHandshakeRejected("missing_cert");
            return false;
        }

        string fingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(certificate);
        if (_policyStore.IsFingerprintRevoked(fingerprint))
        {
            _metrics.RecordHandshakeRejected("revoked");
            return false;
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
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_TLS_PEER_REJECTED",
                LogSeverity.Warning,
                $"Rejected client TLS certificate ({result.FailureReason ?? "validation failed"}).",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: result.ErrorCode ?? ErrorCode.TlsValidationFailed));
            return false;
        }

        return true;
    }

    public ValueTask<bool> RevalidateActivePeerAsync(
        IAuthenticatedDuplex duplex,
        string routeId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (duplex is TlsAuthenticatedDuplex { PeerCertificate: { } peerCert } &&
            _policyStore.CurrentConfig is GatewayConfig gw)
        {
            var context = new PeerCertificateValidationContext(
                IsServerSide: true,
                ExpectedServerName: null,
                Trust: gw.Listener.Trust,
                RemoteAddress: duplex.RemoteAddress,
                RemotePort: duplex.RemotePort,
                Transport: duplex.Transport);

            bool valid = ValidatePeerCertificate(peerCert, chain: null, context);
            if (!valid && !string.IsNullOrWhiteSpace(duplex.PeerFingerprintSha256))
            {
                _policyStore.MarkSecurityRevoked([duplex.PeerFingerprintSha256]);
            }

            return ValueTask.FromResult(valid);
        }

        return ValueTask.FromResult(true);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
        _gate.Dispose();
    }

    private async Task<bool> TryStartListenerLockedAsync(GatewayConfig config, CancellationToken cancellationToken)
    {
        TlsTransportServerOptions serverOptions = BuildServerOptions();
        ITransportListener listener;
        try
        {
            listener = CreateListener(config, serverOptions);
        }
        catch (TransportException ex)
        {
            _lastFailedState = ListenerState.BindFailed;
            _lastError = ex.ErrorCode;
            RecordBindFailure(config.Listener, ex);
            return false;
        }

        try
        {
            await listener.StartAsync(_forwardingEngine.HandleConnectionAsync, cancellationToken).ConfigureAwait(false);
            _activeListener = listener;
            _lastFailedState = null;
            _lastError = null;
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_LISTENER_BOUND",
                LogSeverity.Info,
                $"Gateway {config.Listener.Transport} listener bound at {listener.BoundEndpoint}.",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));
            _eventLog.WriteInformation(1002, $"Gateway listener bound at {listener.BoundEndpoint} ({config.Listener.Transport}).");
            return true;
        }
        catch (TransportException ex)
        {
            _lastFailedState = ListenerState.BindFailed;
            _lastError = ex.ErrorCode;
            await listener.DisposeAsync().ConfigureAwait(false);
            DisposeActiveServerCert();
            RecordBindFailure(config.Listener, ex);
            return false;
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

    private TlsTransportServerOptions BuildServerOptions()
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

                DisposeActiveServerCert();
                _activeServerCert = cert;
                return cert;
            },
            PeerCertificateValidator = (cert, chain, _, ctx) => ValidatePeerCertificate(cert, chain, ctx),
            IdentityResolver = ResolvePeerIdentityId,
            OnPreTlsRejected = _ => _metrics.RecordHandshakeRejected("cidr_denied")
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

        CancellationToken lifecycleToken = _lifecycleCts?.Token ?? CancellationToken.None;
        _recoveryTask = RunRecoveryLoopAsync(lifecycleToken);
    }

    private async Task StopRecoveryLoopLockedAsync()
    {
        Task? task = _recoveryTask;
        _recoveryTask = null;

        try
        {
            _recoveryWakeCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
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

    private async Task RunRecoveryLoopAsync(CancellationToken lifecycleToken)
    {
        int attempt = 0;
        while (!lifecycleToken.IsCancellationRequested)
        {
            int baseSeconds = BackoffSeconds[Math.Min(attempt, BackoffSeconds.Length - 1)];
            double jitter = 0.8 + (Random.Shared.NextDouble() * 0.4); // +/- 20%
            TimeSpan delay = TimeSpan.FromMilliseconds(Math.Max(100, baseSeconds * 1000.0 * jitter));

            CancellationTokenSource wakeCts = new();
            _recoveryWakeCts?.Dispose();
            _recoveryWakeCts = wakeCts;

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(lifecycleToken, wakeCts.Token);
            try
            {
                await Task.Delay(delay, linkedCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (lifecycleToken.IsCancellationRequested)
            {
                break;
            }
            catch (OperationCanceledException)
            {
                // Early wake triggered (e.g. network change or config update).
                attempt = 0;
            }

            if (lifecycleToken.IsCancellationRequested)
            {
                break;
            }

            await _gate.WaitAsync(lifecycleToken).ConfigureAwait(false);
            try
            {
                if (_activeListener is { State: ListenerState.Bound } || _desiredConfig is null)
                {
                    break;
                }

                if (await TryStartListenerLockedAsync(_desiredConfig, lifecycleToken).ConfigureAwait(false))
                {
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

            try
            {
                await listener.StopAsync(drainCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!outerToken.IsCancellationRequested)
            {
                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "GW_STOP_DRAIN_TIMEOUT",
                    LogSeverity.Warning,
                    $"Listener stop drain reached {drainTimeout.TotalSeconds:0.#}s deadline; forcing connection disposal.",
                    RouteId: null,
                    CorrelationId: null,
                    ErrorCode: null));
            }

            await listener.DisposeAsync().ConfigureAwait(false);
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
