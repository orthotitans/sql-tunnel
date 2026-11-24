namespace SqlTunnel.Transport.Wss;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Tls;

public sealed class WssTransportListener : ITransportListener
{
    private readonly ListenerConfig _config;
    private readonly LimitsConfig _limits;
    private readonly FeaturesConfig _features;
    private readonly TlsTransportServerOptions _options;
    private readonly IPAddress _bindAddress;
    private readonly SourceCidrFilter _cidrFilter;
    private readonly string _webSocketPath;
    private readonly ConcurrentDictionary<Guid, Task> _activeConnections = new();
    private readonly Lock _lifecycleLock = new();

    private Socket? _listenSocket;
    private CancellationTokenSource? _stopCts;
    private Task? _acceptLoopTask;
    private int _stopped;
    private int _disposed;

    public WssTransportListener(
        string listenerId,
        ListenerConfig config,
        LimitsConfig limits,
        FeaturesConfig features,
        TlsTransportServerOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(listenerId);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(limits);
        ArgumentNullException.ThrowIfNull(features);
        ArgumentNullException.ThrowIfNull(options);

        if (!features.WebSocket)
        {
            throw new TransportException(
                ErrorCode.FeatureDisabled,
                "WSS transport is disabled because features.webSocket is false.");
        }

        if (config.Transport != TransportKind.WebSocket)
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"WssTransportListener requires TransportKind.WebSocket, got {config.Transport}.");
        }

        if (!string.Equals(config.WebSocketPath, Stg1Constants.WebSocketPath, StringComparison.Ordinal))
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"WSS listener webSocketPath must be '{Stg1Constants.WebSocketPath}', got '{config.WebSocketPath}'.");
        }

        ListenerId = listenerId;
        _config = config;
        _limits = limits;
        _features = features;
        _options = options;
        _webSocketPath = config.WebSocketPath!;
        _bindAddress = SocketConfiguration.ParseExplicitBindAddress(config.BindAddress);
        _cidrFilter = SourceCidrFilter.Parse(config.AllowedSourceCidrs);
        State = ListenerState.Disabled;
    }

    public string ListenerId { get; }

    public IPEndPoint? BoundEndpoint { get; private set; }

    public ListenerState State { get; private set; }

    public ErrorCode? LastError { get; private set; }

    public Task StartAsync(
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onAccepted);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (!_features.WebSocket)
        {
            State = ListenerState.Disabled;
            LastError = ErrorCode.FeatureDisabled;
            throw new TransportException(
                ErrorCode.FeatureDisabled,
                "WSS transport is disabled because features.webSocket is false.");
        }

        lock (_lifecycleLock)
        {
            if (_listenSocket is not null)
            {
                throw new InvalidOperationException($"Listener '{ListenerId}' is already started.");
            }

            State = ListenerState.Starting;
            LastError = null;

            X509Certificate2 serverCert = _options.CertificateResolver(_config.Certificate);
            if (!serverCert.HasPrivateKey)
            {
                State = ListenerState.BindFailed;
                LastError = ErrorCode.TlsValidationFailed;
                throw new TransportException(
                    ErrorCode.TlsValidationFailed,
                    $"Server certificate '{_config.Certificate.FingerprintSha256}' has no accessible private key.");
            }

            try
            {
                _listenSocket = SocketConfiguration.CreateBoundTcpListenerSocket(
                    _bindAddress,
                    _config.Port,
                    _limits.AcceptBacklog);
                BoundEndpoint = (IPEndPoint)_listenSocket.LocalEndPoint!;
                State = ListenerState.Bound;
                LastError = null;
            }
            catch (TransportException ex)
            {
                State = ListenerState.BindFailed;
                LastError = ex.ErrorCode;
                throw;
            }

            _stopped = 0;
            _stopCts = new CancellationTokenSource();
            _acceptLoopTask = AcceptLoopAsync(_listenSocket, serverCert, onAccepted, _stopCts.Token);
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Task? acceptLoop;
        Socket? listenSocket;
        CancellationTokenSource? stopCts;

        lock (_lifecycleLock)
        {
            _stopped = 1;
            acceptLoop = _acceptLoopTask;
            listenSocket = _listenSocket;
            stopCts = _stopCts;
            _acceptLoopTask = null;
            _listenSocket = null;
            _stopCts = null;
            State = ListenerState.Disabled;
            BoundEndpoint = null;
        }

        try
        {
            if (stopCts is not null)
            {
                await stopCts.CancelAsync().ConfigureAwait(false);
            }

            listenSocket?.Dispose();

            if (acceptLoop is not null)
            {
                await acceptLoop.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            if (!_activeConnections.IsEmpty)
            {
                await Task.WhenAll(_activeConnections.Values).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            stopCts?.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (Volatile.Read(ref _stopped) != 0)
        {
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(_limits.StopDrainSeconds));
        try
        {
            await StopAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task AcceptLoopAsync(
        Socket listenSocket,
        X509Certificate2 serverCert,
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        CancellationToken stopToken)
    {
        IClock clock = _options.Clock ?? SystemClock.Instance;

        while (!stopToken.IsCancellationRequested)
        {
            Socket clientSocket;
            try
            {
                clientSocket = await listenSocket.AcceptAsync(stopToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (stopToken.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException)
            {
                continue;
            }

            long acceptedTimestamp = clock.GetTimestamp();

            IPEndPoint? remoteEndPoint;
            try
            {
                remoteEndPoint = clientSocket.RemoteEndPoint as IPEndPoint;
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                SocketConfiguration.AbortSocket(clientSocket);
                continue;
            }

            if (remoteEndPoint is null)
            {
                SocketConfiguration.AbortSocket(clientSocket);
                continue;
            }

            IPAddress normalizedRemoteIp = SourceCidrFilter.NormalizeAddress(remoteEndPoint.Address);
            if (!_cidrFilter.IsAllowed(normalizedRemoteIp))
            {
                _options.OnPreTlsRejected?.Invoke(normalizedRemoteIp);
                SocketConfiguration.AbortSocket(clientSocket);
                continue;
            }

            IDisposable? pendingLease = null;
            if (_options.TryAdmitPendingConnection is not null)
            {
                try
                {
                    pendingLease = _options.TryAdmitPendingConnection(normalizedRemoteIp);
                }
                catch
                {
                    SocketConfiguration.AbortSocket(clientSocket);
                    continue;
                }

                if (pendingLease is null)
                {
                    _options.OnPendingRejected?.Invoke(normalizedRemoteIp);
                    SocketConfiguration.AbortSocket(clientSocket);
                    continue;
                }
            }

            Guid connectionId = Guid.NewGuid();
            Task connectionTask = HandleAcceptedSocketAsync(
                connectionId,
                clientSocket,
                serverCert,
                onAccepted,
                pendingLease,
                clock,
                acceptedTimestamp,
                stopToken);
            _activeConnections[connectionId] = connectionTask;
            _ = connectionTask.ContinueWith(
                static (t, state) =>
                {
                    var (dict, id) = ((ConcurrentDictionary<Guid, Task>, Guid))state!;
                    dict.TryRemove(id, out _);
                },
                (_activeConnections, connectionId),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            if (connectionTask.IsCompleted)
            {
                _activeConnections.TryRemove(connectionId, out _);
            }
        }
    }

    private async Task HandleAcceptedSocketAsync(
        Guid connectionId,
        Socket clientSocket,
        X509Certificate2 serverCert,
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        IDisposable? pendingLease,
        IClock clock,
        long acceptedTimestamp,
        CancellationToken stopToken)
    {
        TlsAuthenticatedDuplex? duplex = null;
        TlsHandshakeHelper.TlsSessionResult? session = null;
        WebSocket? webSocket = null;
        bool ownershipTransferred = false;
        try
        {
            session = await TlsHandshakeHelper.AuthenticateServerAsync(
                clientSocket,
                serverCert,
                _config.Trust,
                _limits,
                TransportKind.WebSocket,
                requiredAlpn: null,
                _options,
                stopToken).ConfigureAwait(false);

            TimeSpan upgradeTimeout = _options.UpgradeTimeout ?? TimeSpan.FromSeconds(_limits.RequestSeconds);
            webSocket = await WssHttpUpgrade.AcceptServerWebSocketAsync(
                session.SslStream,
                _webSocketPath,
                upgradeTimeout,
                stopToken).ConfigureAwait(false);

            var frameStream = new WssBinaryFrameStream(webSocket, session.SslStream);
            TimeSpan handshakeElapsed = clock.GetElapsedTime(acceptedTimestamp);
            duplex = new TlsAuthenticatedDuplex(
                connectionId,
                clientSocket,
                frameStream,
                session.PeerCertificate,
                session.PeerIdentityId,
                session.RemoteAddress,
                session.RemotePort,
                TransportKind.WebSocket,
                session.NegotiatedProtocol,
                Stg1Constants.WebSocketSubprotocol,
                frameStream.CompleteWritesAsync,
                pendingLease,
                handshakeElapsed);
            ownershipTransferred = true;

            await onAccepted(duplex, stopToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            if (duplex is not null)
            {
                await duplex.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                webSocket?.Dispose();
                if (session is not null)
                {
                    await session.SslStream.DisposeAsync().ConfigureAwait(false);
                    session.PeerCertificate.Dispose();
                }

                clientSocket.Dispose();
            }
        }
        finally
        {
            if (!ownershipTransferred)
            {
                pendingLease?.Dispose();
            }
        }
    }
}
