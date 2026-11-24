namespace SqlTunnel.Transport.Tls;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public sealed class TlsTransportListener : ITransportListener
{
    private static readonly SslApplicationProtocol ExpectedAlpn = new(Stg1Constants.DirectTlsAlpn);

    private readonly ListenerConfig _config;
    private readonly LimitsConfig _limits;
    private readonly TlsTransportServerOptions _options;
    private readonly IPAddress _bindAddress;
    private readonly SourceCidrFilter _cidrFilter;
    private readonly ConcurrentDictionary<Guid, Task> _activeConnections = new();
    private readonly Lock _lifecycleLock = new();

    private Socket? _listenSocket;
    private CancellationTokenSource? _stopCts;
    private Task? _acceptLoopTask;
    private int _disposed;

    public TlsTransportListener(
        string listenerId,
        ListenerConfig config,
        LimitsConfig limits,
        TlsTransportServerOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(listenerId);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(limits);
        ArgumentNullException.ThrowIfNull(options);

        if (config.Transport != TransportKind.TcpTls)
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"TlsTransportListener requires TransportKind.TcpTls, got {config.Transport}.");
        }

        ListenerId = listenerId;
        _config = config;
        _limits = limits;
        _options = options;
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
            acceptLoop = _acceptLoopTask;
            listenSocket = _listenSocket;
            stopCts = _stopCts;
            _acceptLoopTask = null;
            _listenSocket = null;
            _stopCts = null;
            State = ListenerState.Disabled;
            BoundEndpoint = null;
        }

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

        stopCts?.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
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
            // Drain deadline reached during disposal.
        }
    }

    private async Task AcceptLoopAsync(
        Socket listenSocket,
        X509Certificate2 serverCert,
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        CancellationToken stopToken)
    {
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

            Guid connectionId = Guid.NewGuid();
            Task connectionTask = HandleAcceptedSocketAsync(connectionId, clientSocket, serverCert, onAccepted, stopToken);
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
        }
    }

    private async Task HandleAcceptedSocketAsync(
        Guid connectionId,
        Socket clientSocket,
        X509Certificate2 serverCert,
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        CancellationToken stopToken)
    {
        TlsAuthenticatedDuplex? duplex = null;
        try
        {
            if (clientSocket.RemoteEndPoint is not IPEndPoint remoteEndPoint)
            {
                SocketConfiguration.AbortSocket(clientSocket);
                return;
            }

            IPAddress normalizedRemoteIp = SourceCidrFilter.NormalizeAddress(remoteEndPoint.Address);
            if (!_cidrFilter.IsAllowed(normalizedRemoteIp))
            {
                _options.OnPreTlsRejected?.Invoke(normalizedRemoteIp);
                SocketConfiguration.AbortSocket(clientSocket);
                return;
            }

            TlsHandshakeHelper.TlsSessionResult session = await TlsHandshakeHelper.AuthenticateServerAsync(
                clientSocket,
                serverCert,
                _config.Trust,
                _limits,
                TransportKind.TcpTls,
                ExpectedAlpn,
                _options,
                stopToken).ConfigureAwait(false);

            duplex = new TlsAuthenticatedDuplex(
                connectionId,
                clientSocket,
                session.SslStream,
                session.PeerCertificate,
                session.PeerIdentityId,
                session.RemoteAddress,
                session.RemotePort,
                TransportKind.TcpTls,
                session.NegotiatedProtocol,
                session.NegotiatedApplicationProtocol);

            await onAccepted(duplex, stopToken).ConfigureAwait(false);
        }
        catch (TransportException)
        {
            if (duplex is not null)
            {
                await duplex.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                clientSocket.Dispose();
            }
        }
        catch (OperationCanceledException)
        {
            if (duplex is not null)
            {
                await duplex.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                clientSocket.Dispose();
            }
        }
        catch (Exception)
        {
            if (duplex is not null)
            {
                await duplex.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                clientSocket.Dispose();
            }
        }
    }
}
