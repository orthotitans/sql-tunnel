namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Security;
using SqlTunnel.Transport.Wss;

public sealed class TlsAuthenticatedDuplex : IAuthenticatedDuplex
{
    private readonly Socket _socket;
    private readonly Func<CancellationToken, Task>? _completeWritesOverride;
    private readonly Lock _lifecycleLock = new();
    private IDisposable? _pendingLease;
    private int _aborted;
    private int _disposed;
    private int _socketClosed;

    internal TlsAuthenticatedDuplex(
        Guid connectionId,
        Socket socket,
        Stream stream,
        X509Certificate2? peerCertificate,
        string? peerIdentityId,
        IPAddress remoteAddress,
        int remotePort,
        TransportKind transport,
        SslProtocols negotiatedProtocol,
        string negotiatedApplicationProtocol,
        Func<CancellationToken, Task>? completeWritesOverride = null,
        IDisposable? pendingLease = null,
        TimeSpan handshakeElapsed = default)
    {
        ConnectionId = connectionId;
        _socket = socket ?? throw new ArgumentNullException(nameof(socket));
        Stream = stream ?? throw new ArgumentNullException(nameof(stream));
        PeerCertificate = peerCertificate;
        PeerIdentityId = peerIdentityId;
        PeerFingerprintSha256 = peerCertificate is not null
            ? TunnelCertificateValidator.GetNormalizedSha256Fingerprint(peerCertificate)
            : null;
        RemoteAddress = remoteAddress ?? throw new ArgumentNullException(nameof(remoteAddress));
        RemotePort = remotePort;
        Transport = transport;
        NegotiatedProtocol = negotiatedProtocol;
        NegotiatedApplicationProtocol = negotiatedApplicationProtocol;
        _completeWritesOverride = completeWritesOverride;
        _pendingLease = pendingLease;
        HandshakeElapsed = handshakeElapsed > TimeSpan.Zero ? handshakeElapsed : TimeSpan.Zero;
    }

    internal TimeSpan HandshakeElapsed { get; }

    internal void ReleasePendingLease() =>
        Interlocked.Exchange(ref _pendingLease, null)?.Dispose();

    public Guid ConnectionId { get; }

    public string? PeerIdentityId { get; }

    public string? PeerFingerprintSha256 { get; }

    public X509Certificate2? PeerCertificate { get; }

    public IPAddress RemoteAddress { get; }

    public int RemotePort { get; }

    public TransportKind Transport { get; }

    public SslProtocols NegotiatedProtocol { get; }

    public string NegotiatedApplicationProtocol { get; }

    public Stream Stream { get; }

    public async Task CompleteWritesAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _aborted) != 0)
        {
            return;
        }

        if (_completeWritesOverride is not null)
        {
            await _completeWritesOverride(cancellationToken).ConfigureAwait(false);
            return;
        }

        if (Stream is SslStream sslStream)
        {
            await sslStream.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        lock (_lifecycleLock)
        {
            if (_disposed != 0 || _aborted != 0 || _socketClosed != 0)
            {
                return;
            }

            try
            {
                _socket.Shutdown(SocketShutdown.Send);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (SocketException)
            {
            }
        }
    }

    public void Abort()
    {
        lock (_lifecycleLock)
        {
            if (_aborted != 0 || _disposed != 0)
            {
                return;
            }

            _aborted = 1;
        }

        ReleasePendingLease();

        if (Stream is WssBinaryFrameStream wssStream)
        {
            wssStream.Abort();
        }

        CloseSocketAbortively();
    }

    public async ValueTask DisposeAsync()
    {
        lock (_lifecycleLock)
        {
            if (_disposed != 0)
            {
                return;
            }

            _disposed = 1;
        }

        ReleasePendingLease();

        try
        {
            await Stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }

        DisposeSocketOnce();
        PeerCertificate?.Dispose();
    }

    private void CloseSocketAbortively()
    {
        lock (_lifecycleLock)
        {
            if (_socketClosed != 0)
            {
                return;
            }

            _socketClosed = 1;
            SocketConfiguration.AbortSocket(_socket);
        }
    }

    private void DisposeSocketOnce()
    {
        lock (_lifecycleLock)
        {
            if (_socketClosed != 0)
            {
                return;
            }

            _socketClosed = 1;
            _socket.Dispose();
        }
    }
}
