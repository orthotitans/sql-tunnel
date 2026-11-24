namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;

public sealed class TlsAuthenticatedDuplex : IAuthenticatedDuplex
{
    private readonly Socket _socket;
    private readonly Func<CancellationToken, Task>? _completeWritesOverride;
    private IDisposable? _pendingLease;
    private int _aborted;
    private int _disposed;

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
            ? StrictCertificateValidator.GetSha256Fingerprint(peerCertificate)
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
        if (Volatile.Read(ref _disposed) != 0)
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

    public void Abort()
    {
        if (Interlocked.Exchange(ref _aborted, 1) != 0 || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        ReleasePendingLease();
        SocketConfiguration.AbortSocket(_socket);
        Stream.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        ReleasePendingLease();
        await Stream.DisposeAsync().ConfigureAwait(false);
        _socket.Dispose();
        PeerCertificate?.Dispose();
    }
}
