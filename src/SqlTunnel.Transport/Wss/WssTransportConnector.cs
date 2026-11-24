namespace SqlTunnel.Transport.Wss;

using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Tls;

public sealed class WssTransportConnector : ITransportConnector
{
    private readonly LimitsConfig _limits;
    private readonly FeaturesConfig _features;
    private readonly TlsTransportClientOptions _options;

    public WssTransportConnector(
        LimitsConfig limits,
        FeaturesConfig features,
        TlsTransportClientOptions options)
    {
        _limits = limits ?? throw new ArgumentNullException(nameof(limits));
        _features = features ?? throw new ArgumentNullException(nameof(features));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public async Task<IAuthenticatedDuplex> ConnectAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (!_features.WebSocket)
        {
            throw new TransportException(
                ErrorCode.FeatureDisabled,
                "WSS transport is disabled because features.webSocket is false. No fallback to TcpTls is permitted.");
        }

        if (profile.Transport != TransportKind.WebSocket)
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"WssTransportConnector only supports TransportKind.WebSocket, got {profile.Transport}. No transport fallback is permitted.");
        }

        if (!string.Equals(profile.WebSocketPath, Stg1Constants.WebSocketPath, StringComparison.Ordinal))
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"WSS profile webSocketPath must be '{Stg1Constants.WebSocketPath}', got '{profile.WebSocketPath}'.");
        }

        (Socket socket, TlsHandshakeHelper.TlsSessionResult session) =
            await TlsHandshakeHelper.ConnectAndAuthenticateClientAsync(
                profile,
                resolvedGatewayAddress,
                _limits,
                TransportKind.WebSocket,
                requiredAlpn: null,
                _options,
                cancellationToken).ConfigureAwait(false);

        WebSocket? webSocket = null;
        bool completed = false;
        try
        {
            TimeSpan upgradeTimeout = _options.UpgradeTimeout ?? TimeSpan.FromSeconds(_limits.RequestSeconds);
            webSocket = await WssHttpUpgrade.ConnectClientWebSocketAsync(
                session.SslStream,
                profile.ExpectedServerName,
                profile.Port,
                profile.WebSocketPath!,
                upgradeTimeout,
                cancellationToken).ConfigureAwait(false);

            var frameStream = new WssBinaryFrameStream(webSocket, session.SslStream);
            completed = true;
            return new TlsAuthenticatedDuplex(
                Guid.NewGuid(),
                socket,
                frameStream,
                session.PeerCertificate,
                session.PeerIdentityId,
                session.RemoteAddress,
                session.RemotePort,
                TransportKind.WebSocket,
                session.NegotiatedProtocol,
                Stg1Constants.WebSocketSubprotocol,
                frameStream.CompleteWritesAsync);
        }
        finally
        {
            if (!completed)
            {
                webSocket?.Dispose();
                await session.SslStream.DisposeAsync().ConfigureAwait(false);
                session.PeerCertificate.Dispose();
                socket.Dispose();
            }
        }
    }
}
