namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public sealed class TlsTransportConnector : ITransportConnector
{
    private static readonly SslApplicationProtocol ExpectedAlpn = new(Stg1Constants.DirectTlsAlpn);

    private readonly LimitsConfig _limits;
    private readonly TlsTransportClientOptions _options;

    public TlsTransportConnector(LimitsConfig limits, TlsTransportClientOptions options)
    {
        _limits = limits ?? throw new ArgumentNullException(nameof(limits));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public async Task<IAuthenticatedDuplex> ConnectAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Transport != TransportKind.TcpTls)
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"TlsTransportConnector only supports TransportKind.TcpTls, got {profile.Transport}. No transport fallback is permitted.");
        }

        (Socket socket, TlsHandshakeHelper.TlsSessionResult session) =
            await TlsHandshakeHelper.ConnectAndAuthenticateClientAsync(
                profile,
                resolvedGatewayAddress,
                _limits,
                TransportKind.TcpTls,
                ExpectedAlpn,
                _options,
                cancellationToken).ConfigureAwait(false);

        return new TlsAuthenticatedDuplex(
            Guid.NewGuid(),
            socket,
            session.SslStream,
            session.PeerCertificate,
            session.PeerIdentityId,
            session.RemoteAddress,
            session.RemotePort,
            TransportKind.TcpTls,
            session.NegotiatedProtocol,
            session.NegotiatedApplicationProtocol);
    }
}
