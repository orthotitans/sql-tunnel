namespace SqlTunnel.Core.Abstractions;

using System.Net;
using SqlTunnel.Core.Configuration.Models;

public interface ITransportConnector
{
    Task<IAuthenticatedDuplex> ConnectAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        CancellationToken cancellationToken);
}
