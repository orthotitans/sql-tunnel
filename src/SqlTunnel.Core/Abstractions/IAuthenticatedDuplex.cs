namespace SqlTunnel.Core.Abstractions;

using System.Net;
using SqlTunnel.Core.Configuration.Models;

public interface IAuthenticatedDuplex : IAsyncDisposable
{
    Guid ConnectionId { get; }

    string? PeerIdentityId { get; }

    string? PeerFingerprintSha256 { get; }

    IPAddress RemoteAddress { get; }

    int RemotePort { get; }

    TransportKind Transport { get; }

    Stream Stream { get; }

    Task CompleteWritesAsync(CancellationToken cancellationToken);

    void Abort();
}
