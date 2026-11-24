namespace SqlTunnel.Core.Abstractions;

using System.Net;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public interface ITransportListener : IAsyncDisposable
{
    string ListenerId { get; }

    IPEndPoint? BoundEndpoint { get; }

    ListenerState State { get; }

    ErrorCode? LastError { get; }

    Task StartAsync(
        Func<IAuthenticatedDuplex, CancellationToken, Task> onAccepted,
        CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken);
}
