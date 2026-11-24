namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface IManagementCommandDispatcher
{
    Task<ManagementCommandResponse> DispatchAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        CancellationToken cancellationToken);
}
