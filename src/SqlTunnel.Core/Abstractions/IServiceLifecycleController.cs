namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface IServiceLifecycleController
{
    ServiceState State { get; }

    ReadinessState Readiness { get; }

    DateTimeOffset StartedAtUtc { get; }

    bool IsDataPlaneActive { get; }

    Task StartAsync(CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken);

    StatusSnapshot GetStatus();
}
