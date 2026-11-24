namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface IDiagnosticProbe
{
    Task<DiagnosticResult> ProbeRouteAsync(
        string routeId,
        Guid correlationId,
        CancellationToken cancellationToken);
}
