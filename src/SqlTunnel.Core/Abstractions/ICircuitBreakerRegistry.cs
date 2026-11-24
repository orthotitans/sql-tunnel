namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface ICircuitBreakerRegistry
{
    CircuitBreakerSnapshot GetState(string routeId);

    bool AllowAttempt(string routeId, DateTimeOffset nowUtc);

    void RecordSuccess(string routeId, DateTimeOffset nowUtc);

    void RecordTransientFailure(string routeId, DateTimeOffset nowUtc);

    void Reset(string routeId);
}
