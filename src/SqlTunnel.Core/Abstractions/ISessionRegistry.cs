namespace SqlTunnel.Core.Abstractions;

using System.Net;
using SqlTunnel.Core.Contracts;

public interface ISessionLease : IAsyncDisposable
{
    Guid SessionId { get; }

    Guid CorrelationId { get; }

    string RouteId { get; }

    CancellationToken SessionToken { get; }

    void TransitionToForwarding();

    void TransitionToClosing();

    void RecordBytesUp(long bytes);

    void RecordBytesDown(long bytes);
}

public interface ISessionRegistry
{
    long ActiveCount { get; }

    long PendingCount { get; }

    long TotalBytesUp { get; }

    long TotalBytesDown { get; }

    bool TryReservePending(IPAddress sourceAddress, out IDisposable? pendingLease);

    bool TryReserveSession(
        Guid sessionId,
        Guid correlationId,
        string routeId,
        string? identityId,
        string? fingerprintSha256,
        long policyGeneration,
        int? routeQuota,
        out ISessionLease? lease);

    bool IsRouteDraining(string routeId, DateTimeOffset nowUtc);

    Task<bool> BeginDrainAsync(string routeId, TimeSpan duration, CancellationToken cancellationToken);

    Task<bool> TerminateSessionAsync(Guid sessionId, string actorSid, CancellationToken cancellationToken);

    Task RevokeByRouteAsync(string routeId, CancellationToken cancellationToken);

    Task RevokeByFingerprintAsync(string fingerprintSha256, CancellationToken cancellationToken);

    Task RevokeByIdentityAsync(string identityId, CancellationToken cancellationToken);

    PagedResult<SessionSnapshot> ListSessions(int limit = 50, string? cursor = null);
}
