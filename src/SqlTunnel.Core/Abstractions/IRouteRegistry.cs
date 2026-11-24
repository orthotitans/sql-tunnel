namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public interface IRouteRegistry
{
    RouteRuntimeStatus? GetRoute(string routeId);

    PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null);

    IReadOnlyList<RouteRuntimeStatus> GetAllRoutes();

    void UpdateListenerState(string routeId, ListenerState state, string? localEndpoint, ErrorCode? errorCode);

    void UpdateReachability(
        string routeId,
        ReachabilityState reachability,
        ReachabilitySource source,
        DateTimeOffset observedAtUtc,
        ErrorCode? errorCode = null);

    void UpdateDrainState(string routeId, bool draining, DateTimeOffset? drainUntilUtc);
}
