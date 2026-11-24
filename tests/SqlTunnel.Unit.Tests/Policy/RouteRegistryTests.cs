namespace SqlTunnel.Unit.Tests.Policy;

using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class RouteRegistryTests
{
    [Fact]
    public void Reachability_TransitionsToStaleAfter60SecondsViaClock()
    {
        var clock = new FakeClock();
        var registry = new RouteRegistry(clock);

        registry.UpdateReachability(
            "sql-a",
            ReachabilityState.Reachable,
            ReachabilitySource.Probe,
            clock.UtcNow);

        RouteRuntimeStatus initial = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.Equal(ReachabilityState.Reachable, initial.Reachability);
        Assert.Equal(ReachabilitySource.Probe, initial.ReachabilitySource);
        Assert.Equal(clock.UtcNow, initial.LastCheckedAt);

        // Exactly 60s old is not yet stale (>60s transitions to stale).
        clock.Advance(TimeSpan.FromSeconds(60));
        RouteRuntimeStatus atBoundary = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.Equal(ReachabilityState.Reachable, atBoundary.Reachability);

        // 61s old transitions to stale.
        clock.Advance(TimeSpan.FromSeconds(1));
        RouteRuntimeStatus stale = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.Equal(ReachabilityState.Stale, stale.Reachability);

        // Fresh observed success restores Reachable.
        registry.UpdateReachability(
            "sql-a",
            ReachabilityState.Unavailable,
            ReachabilitySource.Observed,
            clock.UtcNow,
            ErrorCode.TargetRefused);

        RouteRuntimeStatus updated = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.Equal(ReachabilityState.Unavailable, updated.Reachability);
        Assert.Equal(ReachabilitySource.Observed, updated.ReachabilitySource);
        Assert.Equal(ErrorCode.TargetRefused, updated.LastErrorCode);
    }

    [Fact]
    public void DrainState_ExpiresAutomaticallyViaClock()
    {
        var clock = new FakeClock();
        var registry = new RouteRegistry(clock);

        DateTimeOffset drainUntil = clock.UtcNow.AddSeconds(30);
        registry.UpdateDrainState("sql-a", draining: true, drainUntil);

        RouteRuntimeStatus draining = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.True(draining.Draining);
        Assert.Equal(drainUntil, draining.DrainUntil);

        clock.Advance(TimeSpan.FromSeconds(30));
        RouteRuntimeStatus expired = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.False(expired.Draining);
        Assert.Null(expired.DrainUntil);
    }

    [Fact]
    public void OpenCircuitBreaker_SurfacesCircuitOpenReachability()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);
        var registry = new RouteRegistry(clock, breaker);

        registry.UpdateReachability("sql-a", ReachabilityState.Reachable, ReachabilitySource.Probe, clock.UtcNow);
        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        RouteRuntimeStatus status = Assert.IsType<RouteRuntimeStatus>(registry.GetRoute("sql-a"));
        Assert.Equal(ReachabilityState.CircuitOpen, status.Reachability);
    }

    [Fact]
    public void ListRoutes_OrdersDeterministicallyAndPaginates()
    {
        var clock = new FakeClock();
        var registry = new RouteRegistry(clock);

        registry.UpdateListenerState("sql-c", ListenerState.Bound, null, null);
        registry.UpdateListenerState("sql-a", ListenerState.Bound, null, null);
        registry.UpdateListenerState("sql-b", ListenerState.Bound, null, null);

        PagedResult<RouteRuntimeStatus> page1 = registry.ListRoutes(limit: 2);
        Assert.Equal(["sql-a", "sql-b"], page1.Items.Select(static r => r.Id));
        Assert.NotNull(page1.NextCursor);

        PagedResult<RouteRuntimeStatus> page2 = registry.ListRoutes(limit: 2, page1.NextCursor);
        Assert.Equal(["sql-c"], page2.Items.Select(static r => r.Id));
        Assert.Null(page2.NextCursor);
    }
}
