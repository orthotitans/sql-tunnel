namespace SqlTunnel.Unit.Tests.Policy;

using System.Net;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SessionRegistryTests
{
    [Fact]
    public async Task TryReserveSession_EnforcesGlobalPerIdentityAndPerRouteQuotas()
    {
        var clock = new FakeClock();
        var registry = new SessionRegistry(maxSessions: 4, maxPending: 10, maxPerIdentity: 2, clock: clock);

        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, routeQuota: 2,
            sourceIp: null, targetEndpoint: null, out ISessionLease? s1, out _));
        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, routeQuota: 2,
            sourceIp: null, targetEndpoint: null, out ISessionLease? s2, out _));

        // 3rd session for id-1 hits per-identity limit (2).
        Assert.False(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-1", null, 1, routeQuota: 2,
            sourceIp: null, targetEndpoint: null, out ISessionLease? deniedIdentity, out ErrorCode? idCode));
        Assert.Null(deniedIdentity);
        Assert.Equal(ErrorCode.CapacityExceeded, idCode);

        // Another identity id-2 on sql-a hits routeQuota (2).
        Assert.False(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-2", null, 1, routeQuota: 2,
            sourceIp: null, targetEndpoint: null, out ISessionLease? deniedRoute, out ErrorCode? routeCode));
        Assert.Null(deniedRoute);
        Assert.Equal(ErrorCode.CapacityExceeded, routeCode);

        // id-2 and id-3 on sql-b reach global maxSessions (4).
        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-2", null, 1, routeQuota: null,
            sourceIp: null, targetEndpoint: null, out ISessionLease? s3, out _));
        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-3", null, 1, routeQuota: null,
            sourceIp: null, targetEndpoint: null, out ISessionLease? s4, out _));

        Assert.False(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-4", null, 1, routeQuota: null,
            sourceIp: null, targetEndpoint: null, out ISessionLease? deniedGlobal, out ErrorCode? globalCode));
        Assert.Null(deniedGlobal);
        Assert.Equal(ErrorCode.CapacityExceeded, globalCode);
        Assert.Equal(4, registry.ActiveCount);

        // Disposing one restores global + identity + route capacity.
        await s1!.DisposeAsync();
        Assert.Equal(3, registry.ActiveCount);
        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, routeQuota: 2,
            sourceIp: null, targetEndpoint: null, out ISessionLease? s5, out _));

        await s2!.DisposeAsync();
        await s3!.DisposeAsync();
        await s4!.DisposeAsync();
        await s5!.DisposeAsync();
        Assert.Equal(0, registry.ActiveCount);
    }

    [Fact]
    public void TryReservePending_EnforcesMaxPendingAndRateLimit_AndIsIdempotentOnDispose()
    {
        var clock = new FakeClock();
        var limiter = new SourceRateLimiter(clock, maxBuckets: 1024, refillRatePerSecond: 10.0, burstCapacity: 3.0);
        var registry = new SessionRegistry(maxSessions: 10, maxPending: 2, maxPerIdentity: 5, clock: clock, rateLimiter: limiter);
        IPAddress ip = IPAddress.Parse("10.30.0.10");

        Assert.True(registry.TryReservePending(ip, out IDisposable? p1, out _));
        Assert.True(registry.TryReservePending(ip, out IDisposable? p2, out _));
        Assert.Equal(2, registry.PendingCount);

        // Hits maxPending (2) before rate limiter burst exhausted for second IP.
        Assert.False(registry.TryReservePending(IPAddress.Parse("10.30.0.11"), out _, out ErrorCode? capCode));
        Assert.Equal(ErrorCode.CapacityExceeded, capCode);

        // Multiple Disposes decrement pending count exactly once.
        p1!.Dispose();
        p1.Dispose();
        Assert.Equal(1, registry.PendingCount);

        // 3rd attempt from ip consumes 3rd burst token; 4th attempt is rate-limited.
        Assert.True(registry.TryReservePending(ip, out IDisposable? p3, out _));
        p2!.Dispose();
        p3!.Dispose();
        Assert.Equal(0, registry.PendingCount);

        Assert.False(registry.TryReservePending(ip, out _, out ErrorCode? rateCode));
        Assert.Equal(ErrorCode.RateLimited, rateCode);
    }

    [Fact]
    public async Task BeginDrainAsync_RejectsNewAdmissions_AllowsExistingToFinish_AndRestoresAfterDeadline()
    {
        var clock = new FakeClock();
        var routeRegistry = new RouteRegistry(clock);
        var sessions = new SessionRegistry(maxSessions: 10, maxPending: 10, maxPerIdentity: 10, clock: clock, routeRegistry: routeRegistry);

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? existing));
        existing!.TransitionToForwarding();

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? lingering));
        lingering!.TransitionToForwarding();

        Assert.True(await sessions.BeginDrainAsync("sql-a", TimeSpan.FromSeconds(30), CancellationToken.None));
        Assert.True(sessions.IsRouteDraining("sql-a", clock.UtcNow));
        Assert.True(routeRegistry.GetRoute("sql-a")!.Draining);

        // New admission on draining route fails while unrelated route still admits.
        Assert.False(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out _));
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-1", null, 1, null, out ISessionLease? otherRoute));

        // Existing session continues uninterrupted during drain and completes normally.
        Assert.False(existing.SessionToken.IsCancellationRequested);
        await existing.DisposeAsync();

        // Advance past deadline: lingering session is cancelled and admissions resume.
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False(sessions.IsRouteDraining("sql-a", clock.UtcNow));
        Assert.True(lingering.SessionToken.IsCancellationRequested);
        Assert.False(otherRoute!.SessionToken.IsCancellationRequested);
        Assert.False(routeRegistry.GetRoute("sql-a")!.Draining);

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? resumed));

        await lingering.DisposeAsync();
        await otherRoute.DisposeAsync();
        await resumed!.DisposeAsync();
    }

    [Fact]
    public async Task ConcurrentTerminationAndDispose_ReconcilesCapacityExactlyOnce()
    {
        var clock = new FakeClock();
        var sessions = new SessionRegistry(maxSessions: 10, maxPending: 10, maxPerIdentity: 10, clock: clock);

        Guid sessionId = Guid.NewGuid();
        Assert.True(sessions.TryReserveSession(
            sessionId, Guid.NewGuid(), "sql-a", "id-1", "AA".PadRight(64, 'A'), 1, null, out ISessionLease? lease));

        await Task.WhenAll(
            Task.Run(() => sessions.TerminateSessionAsync(sessionId, "S-1-5-32-544", CancellationToken.None)),
            Task.Run(() => sessions.RevokeByRouteAsync("sql-a", CancellationToken.None)),
            Task.Run(() => lease!.DisposeAsync().AsTask()),
            Task.Run(() => lease!.DisposeAsync().AsTask()));

        Assert.Equal(0, sessions.ActiveCount);
        Assert.Equal(0, sessions.GetRouteSessionCount("sql-a"));
        Assert.Equal(0, sessions.GetIdentitySessionCount("id-1"));
        Assert.False(await sessions.TerminateSessionAsync(sessionId, "S-1-5-32-544", CancellationToken.None));
    }

    [Fact]
    public async Task ListSessions_OrdersByStartedAtThenIdAndPaginatesDeterministically()
    {
        var clock = new FakeClock();
        var sessions = new SessionRegistry(maxSessions: 20, maxPending: 20, maxPerIdentity: 20, clock: clock);

        Guid idB = new("00000000-0000-0000-0000-000000000002");
        Guid idA = new("00000000-0000-0000-0000-000000000001");
        Guid idC = new("00000000-0000-0000-0000-000000000003");

        Assert.True(sessions.TryReserveSession(idB, Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? lB));
        Assert.True(sessions.TryReserveSession(idA, Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? lA));
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(sessions.TryReserveSession(idC, Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? lC));

        lA!.RecordBytesUp(100);
        lB!.RecordBytesDown(250);
        Assert.Equal(100, sessions.TotalBytesUp);
        Assert.Equal(250, sessions.TotalBytesDown);

        PagedResult<SessionSnapshot> page1 = sessions.ListSessions(limit: 2);
        Assert.Equal([idA, idB], page1.Items.Select(static s => s.Id));
        Assert.NotNull(page1.NextCursor);

        PagedResult<SessionSnapshot> page2 = sessions.ListSessions(limit: 2, page1.NextCursor);
        Assert.Equal([idC], page2.Items.Select(static s => s.Id));
        Assert.Null(page2.NextCursor);

        await lA.DisposeAsync();
        await lB.DisposeAsync();
        await lC!.DisposeAsync();
    }

    [Fact]
    public async Task RecordBytesUpAndDown_AccumulatesConcurrentlyAndSaturatesAtMaxSafeCounterValue()
    {
        var registry = new SessionRegistry();
        Assert.True(registry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", null, 1, null, out ISessionLease? lease));
        SessionLease concreteLease = Assert.IsType<SessionLease>(lease);

        await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    concreteLease.RecordBytesUp(100);
                    concreteLease.RecordBytesDown(200);
                }
            })));

        Assert.Equal(800_000, concreteLease.BytesUp);
        Assert.Equal(1_600_000, concreteLease.BytesDown);
        Assert.Equal(800_000, registry.TotalBytesUp);
        Assert.Equal(1_600_000, registry.TotalBytesDown);

        concreteLease.RecordBytesUp(SessionLease.MaxSafeCounterValue);
        concreteLease.RecordBytesUp(1000);
        Assert.Equal(SessionLease.MaxSafeCounterValue, concreteLease.BytesUp);
        Assert.Equal(SessionLease.MaxSafeCounterValue, registry.TotalBytesUp);

        await concreteLease.DisposeAsync();
    }
}
