namespace SqlTunnel.Unit.Tests.Policy;

using System.Net;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class PolicyEngineTests
{
    private const string Fp1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Fp2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    private const string Fp3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    [Fact]
    public void AuthorizeConnection_ValidatesSourceCidrIdentityGrantRouteDrainAndCircuitBreaker()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);
        var routeRegistry = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var engine = new PolicyEngine(sessions, routeRegistry, breaker, clock);

        GatewayConfig config = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes:
            [
                new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], Enabled: true, Protected: false),
                new RouteConfig("sql-disabled", "SQL Disabled", RouteEnvironment.Dev, "sql-d.internal", 1433, ["10.20.1.0/24"], Enabled: false, Protected: false)
            ],
            identities:
            [
                new IdentityConfig("id-1", Enabled: true, [Fp1], ["sql-a", "sql-disabled"])
            ],
            circuitBreakerEnabled: true);

        engine.Publish(config, generation: 1);

        // Valid authorization (lowercase fingerprint + IPv4-mapped IPv6 normalized).
        PolicyAuthorizationResult ok = engine.AuthorizeConnection(
            IPAddress.Parse("::ffff:10.30.0.15"),
            Fp1.ToLowerInvariant(),
            "sql-a");
        Assert.True(ok.IsAuthorized);
        Assert.Equal("id-1", ok.IdentityId);
        Assert.Equal(1, ok.PolicyGeneration);
        Assert.Equal("sql-a.internal", ok.Target?.Host);

        // Disallowed source IP returns AccessDenied.
        PolicyAuthorizationResult badSource = engine.AuthorizeConnection(
            IPAddress.Parse("10.99.0.1"),
            Fp1,
            "sql-a");
        Assert.False(badSource.IsAuthorized);
        Assert.Equal(ErrorCode.AccessDenied, badSource.ErrorCode);

        // Unknown route, disabled route, and unknown identity all return identical RouteDenied (no enumeration).
        PolicyAuthorizationResult unknownRoute = engine.AuthorizeConnection(IPAddress.Parse("10.30.0.15"), Fp1, "sql-missing");
        PolicyAuthorizationResult disabledRoute = engine.AuthorizeConnection(IPAddress.Parse("10.30.0.15"), Fp1, "sql-disabled");
        PolicyAuthorizationResult unknownIdentity = engine.AuthorizeConnection(IPAddress.Parse("10.30.0.15"), Fp2, "sql-a");
        Assert.Equal(ErrorCode.RouteDenied, unknownRoute.ErrorCode);
        Assert.Equal(ErrorCode.RouteDenied, disabledRoute.ErrorCode);
        Assert.Equal(ErrorCode.RouteDenied, unknownIdentity.ErrorCode);

        // Circuit breaker open denies admission with CircuitOpen.
        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        PolicyAuthorizationResult circuitOpen = engine.AuthorizeConnection(IPAddress.Parse("10.30.0.15"), Fp1, "sql-a");
        Assert.False(circuitOpen.IsAuthorized);
        Assert.Equal(ErrorCode.CircuitOpen, circuitOpen.ErrorCode);
    }

    [Fact]
    public async Task LiveReload_RevokingOneIdentityKillsOnlyItsSessions_UntouchedSurvive()
    {
        var clock = new FakeClock();
        var routeRegistry = new RouteRegistry(clock);
        var sessions = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        PolicyReloadDiff? lastDiff = null;
        var engine = new PolicyEngine(sessions, routeRegistry, clock: clock, onPolicyReload: diff => lastDiff = diff);

        GatewayConfig initial = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes:
            [
                new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false),
                new RouteConfig("sql-b", "SQL B", RouteEnvironment.Dev, "sql-b.internal", 1433, ["10.20.1.0/24"], true, false)
            ],
            identities:
            [
                new IdentityConfig("id-1", true, [Fp1], ["sql-a", "sql-b"]),
                new IdentityConfig("id-2", true, [Fp2], ["sql-a", "sql-b"])
            ]);

        engine.Publish(initial, 1);

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.10"), "10.20.1.5:1433", out ISessionLease? id1Session, out _));
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-2", Fp2, 1, null,
            IPAddress.Parse("10.30.0.11"), "10.20.1.5:1433", out ISessionLease? id2Session, out _));
        id1Session!.TransitionToForwarding();
        id2Session!.TransitionToForwarding();

        // Reload disabling id-1 while keeping id-2 enabled.
        GatewayConfig reloaded = initial with
        {
            Revision = 2,
            Identities =
            [
                new IdentityConfig("id-1", false, [Fp1], ["sql-a", "sql-b"]),
                new IdentityConfig("id-2", true, [Fp2], ["sql-a", "sql-b"])
            ]
        };

        engine.Publish(reloaded, 2);

        Assert.NotNull(lastDiff);
        Assert.Contains("id-1", lastDiff.RevokedIdentityIds);
        Assert.True(id1Session.SessionToken.IsCancellationRequested);
        Assert.False(id2Session.SessionToken.IsCancellationRequested);
        Assert.False(engine.TryAuthorizeIdentity(Fp1, "sql-a", out _));
        Assert.True(engine.TryAuthorizeIdentity(Fp2, "sql-a", out _));

        await id1Session.DisposeAsync();
        await id2Session.DisposeAsync();
    }

    [Fact]
    public async Task LiveReload_RouteDisableTargetEditAndCidrTightening_OnlyCancelAffectedSessions()
    {
        var clock = new FakeClock();
        var sessions = new SessionRegistry(clock: clock);
        var engine = new PolicyEngine(sessions, clock: clock);

        GatewayConfig initial = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes:
            [
                new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false),
                new RouteConfig("sql-b", "SQL B", RouteEnvironment.Dev, "sql-b.internal", 1433, ["10.20.2.0/24"], true, false),
                new RouteConfig("sql-c", "SQL C", RouteEnvironment.Dev, "sql-c.internal", 1433, ["10.20.3.0/24"], true, false)
            ],
            identities:
            [
                new IdentityConfig("id-1", true, [Fp1, Fp3], ["sql-a", "sql-b", "sql-c"])
            ]);

        engine.Publish(initial, 1);

        // sql-a forwarding from 10.30.0.5 -> 10.20.1.5 (survives target edit & CIDR tightening).
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.5"), "10.20.1.5:1433", out ISessionLease? aForwarding, out _));
        aForwarding!.TransitionToForwarding();

        // sql-a connecting (pre-ACK) during target edit -> cancelled.
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.5"), "10.20.1.5:1433", out ISessionLease? aConnecting, out _));

        // sql-b forwarding from 10.30.0.200 (outside tightened /25 source CIDR) -> cancelled.
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.200"), "10.20.2.10:1433", out ISessionLease? bOutsideSource, out _));
        bOutsideSource!.TransitionToForwarding();

        // sql-b forwarding with retired fingerprint Fp3 -> cancelled.
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-1", Fp3, 1, null,
            IPAddress.Parse("10.30.0.5"), "10.20.2.10:1433", out ISessionLease? bRetiredFp, out _));
        bRetiredFp!.TransitionToForwarding();

        // sql-b healthy forwarding session -> survives.
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-b", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.5"), "10.20.2.10:1433", out ISessionLease? bHealthy, out _));
        bHealthy!.TransitionToForwarding();

        // sql-c disabled -> cancelled.
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-c", "id-1", Fp1, 1, null,
            IPAddress.Parse("10.30.0.5"), "10.20.3.10:1433", out ISessionLease? cDisabled, out _));
        cDisabled!.TransitionToForwarding();

        GatewayConfig reloaded = initial with
        {
            Revision = 2,
            Listener = initial.Listener with { AllowedSourceCidrs = ["10.30.0.0/25"] },
            Routes =
            [
                new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a-new.internal", 1433, ["10.20.1.0/25"], true, false),
                new RouteConfig("sql-b", "SQL B", RouteEnvironment.Dev, "sql-b.internal", 1433, ["10.20.2.0/24"], true, false),
                new RouteConfig("sql-c", "SQL C", RouteEnvironment.Dev, "sql-c.internal", 1433, ["10.20.3.0/24"], false, false)
            ],
            Identities =
            [
                new IdentityConfig("id-1", true, [Fp1], ["sql-a", "sql-b", "sql-c"])
            ]
        };

        engine.Publish(reloaded, 2);

        Assert.False(aForwarding.SessionToken.IsCancellationRequested);
        Assert.True(aConnecting!.SessionToken.IsCancellationRequested);
        Assert.True(bOutsideSource.SessionToken.IsCancellationRequested);
        Assert.True(bRetiredFp.SessionToken.IsCancellationRequested);
        Assert.False(bHealthy.SessionToken.IsCancellationRequested);
        Assert.True(cDisabled.SessionToken.IsCancellationRequested);

        await aForwarding.DisposeAsync();
        await aConnecting.DisposeAsync();
        await bOutsideSource.DisposeAsync();
        await bRetiredFp.DisposeAsync();
        await bHealthy.DisposeAsync();
        await cDisabled.DisposeAsync();
    }

    [Fact]
    public async Task MarkSecurityRevoked_FailsClosedAndCancelsMatchingSessions()
    {
        var clock = new FakeClock();
        var sessions = new SessionRegistry(clock: clock);
        var engine = new PolicyEngine(sessions, clock: clock);

        engine.Publish(CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes: [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false)],
            identities:
            [
                new IdentityConfig("id-1", true, [Fp1], ["sql-a"]),
                new IdentityConfig("id-2", true, [Fp2], ["sql-a"])
            ]), 1);

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", Fp1, 1, null, out ISessionLease? s1));
        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-2", Fp2, 1, null, out ISessionLease? s2));

        engine.MarkSecurityRevoked([Fp1.ToLowerInvariant()]);

        Assert.True(engine.IsFingerprintRevoked(Fp1));
        Assert.False(engine.TryAuthorizeIdentity(Fp1, "sql-a", out _));
        Assert.True(engine.TryAuthorizeIdentity(Fp2, "sql-a", out _));
        Assert.True(s1!.SessionToken.IsCancellationRequested);
        Assert.False(s2!.SessionToken.IsCancellationRequested);

        await s1.DisposeAsync();
        await s2.DisposeAsync();
    }

    [Fact]
    public async Task PolicyBarrier_CoordinatesConcurrentReadersAndExclusiveWriters()
    {
        var engine = new PolicyEngine();

        IDisposable r1 = await engine.AcquireReadBarrierAsync(CancellationToken.None);
        IDisposable r2 = await engine.AcquireReadBarrierAsync(CancellationToken.None);

        ValueTask<IDisposable> writerTask = engine.AcquireWriteBarrierAsync(CancellationToken.None);
        Assert.False(writerTask.IsCompleted);

        // Writer preference: queued reader waits behind queued writer.
        ValueTask<IDisposable> r3Task = engine.AcquireReadBarrierAsync(CancellationToken.None);
        Assert.False(r3Task.IsCompleted);

        r1.Dispose();
        Assert.False(writerTask.IsCompleted);
        r2.Dispose();

        IDisposable writer = await writerTask;
        Assert.False(r3Task.IsCompleted);
        writer.Dispose();

        IDisposable r3 = await r3Task;
        r3.Dispose();
    }

    [Fact]
    public void Publish_RejectsNonMonotonicGeneration()
    {
        var engine = new PolicyEngine();
        GatewayConfig config = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes: [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false)],
            identities: [new IdentityConfig("id-1", true, [Fp1], ["sql-a"])]);

        engine.Publish(config, 1);
        Assert.Throws<ArgumentOutOfRangeException>(() => engine.Publish(config, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => engine.Publish(config, 0));
    }

    [Fact]
    public void GetAllowedClientFingerprints_ReturnsCachedImmutableSetPerSnapshot()
    {
        var engine = new PolicyEngine();
        Assert.Empty(engine.GetAllowedClientFingerprints());

        GatewayConfig config = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes: [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false)],
            identities:
            [
                new IdentityConfig("id-1", true, [Fp1.ToLowerInvariant()], ["sql-a"]),
                new IdentityConfig("id-disabled", false, [Fp2], ["sql-a"])
            ]);

        engine.Publish(config, 1);

        IReadOnlySet<string> first = engine.GetAllowedClientFingerprints();
        IReadOnlySet<string> second = engine.GetAllowedClientFingerprints();
        Assert.Same(first, second);
        Assert.Contains(Fp1, first);
        Assert.DoesNotContain(Fp2, first);

        GatewayConfig updated = config with
        {
            Revision = 2,
            Identities = [new IdentityConfig("id-2", true, [Fp3.ToLowerInvariant()], ["sql-a"])]
        };
        engine.Publish(updated, 2);

        IReadOnlySet<string> reloaded = engine.GetAllowedClientFingerprints();
        Assert.NotSame(first, reloaded);
        Assert.Contains(Fp3, reloaded);
        Assert.DoesNotContain(Fp1, reloaded);
    }

    [Fact]
    public void AuthorizeConnection_WithExpectedGeneration_ValidatesSinglePassAndRejectsStaleGeneration()
    {
        var clock = new FakeClock();
        var engine = new PolicyEngine(clock: clock);
        GatewayConfig config = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes: [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false)],
            identities: [new IdentityConfig("id-1", true, [Fp1], ["sql-a"])]);

        engine.Publish(config, 1);

        PolicyAuthorizationResult ok = engine.AuthorizeConnection(
            sourceIp: null,
            Fp1,
            "sql-a",
            checkCircuitBreakerAttempt: false,
            expectedGeneration: 1);
        Assert.True(ok.IsAuthorized);
        Assert.Equal("id-1", ok.IdentityId);

        PolicyAuthorizationResult stale = engine.AuthorizeConnection(
            sourceIp: null,
            Fp1,
            "sql-a",
            checkCircuitBreakerAttempt: false,
            expectedGeneration: 99);
        Assert.False(stale.IsAuthorized);
        Assert.Equal(ErrorCode.RouteDenied, stale.ErrorCode);
    }

    [Fact]
    public async Task DisconnectTransientRevalidationFailure_AndClearSecurityRevoked_SeparateTransientFromPermanentBan()
    {
        var clock = new FakeClock();
        var sessions = new SessionRegistry(clock: clock);
        var engine = new PolicyEngine(sessions, clock: clock);

        engine.Publish(CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes: [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false)],
            identities: [new IdentityConfig("id-1", true, [Fp1], ["sql-a"])]), 1);

        Assert.True(sessions.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", Fp1, 1, null, out ISessionLease? s1));

        // Transient revalidation failure cancels active session without permanent ban.
        engine.DisconnectTransientRevalidationFailure([Fp1.ToLowerInvariant()]);
        Assert.True(s1!.SessionToken.IsCancellationRequested);
        Assert.False(engine.IsFingerprintRevoked(Fp1));
        Assert.True(engine.TryAuthorizeIdentity(Fp1, "sql-a", out _));
        await s1.DisposeAsync();

        // Permanent revocation blocks until explicitly cleared.
        engine.MarkSecurityRevoked([Fp1]);
        Assert.True(engine.IsFingerprintRevoked(Fp1));
        Assert.False(engine.TryAuthorizeIdentity(Fp1, "sql-a", out _));

        engine.ClearSecurityRevoked([Fp1.ToLowerInvariant()]);
        Assert.False(engine.IsFingerprintRevoked(Fp1));
        Assert.True(engine.TryAuthorizeIdentity(Fp1, "sql-a", out _));

        engine.MarkSecurityRevoked([Fp1, Fp2]);
        engine.ClearAllSecurityRevocations();
        Assert.False(engine.IsFingerprintRevoked(Fp1));
        Assert.False(engine.IsFingerprintRevoked(Fp2));
    }

    [Fact]
    public async Task PolicyBarrier_CancelledWaiter_ReleasesCleanlyWithoutBlockingSubsequentWaiters()
    {
        var engine = new PolicyEngine();

        IDisposable r1 = await engine.AcquireReadBarrierAsync(CancellationToken.None);

        using var preCancelled = new CancellationTokenSource();
        preCancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => engine.AcquireWriteBarrierAsync(preCancelled.Token).AsTask());

        using var cancelQueued = new CancellationTokenSource();
        ValueTask<IDisposable> queuedWriter = engine.AcquireWriteBarrierAsync(cancelQueued.Token);
        ValueTask<IDisposable> queuedReader = engine.AcquireReadBarrierAsync(CancellationToken.None);
        Assert.False(queuedWriter.IsCompleted);

        cancelQueued.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => queuedWriter.AsTask());

        r1.Dispose();
        IDisposable grantedReader = await queuedReader.AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        grantedReader.Dispose();
    }

    [Fact]
    public void Publish_PrunesDeletedRoutesFromCircuitBreakerRegistry()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);
        var engine = new PolicyEngine(circuitBreakerRegistry: breaker, clock: clock);

        GatewayConfig initial = CreateGatewayConfig(
            revision: 1,
            sourceCidrs: ["10.30.0.0/24"],
            routes:
            [
                new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal", 1433, ["10.20.1.0/24"], true, false),
                new RouteConfig("sql-old", "SQL Old", RouteEnvironment.Dev, "sql-old.internal", 1433, ["10.20.1.0/24"], true, false)
            ],
            identities: [new IdentityConfig("id-1", true, [Fp1], ["sql-a", "sql-old"])],
            circuitBreakerEnabled: true);

        engine.Publish(initial, 1);

        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
            breaker.RecordTransientFailure("sql-old", clock.UtcNow);
        }

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-old").Status);

        GatewayConfig reloaded = initial with
        {
            Revision = 2,
            Routes = [initial.Routes[0]],
            Identities = [new IdentityConfig("id-1", true, [Fp1], ["sql-a"])]
        };

        engine.Publish(reloaded, 2);

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        CircuitBreakerSnapshot pruned = breaker.GetState("sql-old");
        Assert.Equal(CircuitBreakerStatus.Closed, pruned.Status);
        Assert.Equal(0, pruned.ConsecutiveFailures);
    }

    private static GatewayConfig CreateGatewayConfig(
        long revision,
        IReadOnlyList<string> sourceCidrs,
        IReadOnlyList<RouteConfig> routes,
        IReadOnlyList<IdentityConfig> identities,
        bool circuitBreakerEnabled = false) =>
        new()
        {
            SchemaVersion = 1,
            Revision = revision,
            InstanceId = "default",
            Management = new ManagementConfig(true, "127.0.0.1", 8787, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = new FeaturesConfig(CircuitBreaker: circuitBreakerEnabled),
            Listener = new ListenerConfig(
                "10.20.0.10",
                7443,
                TransportKind.TcpTls,
                sourceCidrs,
                new CertificateRef(CertificateStoreLocation.LocalMachine, Fp1),
                new TrustConfig([Fp2], RevocationModeSetting.Online)),
            Routes = routes,
            Identities = identities,
            ProbeIntervalSeconds = 60
        };
}
