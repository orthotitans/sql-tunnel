namespace SqlTunnel.Integration.Tests.Faults;

using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Integration.Tests.Relay;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Relay;
using Xunit;

/// <summary>
/// Fault-injection tests for per-route circuit breakers, half-open recovery,
/// graceful route drain, and diagnostic probe storm throttling (REL-03, REL-05, REL-06, CFG-08).
/// </summary>
public sealed class CircuitBreakerAndDrainFaultTests
{
    private static readonly string FpA = new('A', 64);

    [Fact]
    public async Task CircuitBreaker_TripsOnRepeatedTargetFailures_Rejects3_7WithoutDial_AndRecoversAfterCooldown()
    {
        await using var healthySql = new IsolatedSqlFixture();
        IPEndPoint healthyEp = healthySql.StartLoopbackEchoServer();

        // Reserve an unused port for route-a so initial attempts fail with TargetRefused (2/3),
        // then later bind a recovery echo server on the exact same port.
        int failingPort = ReserveUnusedLoopbackPort();

        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 15, 0, 0, TimeSpan.Zero));
        var breaker = new CircuitBreakerRegistry(
            enabled: true,
            clock: clock,
            options: new CircuitBreakerOptions(
                FailureThreshold: 5,
                ObservationWindowSeconds: 30,
                BaseOpenDurationSeconds: 30,
                MaxOpenDurationSeconds: 120));
        var routes = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "target-a.internal", failingPort, ["127.0.0.1/32"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", healthyEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = CreateGatewayConfig([routeA, routeB], features: new FeaturesConfig(CircuitBreaker: true));
        policy.Publish(config, generation: 1);

        int dnsCallsForA = 0;
        var dns = new TestDnsResolver((host, _) =>
        {
            if (string.Equals(host, "target-a.internal", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref dnsCallsForA);
            }

            return Task.FromResult(new[] { IPAddress.Loopback });
        });

        using var logs = new StructuredLogEventStore(clock: clock);
        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock, logs);

        // 1. Five transient target connect failures trip the circuit breaker.
        for (int i = 0; i < 5; i++)
        {
            (byte status, byte reason) = await SendStg1RequestAndReadResponseAsync(engine, "sql-a");
            Assert.Equal((byte)Stg1Status.TargetError, status);
            Assert.Equal((byte)Stg1Reason.TargetRefused, reason);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(5, dnsCallsForA);
        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        Assert.Equal(ReachabilityState.CircuitOpen, routes.GetRoute("sql-a")?.Reachability);

        // 2. 6th attempt must be rejected with 3/7 CircuitOpen BEFORE DNS/TCP dial.
        (byte openStatus, byte openReason) = await SendStg1RequestAndReadResponseAsync(engine, "sql-a");
        Assert.Equal((byte)Stg1Status.CapacityOrCircuit, openStatus);
        Assert.Equal((byte)Stg1Reason.CircuitOpen, openReason);
        Assert.Equal(5, dnsCallsForA);

        // 3. Unrelated route-b remains healthy and unaffected.
        await VerifyEchoSessionAsync(engine, "sql-b", "ROUTE-B-HEALTHY"u8.ToArray());

        // 4. Advance FakeClock past 30s cooldown -> HalfOpen allows single failed trial and doubles cooldown to 60s.
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(CircuitBreakerStatus.HalfOpen, breaker.GetState("sql-a").Status);

        (byte trialStatus, byte trialReason) = await SendStg1RequestAndReadResponseAsync(engine, "sql-a");
        Assert.Equal((byte)Stg1Status.TargetError, trialStatus);
        Assert.Equal((byte)Stg1Reason.TargetRefused, trialReason);
        Assert.Equal(6, dnsCallsForA);

        CircuitBreakerSnapshot reopened = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Open, reopened.Status);
        Assert.Equal(clock.UtcNow.AddSeconds(60), reopened.OpenUntilUtc);

        // Immediate attempt during 60s cooldown returns 3/7 without dialing.
        (byte stillOpenStatus, byte stillOpenReason) = await SendStg1RequestAndReadResponseAsync(engine, "sql-a");
        Assert.Equal((byte)Stg1Status.CapacityOrCircuit, stillOpenStatus);
        Assert.Equal((byte)Stg1Reason.CircuitOpen, stillOpenReason);
        Assert.Equal(6, dnsCallsForA);

        // 5. Bring target-a back online on failingPort and advance FakeClock 60s -> HalfOpen trial succeeds and closes circuit.
        using var recoveredTarget = StartFixedPortEchoServer(failingPort);
        clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Equal(CircuitBreakerStatus.HalfOpen, breaker.GetState("sql-a").Status);

        await VerifyEchoSessionAsync(engine, "sql-a", "ROUTE-A-RECOVERED"u8.ToArray());

        CircuitBreakerSnapshot closed = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Closed, closed.Status);
        Assert.Equal(0, closed.ConsecutiveFailures);
        Assert.Equal(ReachabilityState.Reachable, routes.GetRoute("sql-a")?.Reachability);
        Assert.Equal(0, sessions.ActiveCount);
    }

    [Fact]
    public async Task RouteDrain_RejectsNewConnectionsImmediately_WhileActiveSessionsDrainCleanlyWithin10s()
    {
        int portA = ReserveUnusedLoopbackPort();
        using EchoServerHandle sqlA = StartFixedPortEchoServer(portA);
        await using var sqlB = new IsolatedSqlFixture();
        IPEndPoint epA = new(IPAddress.Loopback, portA);
        IPEndPoint epB = sqlB.StartLoopbackEchoServer();

        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 16, 0, 0, TimeSpan.Zero));
        var breaker = new CircuitBreakerRegistry(enabled: false, clock: clock);
        var routes = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", epA.Port, ["127.0.0.1/32"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", epB.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = CreateGatewayConfig([routeA, routeB], features: new FeaturesConfig(Drain: true));
        policy.Publish(config, generation: 1);

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock);

        // Start 2 active sessions on route-a and 1 on route-b.
        (SocketAuthenticatedDuplex cA1, SocketAuthenticatedDuplex gA1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        (SocketAuthenticatedDuplex cA2, SocketAuthenticatedDuplex gA2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);

        await using (cA1)
        await using (gA1)
        await using (cA2)
        await using (gA2)
        {
            Task tA1 = engine.HandleConnectionAsync(gA1, CancellationToken.None);
            Task tA2 = engine.HandleConnectionAsync(gA2, CancellationToken.None);

            await PerformHandshakeAndEchoAsync(cA1.Stream, "sql-a", "DRAIN-ACTIVE-1"u8.ToArray());
            await PerformHandshakeAndEchoAsync(cA2.Stream, "sql-a", "DRAIN-ACTIVE-2"u8.ToArray());
            Assert.Equal(2, sessions.ActiveCount);

            // Begin graceful drain on route-a for 10 seconds.
            Assert.True(await sessions.BeginDrainAsync("sql-a", TimeSpan.FromSeconds(10), CancellationToken.None));
            Assert.True(sessions.IsRouteDraining("sql-a", clock.UtcNow));
            Assert.True(routes.GetRoute("sql-a")?.Draining);

            // New admission to draining route-a is rejected with 3/6 Busy.
            (byte drainStatus, byte drainReason) = await SendStg1RequestAndReadResponseAsync(engine, "sql-a");
            Assert.Equal((byte)Stg1Status.CapacityOrCircuit, drainStatus);
            Assert.Equal((byte)Stg1Reason.Busy, drainReason);

            // Unrelated route-b continues accepting new connections normally.
            await VerifyEchoSessionAsync(engine, "sql-b", "ROUTE-B-NOT-DRAINING"u8.ToArray());

            // Both active sessions on route-a continue transferring and close cleanly within 10s.
            await PerformEchoAsync(cA1.Stream, "DRAIN-FINISH-1"u8.ToArray());
            await PerformEchoAsync(cA2.Stream, "DRAIN-FINISH-2"u8.ToArray());

            await cA1.CompleteWritesAsync(CancellationToken.None);
            await cA2.CompleteWritesAsync(CancellationToken.None);
            await Task.WhenAll(tA1, tA2).WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(0, sessions.ActiveCount);
            Assert.Equal(0, sessions.GetRouteSessionCount("sql-a"));
        }

        // Now test drain deadline enforcement on a lingering session.
        clock.Advance(TimeSpan.FromSeconds(11));
        sessions.EnforceExpiredDrains();
        Assert.False(sessions.IsRouteDraining("sql-a", clock.UtcNow));

        (SocketAuthenticatedDuplex cLinger, SocketAuthenticatedDuplex gLinger) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (cLinger)
        await using (gLinger)
        {
            Task tLinger = engine.HandleConnectionAsync(gLinger, CancellationToken.None);
            await PerformHandshakeAndEchoAsync(cLinger.Stream, "sql-a", "LINGERING"u8.ToArray());
            Assert.Equal(1, sessions.ActiveCount);

            await sessions.BeginDrainAsync("sql-a", TimeSpan.FromSeconds(5), CancellationToken.None);
            clock.Advance(TimeSpan.FromSeconds(5));
            sessions.EnforceExpiredDrains();

            await tLinger.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, sessions.ActiveCount);
            Assert.False(routes.GetRoute("sql-a")?.Draining);

            // Admissions resume cleanly after drain expiry.
            await VerifyEchoSessionAsync(engine, "sql-a", "POST-DRAIN-RESUMED"u8.ToArray());
        }
    }

    [Fact]
    public async Task DiagnosticProbe_CoalescesStormAndEnforcesConfiguredRouteScope()
    {
        await using var sql = new IsolatedSqlFixture();
        IPEndPoint ep = sql.StartLoopbackEchoServer();

        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 17, 0, 0, TimeSpan.Zero));
        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var policy = new PolicyEngine(sessions, routes, clock: clock);

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "sql-a.internal", ep.Port, ["127.0.0.1/32"], true, false);
        var routeDisabled = new RouteConfig("sql-off", "SQL Off", RouteEnvironment.Test, "sql-off.internal", ep.Port, ["127.0.0.1/32"], false, false);
        policy.Publish(CreateGatewayConfig([routeA, routeDisabled], FeaturesConfig.DefaultP0), generation: 1);

        int dnsCount = 0;
        var dns = new TestDnsResolver((_, _) =>
        {
            Interlocked.Increment(ref dnsCount);
            return Task.FromResult(new[] { IPAddress.Loopback });
        });

        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        await using var probeService = new DiagnosticProbeService(policy, routes, targetDialer: dialer, clock: clock);

        DiagnosticResult first = await probeService.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None);
        Assert.Equal(7, first.Stages.Count);
        Assert.Equal(DiagnosticStageState.Passed, first.Stages[5].State); // DestinationTcp
        Assert.Equal(DiagnosticStageState.Skipped, first.Stages[6].State); // SqlAuth always skipped
        Assert.Equal(1, dnsCount);

        // Concurrent/storm probes within 10s cooldown are throttled without contacting DNS/target.
        for (int i = 0; i < 5; i++)
        {
            DiagnosticProbeException ex = await Assert.ThrowsAsync<DiagnosticProbeException>(
                () => probeService.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None));
            Assert.Equal(ErrorCode.RateLimited, ex.ErrorCode);
        }

        Assert.Equal(1, dnsCount);

        // Unknown / disabled routes fail without contacting DNS/target.
        DiagnosticProbeException missingEx = await Assert.ThrowsAsync<DiagnosticProbeException>(
            () => probeService.ProbeRouteAsync("arbitrary-evil-host", Guid.NewGuid(), CancellationToken.None));
        Assert.Equal(ErrorCode.NotFound, missingEx.ErrorCode);

        DiagnosticProbeException disabledEx = await Assert.ThrowsAsync<DiagnosticProbeException>(
            () => probeService.ProbeRouteAsync("sql-off", Guid.NewGuid(), CancellationToken.None));
        Assert.Equal(ErrorCode.RouteDenied, disabledEx.ErrorCode);
        Assert.Equal(1, dnsCount);

        // After 10s cooldown, probe succeeds again.
        clock.Advance(TimeSpan.FromSeconds(10));
        DiagnosticResult second = await probeService.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None);
        Assert.Equal(DiagnosticStageState.Passed, second.Stages[5].State);
        Assert.Equal(2, dnsCount);
    }

    private static GatewayConfig CreateGatewayConfig(IReadOnlyList<RouteConfig> routes, FeaturesConfig features) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-rel-fault",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admins", "Operators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig(
                "127.0.0.1",
                7443,
                TransportKind.TcpTls,
                ["127.0.0.1/32"],
                new CertificateRef(CertificateStoreLocation.CurrentUser, FpA),
                new TrustConfig([FpA], RevocationModeSetting.Online)),
            Routes = routes,
            Identities = [new IdentityConfig("id-a", true, [FpA], [.. routes.Select(r => r.Id)])],
            ProbeIntervalSeconds = 60
        };

    private static async Task<(byte Status, byte Reason)> SendStg1RequestAndReadResponseAsync(
        GatewayForwardingEngine engine,
        string routeId)
    {
        (SocketAuthenticatedDuplex client, SocketAuthenticatedDuplex gw) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);
            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest(routeId, Guid.NewGuid()));
            await client.Stream.FlushAsync();

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok);
            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            return (status, reason);
        }
    }

    private static async Task VerifyEchoSessionAsync(GatewayForwardingEngine engine, string routeId, byte[] payload)
    {
        (SocketAuthenticatedDuplex client, SocketAuthenticatedDuplex gw) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);
            await PerformHandshakeAndEchoAsync(client.Stream, routeId, payload);
            await client.CompleteWritesAsync(CancellationToken.None);
            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    private static async Task PerformHandshakeAndEchoAsync(Stream stream, string routeId, byte[] payload)
    {
        await stream.WriteAsync(Stg1WireCodec.EncodeRequest(routeId, Guid.NewGuid()));
        await stream.FlushAsync();
        (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(stream, CancellationToken.None);
        Assert.True(ok);
        Assert.True(Stg1Constants.IsAck(status, reason), $"Expected ACK, got {status}/{reason}");
        await PerformEchoAsync(stream, payload);
    }

    private static async Task PerformEchoAsync(Stream stream, byte[] payload)
    {
        await stream.WriteAsync(payload);
        await stream.FlushAsync();

        byte[] recv = new byte[payload.Length];
        int offset = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (offset < recv.Length)
        {
            int read = await stream.ReadAsync(recv.AsMemory(offset, recv.Length - offset), cts.Token);
            if (read == 0)
            {
                throw new EndOfStreamException($"Expected {recv.Length} bytes, got {offset}.");
            }

            offset += read;
        }

        Assert.Equal(payload, recv);
    }

    private static int ReserveUnusedLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static EchoServerHandle StartFixedPortEchoServer(int port)
    {
        var cts = new CancellationTokenSource();
        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();

        Task acceptLoop = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    using (client)
                    await using (NetworkStream ns = client.GetStream())
                    {
                        byte[] buf = new byte[4096];
                        while (true)
                        {
                            int read = await ns.ReadAsync(buf, cts.Token);
                            if (read == 0)
                            {
                                break;
                            }

                            await ns.WriteAsync(buf.AsMemory(0, read), cts.Token);
                        }
                    }
                }, CancellationToken.None);
            }
        }, CancellationToken.None);

        return new EchoServerHandle(cts, listener, acceptLoop);
    }

    private sealed class EchoServerHandle(CancellationTokenSource cts, TcpListener listener, Task acceptLoop) : IDisposable
    {
        public void Dispose()
        {
            cts.Cancel();
            listener.Stop();
            try
            {
                acceptLoop.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
            }

            cts.Dispose();
        }
    }
}
