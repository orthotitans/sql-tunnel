namespace SqlTunnel.Integration.Tests.Faults;

using System.Net;
using System.Net.Sockets;
using System.Text;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Integration.Tests.Relay;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using Xunit;

/// <summary>
/// Fault-injection tests for live policy revocation under active traffic, certificate rotation,
/// destination edit isolation, pending admission disable race, and capacity limits
/// (CFG-05, CFG-06, SEC-05, SEC-07, REL-05, QA-06).
/// </summary>
public sealed class LivePolicyRevocationFaultTests
{
    private static readonly string FpA = new('A', 64);
    private static readonly string FpAOld = new('C', 64);
    private static readonly string FpANew = new('D', 64);
    private static readonly string FpB = new('B', 64);

    [Fact]
    public async Task LivePolicyReload_RevokingIdentityA_TerminatesSessionAImmediately_WhileIdentityBContinuesUninterrupted()
    {
        await using var sqlA = new IsolatedSqlFixture();
        await using var sqlB = new IsolatedSqlFixture();
        IPEndPoint epA = sqlA.StartLoopbackEchoServer();
        IPEndPoint epB = sqlB.StartLoopbackEchoServer();

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", epA.Port, ["127.0.0.1/32"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", epB.Port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        var idB = new IdentityConfig("id-b", true, [FpB], ["sql-b"]);

        GatewayConfig initialConfig = CreateGatewayConfig([routeA, routeB], [idA, idB]);
        using var harness = CreateGatewayHarness(initialConfig);

        (SocketAuthenticatedDuplex clientA, SocketAuthenticatedDuplex gwA) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        (SocketAuthenticatedDuplex clientB, SocketAuthenticatedDuplex gwB) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-b", FpB);

        await using (clientA)
        await using (gwA)
        await using (clientB)
        await using (gwB)
        {
            Task taskA = harness.Engine.HandleConnectionAsync(gwA, CancellationToken.None);
            Task taskB = harness.Engine.HandleConnectionAsync(gwB, CancellationToken.None);

            await PerformHandshakeAndVerifyEchoAsync(clientA.Stream, "sql-a", "A-PING-1"u8.ToArray());
            await PerformHandshakeAndVerifyEchoAsync(clientB.Stream, "sql-b", "B-PING-1"u8.ToArray());
            Assert.Equal(2, harness.Sessions.ActiveCount);

            // Hot-reload policy revoking Identity A (disabled) while keeping Identity B active.
            GatewayConfig updatedConfig = initialConfig with
            {
                Revision = 2,
                Identities = [idA with { Enabled = false }, idB]
            };
            harness.Policy.Publish(updatedConfig, generation: 2);

            // Session A must terminate immediately.
            await taskA.WaitAsync(TimeSpan.FromSeconds(5));
            await AssertPeerClosedAsync(clientA.Stream);
            Assert.Equal(1, harness.Sessions.ActiveCount);

            // Session B must continue echoing bytes uninterrupted across multiple frames.
            for (int i = 0; i < 5; i++)
            {
                byte[] msg = Encoding.UTF8.GetBytes($"B-UNINTERRUPTED-{i}");
                await EchoRoundTripAsync(clientB.Stream, msg);
            }

            await clientB.CompleteWritesAsync(CancellationToken.None);
            byte[] eofBuf = new byte[1];
            Assert.Equal(0, await clientB.Stream.ReadAsync(eofBuf, 0, eofBuf.Length).WaitAsync(TimeSpan.FromSeconds(5)));
            await taskB.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, harness.Sessions.ActiveCount);
        }
    }

    [Fact]
    public async Task LivePolicyReload_DeletingRouteA_TerminatesRouteASessionImmediately_WhileRouteBContinues()
    {
        await using var sqlA = new IsolatedSqlFixture();
        await using var sqlB = new IsolatedSqlFixture();
        IPEndPoint epA = sqlA.StartLoopbackEchoServer();
        IPEndPoint epB = sqlB.StartLoopbackEchoServer();

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", epA.Port, ["127.0.0.1/32"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", epB.Port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        var idB = new IdentityConfig("id-b", true, [FpB], ["sql-b"]);

        GatewayConfig initialConfig = CreateGatewayConfig([routeA, routeB], [idA, idB]);
        using var harness = CreateGatewayHarness(initialConfig);

        (SocketAuthenticatedDuplex clientA, SocketAuthenticatedDuplex gwA) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        (SocketAuthenticatedDuplex clientB, SocketAuthenticatedDuplex gwB) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-b", FpB);

        await using (clientA)
        await using (gwA)
        await using (clientB)
        await using (gwB)
        {
            Task taskA = harness.Engine.HandleConnectionAsync(gwA, CancellationToken.None);
            Task taskB = harness.Engine.HandleConnectionAsync(gwB, CancellationToken.None);

            await PerformHandshakeAndVerifyEchoAsync(clientA.Stream, "sql-a", "ROUTE-A-LIVE"u8.ToArray());
            await PerformHandshakeAndVerifyEchoAsync(clientB.Stream, "sql-b", "ROUTE-B-LIVE"u8.ToArray());

            // Delete Route A in generation 2.
            GatewayConfig updatedConfig = initialConfig with
            {
                Revision = 2,
                Routes = [routeB],
                Identities = [idB]
            };
            harness.Policy.Publish(updatedConfig, generation: 2);

            await taskA.WaitAsync(TimeSpan.FromSeconds(5));
            await AssertPeerClosedAsync(clientA.Stream);
            Assert.Equal(1, harness.Sessions.ActiveCount);

            // Route B remains healthy.
            await EchoRoundTripAsync(clientB.Stream, "ROUTE-B-STILL-ALIVE"u8.ToArray());

            // New admission for deleted Route A is rejected with generic 1/1 Denied.
            (SocketAuthenticatedDuplex clientA2, SocketAuthenticatedDuplex gwA2) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
            await using (clientA2)
            await using (gwA2)
            {
                Task deniedTask = harness.Engine.HandleConnectionAsync(gwA2, CancellationToken.None);
                await clientA2.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
                (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(clientA2.Stream, CancellationToken.None);
                Assert.True(ok);
                Assert.Equal((byte)Stg1Status.Denied, status);
                Assert.Equal((byte)Stg1Reason.Denied, reason);
                await deniedTask.WaitAsync(TimeSpan.FromSeconds(5));
            }

            await clientB.CompleteWritesAsync(CancellationToken.None);
            await taskB.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, harness.Sessions.ActiveCount);
        }
    }

    [Fact]
    public async Task CertificateRotation_OverlapAllowsBoth_RetiringOldFingerprintTerminatesOnlyOldSession()
    {
        using BannerEchoServer sql = StartConcurrentEchoServer();
        IPEndPoint ep = sql.EndPoint;

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", ep.Port, ["127.0.0.1/32"], true, false);
        var overlapIdentity = new IdentityConfig("workstation-01", true, [FpAOld, FpANew], ["sql-a"]);

        GatewayConfig overlapConfig = CreateGatewayConfig([route], [overlapIdentity]);
        using var harness = CreateGatewayHarness(overlapConfig);

        (SocketAuthenticatedDuplex clientOld, SocketAuthenticatedDuplex gwOld) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("workstation-01", FpAOld);
        (SocketAuthenticatedDuplex clientNew, SocketAuthenticatedDuplex gwNew) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("workstation-01", FpANew);

        await using (clientOld)
        await using (gwOld)
        await using (clientNew)
        await using (gwNew)
        {
            Task oldTask = harness.Engine.HandleConnectionAsync(gwOld, CancellationToken.None);
            Task newTask = harness.Engine.HandleConnectionAsync(gwNew, CancellationToken.None);

            await PerformHandshakeAndVerifyEchoAsync(clientOld.Stream, "sql-a", "OLD-CERT"u8.ToArray());
            await PerformHandshakeAndVerifyEchoAsync(clientNew.Stream, "sql-a", "NEW-CERT"u8.ToArray());
            Assert.Equal(2, harness.Sessions.ActiveCount);

            // Retire old fingerprint while keeping new fingerprint.
            GatewayConfig retiredConfig = overlapConfig with
            {
                Revision = 2,
                Identities = [overlapIdentity with { Fingerprints = [FpANew] }]
            };
            harness.Policy.Publish(retiredConfig, generation: 2);

            await oldTask.WaitAsync(TimeSpan.FromSeconds(5));
            await AssertPeerClosedAsync(clientOld.Stream);
            Assert.Equal(1, harness.Sessions.ActiveCount);

            // New certificate session continues uninterrupted.
            await EchoRoundTripAsync(clientNew.Stream, "NEW-CERT-AFTER-RETIRE"u8.ToArray());
            await clientNew.CompleteWritesAsync(CancellationToken.None);
            await newTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, harness.Sessions.ActiveCount);
        }
    }

    [Fact]
    public async Task OrdinaryDestinationEdit_ExistingSessionKeepsOriginalTarget_NewSessionUsesUpdatedTarget()
    {
        using BannerEchoServer sql1 = StartBannerEchoServer("TARGET-ONE:"u8.ToArray());
        using BannerEchoServer sql2 = StartBannerEchoServer("TARGET-TWO:"u8.ToArray());
        IPEndPoint ep1 = sql1.EndPoint;
        IPEndPoint ep2 = sql2.EndPoint;

        var routeV1 = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", ep1.Port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);

        GatewayConfig cfg1 = CreateGatewayConfig([routeV1], [idA]);
        using var harness = CreateGatewayHarness(cfg1);

        (SocketAuthenticatedDuplex client1, SocketAuthenticatedDuplex gw1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (client1)
        await using (gw1)
        {
            Task task1 = harness.Engine.HandleConnectionAsync(gw1, CancellationToken.None);
            await client1.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok1, byte s1, byte r1) = await Stg1WireCodec.ReadResponseAsync(client1.Stream, CancellationToken.None);
            Assert.True(ok1 && Stg1Constants.IsAck(s1, r1));

            byte[] banner1 = new byte["TARGET-ONE:".Length];
            await ReadExactAsync(client1.Stream, banner1);
            Assert.Equal("TARGET-ONE:"u8.ToArray(), banner1);

            // Update route target to ep2.
            GatewayConfig cfg2 = cfg1 with
            {
                Revision = 2,
                Routes = [routeV1 with { Port = ep2.Port }]
            };
            harness.Policy.Publish(cfg2, generation: 2);

            // Existing session still talks to TARGET-ONE.
            await EchoRoundTripAsync(client1.Stream, "STILL-ONE"u8.ToArray());

            // New session connects to TARGET-TWO.
            (SocketAuthenticatedDuplex client2, SocketAuthenticatedDuplex gw2) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
            await using (client2)
            await using (gw2)
            {
                Task task2 = harness.Engine.HandleConnectionAsync(gw2, CancellationToken.None);
                await client2.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
                (bool ok2, byte s2, byte r2) = await Stg1WireCodec.ReadResponseAsync(client2.Stream, CancellationToken.None);
                Assert.True(ok2 && Stg1Constants.IsAck(s2, r2));

                byte[] banner2 = new byte["TARGET-TWO:".Length];
                await ReadExactAsync(client2.Stream, banner2);
                Assert.Equal("TARGET-TWO:"u8.ToArray(), banner2);

                await client2.CompleteWritesAsync(CancellationToken.None);
                await task2.WaitAsync(TimeSpan.FromSeconds(5));
            }

            await client1.CompleteWritesAsync(CancellationToken.None);
            await task1.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task DisableRaceDuringTargetDial_PolicyBarrierBeforeAckRejectsWith1_1()
    {
        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int targetPort = ((IPEndPoint)targetListener.LocalEndpoint).Port;

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "target.internal.example", targetPort, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        GatewayConfig cfg = CreateGatewayConfig([route], [idA]);

        var writeBarrierAcquired = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        PolicyEngine? policyRef = null;
        IDisposable? heldWriteBarrier = null;

        var dns = new TestDnsResolver(async (_, ct) =>
        {
            heldWriteBarrier = await policyRef!.AcquireWriteBarrierAsync(ct);
            writeBarrierAcquired.TrySetResult();
            return [IPAddress.Loopback];
        });

        using var harness = CreateGatewayHarness(cfg, dns);
        policyRef = harness.Policy;

        (SocketAuthenticatedDuplex client, SocketAuthenticatedDuplex gw) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (client)
        await using (gw)
        {
            Task handleTask = harness.Engine.HandleConnectionAsync(gw, CancellationToken.None);
            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));

            // Once dialer has acquired the write barrier and is proceeding to connect on loopback,
            // GatewayForwardingEngine will block at step 4's read barrier before ACK.
            await writeBarrierAcquired.Task.WaitAsync(TimeSpan.FromSeconds(5));
            harness.Policy.Publish(cfg with { Revision = 2, Routes = [route with { Enabled = false }] }, generation: 2);
            heldWriteBarrier!.Dispose();

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.Denied, status);
            Assert.Equal((byte)Stg1Reason.Denied, reason);

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, harness.Sessions.ActiveCount);
        }
    }

    [Fact]
    public async Task GatewayLimitsAndCancellationRace_EnforceQuotasAndReconcileLeasesOnce()
    {
        await using var sql = new IsolatedSqlFixture();
        IPEndPoint ep = sql.StartLoopbackEchoServer();

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", ep.Port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        var limits = new LimitsConfig(MaxSessions: 2, MaxPending: 2, MaxPerIdentity: 1);
        GatewayConfig cfg = CreateGatewayConfig([route], [idA], limits: limits);

        using var harness = CreateGatewayHarness(cfg);

        // 1st session for id-a succeeds (hits MaxPerIdentity = 1).
        (SocketAuthenticatedDuplex c1, SocketAuthenticatedDuplex g1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (c1)
        await using (g1)
        {
            Task t1 = harness.Engine.HandleConnectionAsync(g1, CancellationToken.None);
            await PerformHandshakeAndVerifyEchoAsync(c1.Stream, "sql-a", "QUOTA-1"u8.ToArray());
            Assert.Equal(1, harness.Sessions.ActiveCount);

            // 2nd concurrent session for id-a is rejected with 3/6 Busy (per-identity limit = 1).
            (SocketAuthenticatedDuplex c2, SocketAuthenticatedDuplex g2) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-a", FpA);
            await using (c2)
            await using (g2)
            {
                Task t2 = harness.Engine.HandleConnectionAsync(g2, CancellationToken.None);
                await c2.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
                (bool ok2, byte s2, byte r2) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
                Assert.True(ok2);
                Assert.Equal((byte)Stg1Status.CapacityOrCircuit, s2);
                Assert.Equal((byte)Stg1Reason.Busy, r2);
                await t2.WaitAsync(TimeSpan.FromSeconds(5));
            }

            // Concurrent cancellation race: terminate session while client sends FIN simultaneously.
            SessionSnapshot snap = Assert.Single(harness.Sessions.ListSessions().Items);
            await Task.WhenAll(
                harness.Sessions.TerminateSessionAsync(snap.Id, "S-1-5-21-1001", CancellationToken.None),
                c1.CompleteWritesAsync(CancellationToken.None));

            await t1.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, harness.Sessions.ActiveCount);
            Assert.Equal(0, harness.Sessions.GetRouteSessionCount("sql-a"));
            Assert.Equal(0, harness.Sessions.GetIdentitySessionCount("id-a"));
        }
    }

    private static GatewayConfig CreateGatewayConfig(
        IReadOnlyList<RouteConfig> routes,
        IReadOnlyList<IdentityConfig> identities,
        LimitsConfig? limits = null) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-policy-fault",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admins", "Operators"),
            Limits = limits ?? new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            Listener = new ListenerConfig(
                "127.0.0.1",
                7443,
                TransportKind.TcpTls,
                ["127.0.0.1/32"],
                new CertificateRef(CertificateStoreLocation.CurrentUser, FpA),
                new TrustConfig([FpA], RevocationModeSetting.Online)),
            Routes = routes,
            Identities = identities,
            ProbeIntervalSeconds = 60
        };

    private static GatewayHarness CreateGatewayHarness(GatewayConfig initialConfig, IDnsResolver? dns = null)
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: initialConfig.Features.CircuitBreaker, clock: clock);
        var routes = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(
            initialConfig.Limits.MaxSessions,
            initialConfig.Limits.MaxPending,
            initialConfig.Limits.MaxPerIdentity,
            clock,
            routes);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(initialConfig, generation: 1);

        var logs = new StructuredLogEventStore(clock: clock);
        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(
            policy,
            sessions,
            routes,
            breaker,
            dialer,
            new BoundedDuplexRelay(),
            clock,
            logs);

        return new GatewayHarness(policy, sessions, routes, engine, logs);
    }

    private static async Task PerformHandshakeAndVerifyEchoAsync(Stream stream, string routeId, byte[] payload)
    {
        await stream.WriteAsync(Stg1WireCodec.EncodeRequest(routeId, Guid.NewGuid()));
        await stream.FlushAsync();
        (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(stream, CancellationToken.None);
        Assert.True(ok);
        Assert.True(Stg1Constants.IsAck(status, reason), $"Expected ACK, got {status}/{reason}");
        await EchoRoundTripAsync(stream, payload);
    }

    private static async Task EchoRoundTripAsync(Stream stream, byte[] payload)
    {
        await stream.WriteAsync(payload);
        await stream.FlushAsync();
        byte[] recv = new byte[payload.Length];
        await ReadExactAsync(stream, recv);
        Assert.Equal(payload, recv);
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer)
    {
        int offset = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cts.Token);
            if (read == 0)
            {
                throw new EndOfStreamException($"Expected {buffer.Length} bytes, got {offset}.");
            }

            offset += read;
        }
    }

    private static async Task AssertPeerClosedAsync(Stream stream)
    {
        byte[] probe = new byte[16];
        try
        {
            int read = await stream.ReadAsync(probe, 0, probe.Length).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
            // Abortive reset (RST) on immediate revocation is also valid.
        }
    }

    private static BannerEchoServer StartBannerEchoServer(byte[] banner) => new(banner);

    private static BannerEchoServer StartConcurrentEchoServer() => new([]);

    private sealed class BannerEchoServer : IDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _acceptTask;

        public BannerEchoServer(byte[] banner)
        {
            _listener.Start();
            EndPoint = (IPEndPoint)_listener.LocalEndpoint;
            _acceptTask = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(_cts.Token);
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
                            if (banner.Length > 0)
                            {
                                await ns.WriteAsync(banner, _cts.Token);
                                await ns.FlushAsync(_cts.Token);
                            }

                            byte[] buf = new byte[4096];
                            while (true)
                            {
                                int read = await ns.ReadAsync(buf, _cts.Token);
                                if (read == 0)
                                {
                                    break;
                                }

                                await ns.WriteAsync(buf.AsMemory(0, read), _cts.Token);
                            }
                        }
                    }, CancellationToken.None);
                }
            }, CancellationToken.None);
        }

        public IPEndPoint EndPoint { get; }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            try
            {
                _acceptTask.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
            }

            _cts.Dispose();
        }
    }

    private sealed class GatewayHarness(
        PolicyEngine policy,
        SessionRegistry sessions,
        RouteRegistry routes,
        GatewayForwardingEngine engine,
        StructuredLogEventStore logs) : IDisposable
    {
        public PolicyEngine Policy { get; } = policy;
        public SessionRegistry Sessions { get; } = sessions;
        public RouteRegistry Routes { get; } = routes;
        public GatewayForwardingEngine Engine { get; } = engine;
        public StructuredLogEventStore Logs { get; } = logs;

        public void Dispose() => Logs.Dispose();
    }
}
