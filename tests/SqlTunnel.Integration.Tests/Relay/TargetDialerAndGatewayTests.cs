namespace SqlTunnel.Integration.Tests.Relay;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using Xunit;

public sealed class TargetDialerAndGatewayTests
{
    [Fact]
    public async Task TargetDialer_DnsRebindingAndMixedAnswers_FailsClosedWith2_10()
    {
        // Mixed DNS answer: 10.1.2.3 is inside allowedCidrs, 192.168.50.5 is NOT -> must fail closed with 2/10 without connecting!
        var dns = new TestDnsResolver((host, _) =>
        {
            Assert.Equal("sql-prod.internal.local", host);
            return Task.FromResult(new[]
            {
                IPAddress.Parse("10.1.2.3"),
                IPAddress.Parse("192.168.50.5")
            });
        });

        var dialer = new PolicyCheckedTargetDialer(dns);
        TargetDialResult result = await dialer.DialAsync("SQL-PROD.INTERNAL.LOCAL", 1433, ["10.1.0.0/16"]);

        Assert.False(result.Succeeded);
        Assert.Equal(Stg1Status.TargetError, result.Status);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, result.Reason);
        Assert.Equal(ErrorCode.TargetPolicyFailed, result.ErrorCode);
        Assert.Equal(1, dns.CallCount);
    }

    [Fact]
    public async Task TargetDialer_Ipv4MappedIpv6_AndOverlyBroadCidrs_AreRejectedWith2_10()
    {
        var dns = new TestDnsResolver((_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("10.2.0.5").MapToIPv6() }));

        var dialer = new PolicyCheckedTargetDialer(dns);

        // Overly broad 0.0.0.0/0 must be rejected.
        TargetDialResult broad = await dialer.DialAsync("db.internal", 1433, ["0.0.0.0/0"]);
        Assert.False(broad.Succeeded);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, broad.Reason);

        // IPv4-mapped IPv6 outside allowed CIDR must be rejected after normalization.
        TargetDialResult mappedOutside = await dialer.DialAsync("db.internal", 1433, ["10.9.0.0/16"]);
        Assert.False(mappedOutside.Succeeded);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, mappedOutside.Reason);

        // IPv4-mapped IPv6 inside allowed CIDR passes policy validation.
        TargetPolicyCheckResult mappedInside = await dialer.ResolveAndValidateAsync("db.internal", ["10.2.0.0/16"], CancellationToken.None);
        Assert.True(mappedInside.Succeeded);
        Assert.Single(mappedInside.ValidatedAddresses);
        Assert.Equal(AddressFamily.InterNetwork, mappedInside.ValidatedAddresses[0].AddressFamily);
    }

    [Fact]
    public async Task TargetDialer_LoopbackRejectedByDefault_AndDnsSocketFailureMapsTo2_2()
    {
        var defaultDialer = new PolicyCheckedTargetDialer();
        TargetDialResult loopbackDenied = await defaultDialer.DialAsync("127.0.0.1", 1433, ["127.0.0.1/32"]);
        Assert.False(loopbackDenied.Succeeded);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, loopbackDenied.Reason);

        var failingDns = new TestDnsResolver((_, _) => throw new SocketException((int)SocketError.HostNotFound));
        var dnsDialer = new PolicyCheckedTargetDialer(failingDns);
        TargetDialResult dnsFail = await dnsDialer.DialAsync("missing.sql.internal", 1433, ["10.0.0.0/8"]);
        Assert.False(dnsFail.Succeeded);
        Assert.Equal(Stg1Status.TargetError, dnsFail.Status);
        Assert.Equal(Stg1Reason.DnsFailed, dnsFail.Reason);
        Assert.Equal(ErrorCode.DnsFailed, dnsFail.ErrorCode);
    }

    [Fact]
    public async Task GatewayEngine_TargetRefused_Returns2_3_AndReleasesLease()
    {
        int unusedPort = GetUnusedLoopbackPort();
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", unusedPort, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route]);

        var policyStore = new StubPolicyStore(config);
        var sessionRegistry = new StubSessionRegistry();
        var routeRegistry = new StubRouteRegistry();
        var breaker = new StubCircuitBreakerRegistry();
        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policyStore, sessionRegistry, routeRegistry, breaker, dialer, new BoundedDuplexRelay());

        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex gatewayPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (clientPeer)
        await using (gatewayPeer)
        {
            Task handleTask = engine.HandleConnectionAsync(gatewayPeer, CancellationToken.None);

            await clientPeer.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            await clientPeer.Stream.FlushAsync();

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(clientPeer.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.TargetError, status);
            Assert.Equal((byte)Stg1Reason.TargetRefused, reason);

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, sessionRegistry.ActiveCount);
            Assert.Equal(1, sessionRegistry.DisposedLeaseCount);
            Assert.Equal(ReachabilityState.Unavailable, routeRegistry.GetRoute("sql-a")?.Reachability);
            Assert.Equal(ErrorCode.TargetRefused, routeRegistry.GetRoute("sql-a")?.LastErrorCode);
        }
    }

    [Fact]
    public async Task GatewayEngine_CidrPolicyDenialViaDns_Returns2_10_AndDoesNotTripCircuitBreaker()
    {
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "evil-rebind.internal", 1433, ["10.10.0.0/16"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig(
            [route],
            features: new FeaturesConfig(CircuitBreaker: true));

        var dns = new TestDnsResolver((_, _) => Task.FromResult(new[] { IPAddress.Parse("127.0.0.1") }));
        var policyStore = new StubPolicyStore(config);
        var sessionRegistry = new StubSessionRegistry();
        var routeRegistry = new StubRouteRegistry();
        var breaker = new StubCircuitBreakerRegistry();
        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policyStore, sessionRegistry, routeRegistry, breaker, dialer, new BoundedDuplexRelay());

        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex gatewayPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (clientPeer)
        await using (gatewayPeer)
        {
            Task handleTask = engine.HandleConnectionAsync(gatewayPeer, CancellationToken.None);

            await clientPeer.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(clientPeer.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.TargetError, status);
            Assert.Equal((byte)Stg1Reason.TargetPolicyFailed, reason);

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, breaker.GetState("sql-a").ConsecutiveFailures);
            Assert.Equal(ReachabilityState.Denied, routeRegistry.GetRoute("sql-a")?.Reachability);
        }
    }

    [Fact]
    public async Task GatewayEngine_UnauthorizedOrUnknownRoute_Returns1_1_Identical()
    {
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", 1433, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route]);

        var policyStore = new StubPolicyStore(config);
        var sessionRegistry = new StubSessionRegistry();
        var routeRegistry = new StubRouteRegistry();
        var breaker = new StubCircuitBreakerRegistry();
        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policyStore, sessionRegistry, routeRegistry, breaker, dialer, new BoundedDuplexRelay());

        // Unknown fingerprint -> 1/1
        (SocketAuthenticatedDuplex c1, SocketAuthenticatedDuplex g1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("unknown", "FFFFFFFF");
        await using (c1)
        await using (g1)
        {
            Task t = engine.HandleConnectionAsync(g1, CancellationToken.None);
            await c1.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c1.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)1, status);
            Assert.Equal((byte)1, reason);
            await t;
        }

        // Unknown route -> 1/1
        (SocketAuthenticatedDuplex c2, SocketAuthenticatedDuplex g2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (c2)
        await using (g2)
        {
            Task t = engine.HandleConnectionAsync(g2, CancellationToken.None);
            await c2.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-missing", Guid.NewGuid()));
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)1, status);
            Assert.Equal((byte)1, reason);
            await t;
        }
    }

    [Fact]
    public async Task GatewayEngine_ActiveCredentialRevalidationHook_TerminatesRevokedSession()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route]);

        var policyStore = new StubPolicyStore(config);
        var sessionRegistry = new StubSessionRegistry();
        var routeRegistry = new StubRouteRegistry();
        var breaker = new StubCircuitBreakerRegistry();
        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });

        int checks = 0;
        var engineOptions = new GatewayForwardingOptions
        {
            CredentialRevalidationInterval = TimeSpan.FromMilliseconds(50),
            ActiveCredentialValidator = (_, _, _) =>
            {
                int current = Interlocked.Increment(ref checks);
                return ValueTask.FromResult(current < 2);
            }
        };

        var engine = new GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            dialer,
            new BoundedDuplexRelay(),
            options: engineOptions);

        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex gatewayPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (clientPeer)
        await using (gatewayPeer)
        {
            Task handleTask = engine.HandleConnectionAsync(gatewayPeer, CancellationToken.None);

            await clientPeer.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(clientPeer.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(checks >= 2);
            Assert.Equal(0, sessionRegistry.ActiveCount);
        }
    }

    [Fact]
    public async Task GatewayEngine_CircuitOpen_And_CapacityExceeded_Return3_7_And_3_6()
    {
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", 1433, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route], features: new FeaturesConfig(CircuitBreaker: true));
        var policyStore = new StubPolicyStore(config);
        var routeRegistry = new StubRouteRegistry();
        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });

        // Open circuit breaker -> 3/7
        var openBreaker = new StubCircuitBreakerRegistry();
        openBreaker.ForceOpen("sql-a");
        var engineBreaker = new GatewayForwardingEngine(policyStore, new StubSessionRegistry(), routeRegistry, openBreaker, dialer, new BoundedDuplexRelay());
        (SocketAuthenticatedDuplex c1, SocketAuthenticatedDuplex g1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (c1)
        await using (g1)
        {
            Task t = engineBreaker.HandleConnectionAsync(g1, CancellationToken.None);
            await c1.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c1.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.CapacityOrCircuit, status);
            Assert.Equal((byte)Stg1Reason.CircuitOpen, reason);
            await t;
        }

        // Capacity exceeded (maxSessions = 0) -> 3/6
        var engineFull = new GatewayForwardingEngine(policyStore, new StubSessionRegistry(maxSessions: 0), routeRegistry, new StubCircuitBreakerRegistry(), dialer, new BoundedDuplexRelay());
        (SocketAuthenticatedDuplex c2, SocketAuthenticatedDuplex g2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (c2)
        await using (g2)
        {
            Task t = engineFull.HandleConnectionAsync(g2, CancellationToken.None);
            await c2.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.CapacityOrCircuit, status);
            Assert.Equal((byte)Stg1Reason.Busy, reason);
            await t;
        }
    }

    private static int GetUnusedLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    [Fact]
    public async Task GatewayEngine_PeerRejectionAndCredentialRevocation_EmitAuditEvents()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route]);

        var policyStore = new StubPolicyStore(config);
        var sessionRegistry = new StubSessionRegistry();
        var routeRegistry = new StubRouteRegistry();
        var breaker = new StubCircuitBreakerRegistry();
        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var auditSink = new StubAuditSink();

        // 1. Denied peer emits PolicyDenied audit event.
        var engineDenied = new GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            dialer,
            new BoundedDuplexRelay(),
            auditSink: auditSink);

        (SocketAuthenticatedDuplex c1, SocketAuthenticatedDuplex g1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("unknown", "FFFFFFFF");
        await using (c1)
        await using (g1)
        {
            Task t = engineDenied.HandleConnectionAsync(g1, CancellationToken.None);
            await c1.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c1.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.Denied, status);
            Assert.Equal((byte)Stg1Reason.Denied, reason);
            await t;
        }

        Assert.Contains(auditSink.Events, e => e.Action == AuditActions.PolicyDenied && e.Outcome == "denied");

        // 2. Credential revocation during active session emits CertificateRevoked audit event.
        var engineRevoke = new GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            dialer,
            new BoundedDuplexRelay(),
            options: new GatewayForwardingOptions
            {
                CredentialRevalidationInterval = TimeSpan.FromMilliseconds(40),
                ActiveCredentialValidator = (_, _, _) => ValueTask.FromResult(false)
            },
            auditSink: auditSink);

        (SocketAuthenticatedDuplex c2, SocketAuthenticatedDuplex g2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (c2)
        await using (g2)
        {
            Task t = engineRevoke.HandleConnectionAsync(g2, CancellationToken.None);
            await c2.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));
            await t.WaitAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Contains(auditSink.Events, e => e.Action == AuditActions.CertificateRevoked && e.Outcome == "revoked");
    }

    [Fact]
    public async Task GatewayEngine_RevalidationHandlesCryptographicAndObjectDisposedExceptionsCleanly()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route]);

        int calls = 0;
        var engine = new GatewayForwardingEngine(
            new StubPolicyStore(config),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay(),
            options: new GatewayForwardingOptions
            {
                CredentialRevalidationInterval = TimeSpan.FromMilliseconds(30),
                ActiveCredentialValidator = (_, _, _) =>
                {
                    int n = Interlocked.Increment(ref calls);
                    if (n == 1)
                    {
                        throw new CryptographicException("Simulated concurrent cert disposal");
                    }

                    throw new ObjectDisposedException("cert");
                }
            });

        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex gatewayPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (clientPeer)
        await using (gatewayPeer)
        {
            Task handleTask = engine.HandleConnectionAsync(gatewayPeer, CancellationToken.None);
            await clientPeer.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(clientPeer.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));

            await Task.Delay(80);
            await clientPeer.CompleteWritesAsync(CancellationToken.None);
            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(calls >= 1);
        }
    }

    [Fact]
    public async Task GatewayEngine_HalfOpenTrialCanceledDuringDial_ReleasesHalfOpenSlotSoNextAttemptCanRecover()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var clock = new FakeClock(new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero));
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);
        var routeRegistry = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(100, 20, 20, clock, routeRegistry);
        var policy = new PolicyEngine(sessions, routeRegistry, breaker, clock);

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "target.internal", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig([route], features: new FeaturesConfig(CircuitBreaker: true));
        policy.Publish(config, generation: 1);

        int dnsAttempt = 0;
        var trialDnsStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var dns = new TestDnsResolver(async (_, ct) =>
        {
            int attempt = Interlocked.Increment(ref dnsAttempt);
            if (attempt <= 5)
            {
                throw new SocketException((int)SocketError.HostNotFound);
            }

            if (attempt == 6)
            {
                trialDnsStarted.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }

            return [IPAddress.Loopback];
        });

        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routeRegistry, breaker, dialer, new BoundedDuplexRelay(), clock);

        // 1. Trip circuit breaker open with 5 transient failures.
        for (int i = 0; i < 5; i++)
        {
            (SocketAuthenticatedDuplex c, SocketAuthenticatedDuplex g) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
            await using (c)
            await using (g)
            {
                Task t = engine.HandleConnectionAsync(g, CancellationToken.None);
                await c.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
                (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c.Stream, CancellationToken.None);
                Assert.True(ok);
                Assert.Equal((byte)Stg1Status.TargetError, status);
                Assert.Equal((byte)Stg1Reason.DnsFailed, reason);
                await t.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);

        // 2. Advance past 30s cooldown to HalfOpen, then cancel the half-open trial mid-dial.
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(CircuitBreakerStatus.HalfOpen, breaker.GetState("sql-a").Status);

        using (var cancelCts = new CancellationTokenSource())
        {
            (SocketAuthenticatedDuplex cCancel, SocketAuthenticatedDuplex gCancel) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
            await using (cCancel)
            await using (gCancel)
            {
                Task canceledTask = engine.HandleConnectionAsync(gCancel, cancelCts.Token);
                await cCancel.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
                await trialDnsStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                await cancelCts.CancelAsync();
                await canceledTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }

        // 3. Subsequent attempt must NOT be wedged in HalfOpen; it succeeds and closes the circuit.
        Assert.Equal(CircuitBreakerStatus.HalfOpen, breaker.GetState("sql-a").Status);
        (SocketAuthenticatedDuplex cRecover, SocketAuthenticatedDuplex gRecover) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (cRecover)
        await using (gRecover)
        {
            Task recoverTask = engine.HandleConnectionAsync(gRecover, CancellationToken.None);
            await cRecover.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(cRecover.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));

            byte[] ping = "RECOVERED"u8.ToArray();
            await cRecover.Stream.WriteAsync(ping);
            byte[] echo = new byte[ping.Length];
            int read = await cRecover.Stream.ReadAsync(echo);
            Assert.Equal(ping.Length, read);
            Assert.Equal(ping, echo);

            await cRecover.CompleteWritesAsync(CancellationToken.None);
            await recoverTask.WaitAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Equal(CircuitBreakerStatus.Closed, breaker.GetState("sql-a").Status);
        Assert.Equal(0, sessions.ActiveCount);
    }

    [Fact]
    public async Task GatewayEngine_HalfOpenTrialSessionCapDenial_ReleasesHalfOpenSlotSoNextAttemptCanRecover()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var clock = new FakeClock(new DateTimeOffset(2026, 12, 1, 11, 0, 0, TimeSpan.Zero));
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);
        var routeRegistry = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(maxSessions: 1, maxPending: 10, maxPerIdentity: 10, clock: clock, routeRegistry: routeRegistry);
        var policy = new PolicyEngine(sessions, routeRegistry, breaker, clock);

        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "target-a.internal", echoEp.Port, ["127.0.0.1/32"], true, false);
        var routeB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig config = TestConfigFactory.CreateGatewayConfig(
            [routeA, routeB],
            identities: [new IdentityConfig("id-1", true, [TestConfigFactory.SampleFingerprint], ["sql-a", "sql-b"])],
            features: new FeaturesConfig(CircuitBreaker: true),
            limits: new LimitsConfig(MaxSessions: 1, MaxPending: 10, MaxPerIdentity: 10));
        policy.Publish(config, generation: 1);

        bool failTargetA = true;
        var dns = new TestDnsResolver((host, _) =>
        {
            if (string.Equals(host, "target-a.internal", StringComparison.Ordinal) && failTargetA)
            {
                throw new SocketException((int)SocketError.HostNotFound);
            }

            return Task.FromResult(new[] { IPAddress.Loopback });
        });

        var dialer = new PolicyCheckedTargetDialer(dns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routeRegistry, breaker, dialer, new BoundedDuplexRelay(), clock);

        // 1. Trip sql-a open with 5 failures.
        for (int i = 0; i < 5; i++)
        {
            (SocketAuthenticatedDuplex c, SocketAuthenticatedDuplex g) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
            await using (c)
            await using (g)
            {
                Task t = engine.HandleConnectionAsync(g, CancellationToken.None);
                await c.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
                (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c.Stream, CancellationToken.None);
                Assert.True(ok);
                Assert.Equal((byte)Stg1Status.TargetError, status);
                Assert.Equal((byte)Stg1Reason.DnsFailed, reason);
                await t.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);

        // 2. Occupy the single global session slot (MaxSessions = 1) with route sql-b.
        (SocketAuthenticatedDuplex cHold, SocketAuthenticatedDuplex gHold) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (cHold)
        await using (gHold)
        {
            Task holdTask = engine.HandleConnectionAsync(gHold, CancellationToken.None);
            await cHold.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-b", Guid.NewGuid()));
            (bool okHold, byte sHold, byte rHold) = await Stg1WireCodec.ReadResponseAsync(cHold.Stream, CancellationToken.None);
            Assert.True(okHold && Stg1Constants.IsAck(sHold, rHold));
            Assert.Equal(1, sessions.ActiveCount);

            // 3. Advance cooldown -> sql-a is HalfOpen, trial is claimed, then TryReserveSession denies with 3/6 Busy.
            clock.Advance(TimeSpan.FromSeconds(30));
            failTargetA = false;

            (SocketAuthenticatedDuplex cBusy, SocketAuthenticatedDuplex gBusy) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
            await using (cBusy)
            await using (gBusy)
            {
                Task busyTask = engine.HandleConnectionAsync(gBusy, CancellationToken.None);
                await cBusy.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
                (bool okBusy, byte sBusy, byte rBusy) = await Stg1WireCodec.ReadResponseAsync(cBusy.Stream, CancellationToken.None);
                Assert.True(okBusy);
                Assert.Equal((byte)Stg1Status.CapacityOrCircuit, sBusy);
                Assert.Equal((byte)Stg1Reason.Busy, rBusy);
                await busyTask.WaitAsync(TimeSpan.FromSeconds(5));
            }

            await cHold.CompleteWritesAsync(CancellationToken.None);
            await holdTask.WaitAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Equal(0, sessions.ActiveCount);

        // 4. With capacity freed, next attempt on sql-a must execute half-open trial and close the breaker!
        (SocketAuthenticatedDuplex cRecover, SocketAuthenticatedDuplex gRecover) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint);
        await using (cRecover)
        await using (gRecover)
        {
            Task recoverTask = engine.HandleConnectionAsync(gRecover, CancellationToken.None);
            await cRecover.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(cRecover.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));
            await cRecover.CompleteWritesAsync(CancellationToken.None);
            await recoverTask.WaitAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Equal(CircuitBreakerStatus.Closed, breaker.GetState("sql-a").Status);
    }

    [Fact]
    public async Task GatewayEngine_AllowedSourceCidrsNarrowing_EvictsOnlyInvalidatedSourceIpWhileKeepingAllowedSessionOpen()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var clock = new FakeClock(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var breaker = new CircuitBreakerRegistry(enabled: false, clock: clock);
        var routeRegistry = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(100, 20, 20, clock, routeRegistry);
        var policy = new PolicyEngine(sessions, routeRegistry, breaker, clock);

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig initial = TestConfigFactory.CreateGatewayConfig([route]) with
        {
            Listener = new ListenerConfig(
                "127.0.0.1",
                7443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.CurrentUser, TestConfigFactory.SampleFingerprint),
                new TrustConfig([TestConfigFactory.SampleFingerprint], RevocationModeSetting.Online))
        };
        policy.Publish(initial, generation: 1);

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routeRegistry, breaker, dialer, new BoundedDuplexRelay(), clock);

        (SocketAuthenticatedDuplex cAllowed, SocketAuthenticatedDuplex gAllowed) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync(
                "id-1",
                TestConfigFactory.SampleFingerprint,
                serverObservedRemoteAddress: IPAddress.Parse("10.30.0.10"));
        (SocketAuthenticatedDuplex cEvicted, SocketAuthenticatedDuplex gEvicted) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync(
                "id-1",
                TestConfigFactory.SampleFingerprint,
                serverObservedRemoteAddress: IPAddress.Parse("10.30.0.200"));

        await using (cAllowed)
        await using (gAllowed)
        await using (cEvicted)
        await using (gEvicted)
        {
            Task tAllowed = engine.HandleConnectionAsync(gAllowed, CancellationToken.None);
            Task tEvicted = engine.HandleConnectionAsync(gEvicted, CancellationToken.None);

            await cAllowed.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok1, byte s1, byte r1) = await Stg1WireCodec.ReadResponseAsync(cAllowed.Stream, CancellationToken.None);
            Assert.True(ok1 && Stg1Constants.IsAck(s1, r1));

            await cEvicted.Stream.WriteAsync(Stg1GoldenVectors.SampleRequestBytes);
            (bool ok2, byte s2, byte r2) = await Stg1WireCodec.ReadResponseAsync(cEvicted.Stream, CancellationToken.None);
            Assert.True(ok2 && Stg1Constants.IsAck(s2, r2));

            Assert.Equal(2, sessions.ActiveCount);

            // Narrow AllowedSourceCidrs from /24 to /25: 10.30.0.10 stays permitted, 10.30.0.200 is excluded.
            GatewayConfig narrowed = initial with
            {
                Revision = 2,
                Listener = initial.Listener with { AllowedSourceCidrs = ["10.30.0.0/25"] }
            };
            policy.Publish(narrowed, generation: 2);

            await tEvicted.WaitAsync(TimeSpan.FromSeconds(5));
            byte[] probe = new byte[16];
            try
            {
                int eof = await cEvicted.Stream.ReadAsync(probe).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal(0, eof);
            }
            catch (IOException)
            {
            }

            Assert.Equal(1, sessions.ActiveCount);

            // Unaffected source IP session continues relaying normally.
            byte[] payload = "SURVIVES_CIDR_NARROW"u8.ToArray();
            await cAllowed.Stream.WriteAsync(payload);
            byte[] recv = new byte[payload.Length];
            int offset = 0;
            while (offset < recv.Length)
            {
                int r = await cAllowed.Stream.ReadAsync(recv.AsMemory(offset, recv.Length - offset)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.True(r > 0);
                offset += r;
            }

            Assert.Equal(payload, recv);

            await cAllowed.CompleteWritesAsync(CancellationToken.None);
            await tAllowed.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, sessions.ActiveCount);
        }
    }
}
