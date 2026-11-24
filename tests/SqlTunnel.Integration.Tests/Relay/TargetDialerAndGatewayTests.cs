namespace SqlTunnel.Integration.Tests.Relay;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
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
}
