namespace SqlTunnel.Security.Tests.Faults;

using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using Xunit;

/// <summary>
/// Fault-injection tests for DNS rebinding, mixed allowed/disallowed target CIDR answers,
/// zero-connect enforcement, STG1 framing/deadline faults, and bounded shutdown (FWD-02, FWD-04, FWD-05, FWD-08, SEC-06).
/// </summary>
public sealed class DnsRebindingAndTargetCidrFaultTests
{
    private static readonly string FpA = new('A', 64);

    [Fact]
    public async Task DnsRebinding_MixedAllowedAndDisallowed169_254_169_254_RejectsWith2_10BeforeAnyTcpConnect()
    {
        // Spin up a real TCP listener that counts accepted connections to prove ZERO TCP connect attempts occur.
        using var canaryListener = new TcpListener(IPAddress.Loopback, 0);
        canaryListener.Start();
        int canaryPort = ((IPEndPoint)canaryListener.LocalEndpoint).Port;

        int acceptedTcpCount = 0;
        using var acceptCts = new CancellationTokenSource();
        Task acceptTask = Task.Run(async () =>
        {
            while (!acceptCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient accepted = await canaryListener.AcceptTcpClientAsync(acceptCts.Token);
                    Interlocked.Increment(ref acceptedTcpCount);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
            }
        }, CancellationToken.None);

        try
        {
            // 1. Direct PolicyCheckedTargetDialer test with [10.0.0.5, 169.254.169.254] against 10.0.0.0/24.
            var mixedPrivateAndImdsDns = new FaultTestDnsResolver((_, _) =>
                Task.FromResult(new[]
                {
                    IPAddress.Parse("10.0.0.5"),
                    IPAddress.Parse("169.254.169.254")
                }));

            var dialer = new PolicyCheckedTargetDialer(mixedPrivateAndImdsDns);
            TargetDialResult dialResult = await dialer.DialAsync("rebind-imds.internal", canaryPort, ["10.0.0.0/24"]);
            Assert.False(dialResult.Succeeded);
            Assert.Equal(Stg1Status.TargetError, dialResult.Status);
            Assert.Equal(Stg1Reason.TargetPolicyFailed, dialResult.Reason);
            Assert.Equal(ErrorCode.TargetPolicyFailed, dialResult.ErrorCode);
            Assert.Equal(1, mixedPrivateAndImdsDns.CallCount);

            // 2. End-to-end GatewayForwardingEngine test where first answer is canary 127.0.0.1 and second is 169.254.169.254.
            var loopbackAndImdsDns = new FaultTestDnsResolver((_, _) =>
                Task.FromResult(new[]
                {
                    IPAddress.Loopback,
                    IPAddress.Parse("169.254.169.254")
                }));

            var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "rebind.internal.example", canaryPort, ["127.0.0.1/32"], true, false);
            var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
            GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(FpA, FpA, [route], [idA]);

            var clock = new FakeClock();
            var routes = new RouteRegistry(clock);
            var sessions = new SessionRegistry(100, 20, 20, clock, routes);
            var breaker = new CircuitBreakerRegistry(false, clock);
            var policy = new PolicyEngine(sessions, routes, breaker, clock);
            policy.Publish(cfg, generation: 1);

            var gwDialer = new PolicyCheckedTargetDialer(loopbackAndImdsDns, new TargetDialOptions { AllowLoopbackTargets = true });
            var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, gwDialer, new BoundedDuplexRelay(), clock);

            (FaultSocketDuplex client, FaultSocketDuplex gw) =
                await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
            await using (client)
            await using (gw)
            {
                Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);
                await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
                (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);

                Assert.True(ok);
                Assert.Equal((byte)Stg1Status.TargetError, status); // 2
                Assert.Equal((byte)Stg1Reason.TargetPolicyFailed, reason); // 10
                await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            }

            Assert.Equal(0, acceptedTcpCount);
            Assert.Equal(0, sessions.ActiveCount);
        }
        finally
        {
            await acceptCts.CancelAsync();
            canaryListener.Stop();
            await acceptTask;
        }
    }

    [Fact]
    public async Task DnsRebindingToctou_FirstResolutionAllowedSecondRebindsOutsideCidr_RejectsWith2_10()
    {
        await using var sql = new IsolatedSqlFixture();
        IPEndPoint ep = sql.StartLoopbackEchoServer();

        int resolutionCount = 0;
        var rebindingDns = new FaultTestDnsResolver((_, _) =>
        {
            int call = Interlocked.Increment(ref resolutionCount);
            return Task.FromResult(call == 1
                ? new[] { IPAddress.Loopback }
                : new[] { IPAddress.Loopback, IPAddress.Parse("169.254.169.254") });
        });

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "toctou.internal.example", ep.Port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(FpA, FpA, [route], [idA]);

        var clock = new FakeClock();
        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(cfg, generation: 1);

        var dialer = new PolicyCheckedTargetDialer(rebindingDns, new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock);

        // First connection resolves allowed 127.0.0.1 and succeeds.
        (FaultSocketDuplex c1, FaultSocketDuplex g1) = await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (c1)
        await using (g1)
        {
            Task t1 = engine.HandleConnectionAsync(g1, CancellationToken.None);
            await c1.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok, byte s, byte r) = await Stg1WireCodec.ReadResponseAsync(c1.Stream, CancellationToken.None);
            Assert.True(ok && Stg1Constants.IsAck(s, r));
            await c1.CompleteWritesAsync(CancellationToken.None);
            await t1.WaitAsync(TimeSpan.FromSeconds(5));
        }

        // Second connection sees rebinding answer [127.0.0.1, 169.254.169.254] and fails closed with 2/10.
        (FaultSocketDuplex c2, FaultSocketDuplex g2) = await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (c2)
        await using (g2)
        {
            Task t2 = engine.HandleConnectionAsync(g2, CancellationToken.None);
            await c2.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok, byte s, byte r) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.TargetError, s);
            Assert.Equal((byte)Stg1Reason.TargetPolicyFailed, r);
            await t2.WaitAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Equal(2, resolutionCount);
    }

    [Theory]
    [InlineData("::ffff:169.254.169.254", "10.0.0.0/8")]
    [InlineData("::ffff:127.0.0.1", "10.0.0.0/8")]
    [InlineData("224.0.0.1", "224.0.0.0/24")]
    [InlineData("0.0.0.0", "0.0.0.0/8")]
    [InlineData("fe80::1", "fe80::/10")]
    [InlineData("10.0.0.5", "0.0.0.0/0")]
    [InlineData("10.0.0.5", "::/0")]
    public async Task TargetDialer_UnsafeAddressClassesAndWildcardCidrs_FailClosedWith2_10(string resolvedIp, string allowedCidr)
    {
        var dns = new FaultTestDnsResolver((_, _) => Task.FromResult(new[] { IPAddress.Parse(resolvedIp) }));
        var dialer = new PolicyCheckedTargetDialer(dns);

        TargetDialResult res = await dialer.DialAsync("target.internal", 1433, [allowedCidr]);
        Assert.False(res.Succeeded);
        Assert.Equal(Stg1Status.TargetError, res.Status);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, res.Reason);
        Assert.Equal(ErrorCode.TargetPolicyFailed, res.ErrorCode);
    }

    [Theory]
    [InlineData("10.0.0.5 1433")]
    [InlineData("http://10.0.0.5")]
    [InlineData("sa@10.0.0.5")]
    [InlineData("*.internal.example")]
    [InlineData("10.0.0.5/24")]
    public async Task TargetDialer_ArbitraryTargetHostInjection_RejectsWith2_10BeforeDnsCall(string injectedHost)
    {
        var dns = new FaultTestDnsResolver((_, _) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.5") }));
        var dialer = new PolicyCheckedTargetDialer(dns);

        TargetDialResult res = await dialer.DialAsync(injectedHost, 1433, ["10.0.0.0/8"]);
        Assert.False(res.Succeeded);
        Assert.Equal(Stg1Reason.TargetPolicyFailed, res.Reason);
        Assert.Equal(0, dns.CallCount);
    }

    [Theory]
    [InlineData("10.0.0.5:1433")]
    [InlineData("sql-a.internal.example:1433")]
    public void ConfigValidator_TargetHostWithPortOverride_RejectsWithInvalidConfig(string hostWithPort)
    {
        var validator = new SqlTunnel.Core.Configuration.Validation.ConfigValidator();
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, hostWithPort, 1433, ["10.0.0.0/8"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(FpA, FpA, [route], [idA]);

        ConfigValidationResult res = validator.Validate(cfg, TunnelRole.Gateway);
        Assert.False(res.IsValid);
        Assert.Equal(ErrorCode.InvalidConfig, res.ErrorCode);
        Assert.Contains(res.FieldErrors, e => e.Field == "/routes/0/host");
    }

    [Fact]
    public async Task GatewayEngine_StalledPartialHandshakeAndUnsupportedVersion_FailBoundedWithoutDnsOrTargetAccess()
    {
        var dns = new FaultTestDnsResolver((_, _) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.5") }));
        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "sql-a.internal", 1433, ["10.0.0.0/8"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(FpA, FpA, [route], [idA]);

        var clock = new FakeClock();
        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(cfg, generation: 1);

        var options = new GatewayForwardingOptions
        {
            RequestDeadlineOverride = TimeSpan.FromMilliseconds(100),
            SetupDeadlineOverride = TimeSpan.FromMilliseconds(200)
        };
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, new PolicyCheckedTargetDialer(dns), new BoundedDuplexRelay(), clock, options: options);

        // 1. Stalled peer sends only 4 partial STG1 bytes and stops -> closes within request deadline.
        (FaultSocketDuplex c1, FaultSocketDuplex g1) = await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (c1)
        await using (g1)
        {
            Task t1 = engine.HandleConnectionAsync(g1, CancellationToken.None);
            await c1.Stream.WriteAsync(new byte[] { 0x53, 0x54, 0x47, 0x31 });
            await c1.Stream.FlushAsync();

            await t1.WaitAsync(TimeSpan.FromSeconds(3));
            await SecurityFaultHelpers.AssertClosedAsync(c1.Stream);
        }

        // 2. Unsupported STG1 version -> returns 4/9 ProtocolUnsupported without DNS call.
        (FaultSocketDuplex c2, FaultSocketDuplex g2) = await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (c2)
        await using (g2)
        {
            Task t2 = engine.HandleConnectionAsync(g2, CancellationToken.None);
            await c2.Stream.WriteAsync(Stg1GoldenVectors.UnsupportedVersionRequestBytes);
            await c2.Stream.FlushAsync();

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(c2.Stream, CancellationToken.None);
            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.ProtocolError, status); // 4
            Assert.Equal((byte)Stg1Reason.UnsupportedVersion, reason); // 9
            await t2.WaitAsync(TimeSpan.FromSeconds(3));
        }

        Assert.Equal(0, dns.CallCount);
        Assert.Equal(0, sessions.ActiveCount);
    }

    [Fact]
    public async Task Relay_TargetAbortiveReset_ClosesBothSidesAndReconcilesLeaseWithoutReplay()
    {
        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int port = ((IPEndPoint)targetListener.LocalEndpoint).Port;

        var route = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", port, ["127.0.0.1/32"], true, false);
        var idA = new IdentityConfig("id-a", true, [FpA], ["sql-a"]);
        GatewayConfig cfg = SecurityFaultHelpers.CreateGatewayConfig(FpA, FpA, [route], [idA]);

        var clock = new FakeClock();
        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);
        policy.Publish(cfg, generation: 1);

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var engine = new GatewayForwardingEngine(policy, sessions, routes, breaker, dialer, new BoundedDuplexRelay(), clock);

        int acceptCount = 0;
        Task targetBehavior = Task.Run(async () =>
        {
            using Socket accepted = await targetListener.AcceptSocketAsync();
            Interlocked.Increment(ref acceptCount);
            byte[] buf = new byte[64];
            int r = await accepted.ReceiveAsync(buf, SocketFlags.None);
            if (r > 0)
            {
                // Send partial response then hard reset (SO_LINGER 0) to simulate mid-transaction fault.
                await accepted.SendAsync("PARTIAL"u8.ToArray(), SocketFlags.None);
                accepted.Close(0);
            }
        });

        (FaultSocketDuplex client, FaultSocketDuplex gw) = await FaultSocketDuplex.CreateConnectedPairAsync("id-a", FpA);
        await using (client)
        await using (gw)
        {
            Task handleTask = engine.HandleConnectionAsync(gw, CancellationToken.None);
            await client.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Guid.NewGuid()));
            (bool ok, byte s, byte r) = await Stg1WireCodec.ReadResponseAsync(client.Stream, CancellationToken.None);
            Assert.True(ok && Stg1Constants.IsAck(s, r));

            await client.Stream.WriteAsync("BEGIN TRAN; INSERT..."u8.ToArray());
            await client.Stream.FlushAsync();

            byte[] recv = new byte[64];
            int total = 0;
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                while (true)
                {
                    int n = await client.Stream.ReadAsync(recv.AsMemory(total), readCts.Token);
                    if (n == 0)
                    {
                        break;
                    }

                    total += n;
                }
            }
            catch (IOException)
            {
            }

            await handleTask.WaitAsync(TimeSpan.FromSeconds(5));
            await targetBehavior.WaitAsync(TimeSpan.FromSeconds(5));

            // Gateway must never replay or reconnect on failed/interrupted SQL connection.
            Assert.Equal(1, acceptCount);
            Assert.Equal(0, sessions.ActiveCount);
        }
    }
}
