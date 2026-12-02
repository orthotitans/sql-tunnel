namespace SqlTunnel.Integration.Tests.Relay;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Protocol;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;
using Xunit;

public sealed class ClientForwardingAndHealthTests
{
    [Fact]
    public async Task ClientEngine_LocalTrustNotAccepted_DoesNotBindAnyListener()
    {
        ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
        var mapping = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        ClientConfig config = TestConfigFactory.CreateClientConfig([profile], [mapping], localTrustAccepted: false);

        var connector = new StubTransportConnector((_, _, _) => throw new InvalidOperationException("Should not connect."));
        var routeRegistry = new StubRouteRegistry();

        await using var engine = new ClientForwardingEngine(connector, routeRegistry, new BoundedDuplexRelay());
        await engine.StartAsync(config, CancellationToken.None);

        Assert.Null(engine.GetBoundEndpoint("map-a"));
        RouteRuntimeStatus? status = routeRegistry.GetRoute("map-a");
        Assert.NotNull(status);
        Assert.Equal(ListenerState.Disabled, status.ListenerState);
        Assert.Equal(ErrorCode.InvalidConfig, status.LastErrorCode);
    }

    [Fact]
    public async Task ClientEngine_Ipv6LoopbackListener_UsesDualModeFalse_AndRelaysOverIpv6()
    {
        if (!Socket.OSSupportsIPv6)
        {
            return;
        }

        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var gwRoute = new RouteConfig("sql-v6", "SQL V6", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig(
            [gwRoute],
            identities: [new IdentityConfig("id-1", true, [TestConfigFactory.SampleFingerprint], ["sql-v6"])]);

        var gwPolicy = new StubPolicyStore(gwConfig);
        var gwSessions = new StubSessionRegistry();
        var gwRoutes = new StubRouteRegistry();
        var gwBreaker = new StubCircuitBreakerRegistry();
        var gwDialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var gwEngine = new GatewayForwardingEngine(gwPolicy, gwSessions, gwRoutes, gwBreaker, gwDialer, new BoundedDuplexRelay());

        var activeGatewayTasks = new ConcurrentBag<Task>();
        var connector = new StubTransportConnector(async (_, _, ct) =>
        {
            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            activeGatewayTasks.Add(gwEngine.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
        var mapping = new MappingConfig("map-v6", "Map V6", RouteEnvironment.Test, "gw-1", "sql-v6", "::1", 0, true);
        ClientConfig clientConfig = TestConfigFactory.CreateClientConfig(
            [profile],
            [mapping],
            localTrustAccepted: true,
            features: new FeaturesConfig(Ipv6: true));

        var clientRoutes = new StubRouteRegistry();
        await using var clientEngine = new ClientForwardingEngine(connector, clientRoutes, new BoundedDuplexRelay());
        await clientEngine.StartAsync(clientConfig, CancellationToken.None);

        IPEndPoint? bound = clientEngine.GetBoundEndpoint("map-v6");
        Assert.NotNull(bound);
        Assert.Equal(AddressFamily.InterNetworkV6, bound.AddressFamily);
        Assert.Equal(IPAddress.IPv6Loopback, bound.Address);

        // DualMode must be false: IPv4 loopback connection to the same port must fail.
        using (var v4Socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            await Assert.ThrowsAsync<SocketException>(() => v4Socket.ConnectAsync(IPAddress.Loopback, bound.Port));
        }

        // IPv6 loopback connection succeeds and echoes payload end-to-end.
        using (var v6Socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
        {
            await v6Socket.ConnectAsync(IPAddress.IPv6Loopback, bound.Port);
            await using var stream = new NetworkStream(v6Socket, ownsSocket: false);
            byte[] payload = "HELLO_IPV6_SQL"u8.ToArray();
            await stream.WriteAsync(payload);
            await stream.FlushAsync();

            byte[] recv = new byte[payload.Length];
            await ReadExactAsync(stream, recv);
            Assert.Equal(payload, recv);

            v6Socket.Shutdown(SocketShutdown.Send);
        }

        await clientEngine.StopAsync();
        await Task.WhenAll(activeGatewayTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ClientEngine_MultiGatewayProfileDispatch_RoutesIndependentlyAndIsolatesDownGateway()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var gwRouteB = new RouteConfig("sql-b", "SQL B", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfigB = TestConfigFactory.CreateGatewayConfig(
            [gwRouteB],
            identities: [new IdentityConfig("id-1", true, [TestConfigFactory.SampleFingerprint], ["sql-b"])]);

        var gwEngineB = new GatewayForwardingEngine(
            new StubPolicyStore(gwConfigB),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay());

        var gwTasks = new ConcurrentBag<Task>();
        var dialedProfiles = new ConcurrentQueue<string>();

        var connector = new StubTransportConnector(async (profile, _, ct) =>
        {
            dialedProfiles.Enqueue(profile.Id);
            if (string.Equals(profile.Id, "gw-down", StringComparison.Ordinal))
            {
                throw new SocketException((int)SocketError.ConnectionRefused);
            }

            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngineB.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        ProfileConfig profileDown = TestConfigFactory.CreateProfile("gw-down", "127.0.0.1", 7443);
        ProfileConfig profileHealthy = TestConfigFactory.CreateProfile("gw-healthy", "127.0.0.1", 7444);
        var mapA = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-down", "sql-a", "127.0.0.1", 0, true);
        var mapB = new MappingConfig("map-b", "Map B", RouteEnvironment.Test, "gw-healthy", "sql-b", "127.0.0.1", 0, true);

        ClientConfig clientConfig = TestConfigFactory.CreateClientConfig(
            [profileDown, profileHealthy],
            [mapA, mapB],
            localTrustAccepted: true,
            features: new FeaturesConfig(MultipleGateways: true));

        var clientRoutes = new StubRouteRegistry();
        await using var clientEngine = new ClientForwardingEngine(connector, clientRoutes, new BoundedDuplexRelay());
        await clientEngine.StartAsync(clientConfig, CancellationToken.None);

        IPEndPoint epA = clientEngine.GetBoundEndpoint("map-a")!;
        IPEndPoint epB = clientEngine.GetBoundEndpoint("map-b")!;
        Assert.NotNull(epA);
        Assert.NotNull(epB);

        // Connection to map-a (gw-down) fails without breaking map-b (gw-healthy).
        using (var sockA = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            await sockA.ConnectAsync(epA);
            byte[] buf = new byte[16];
            int r = await sockA.ReceiveAsync(buf, SocketFlags.None);
            Assert.Equal(0, r);
        }

        // Connection to map-b transfers multi-MB payload cleanly via gw-healthy.
        const int payloadBytes = 1024 * 1024 + 513;
        byte[] payload = RandomNumberGenerator.GetBytes(payloadBytes);
        using (var sockB = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            await sockB.ConnectAsync(epB);
            await using var streamB = new NetworkStream(sockB, ownsSocket: false);
            Task writeTask = Task.Run(async () =>
            {
                await streamB.WriteAsync(payload);
                await streamB.FlushAsync();
                sockB.Shutdown(SocketShutdown.Send);
            });

            byte[] echoed = new byte[payloadBytes];
            await ReadExactAsync(streamB, echoed);
            await writeTask;
            Assert.Equal(payload, echoed);
        }

        Assert.Contains("gw-down", dialedProfiles);
        Assert.Contains("gw-healthy", dialedProfiles);
        Assert.Equal(ReachabilityState.Unavailable, clientRoutes.GetRoute("map-a")?.Reachability);
        Assert.Equal(ReachabilityState.Reachable, clientRoutes.GetRoute("map-b")?.Reachability);

        await clientEngine.StopAsync();
        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task NetworkChangeMonitor_DebouncesAndReconcilesListeners_WithoutDroppingHealthySession()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var gwRoute = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig([gwRoute]);
        var gwEngine = new GatewayForwardingEngine(
            new StubPolicyStore(gwConfig),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay());

        var gwTasks = new ConcurrentBag<Task>();
        var connector = new StubTransportConnector(async (_, _, ct) =>
        {
            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngine.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        // Occupy a port to force initial BindFailed on map-recover, while map-healthy binds on ephemeral port 0.
        using var blocker = new TcpListener(IPAddress.Loopback, 0);
        blocker.Start();
        int occupiedPort = ((IPEndPoint)blocker.LocalEndpoint).Port;

        ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
        var mapHealthy = new MappingConfig("map-healthy", "Healthy", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        var mapRecover = new MappingConfig("map-recover", "Recover", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", occupiedPort, true);

        ClientConfig clientConfig = TestConfigFactory.CreateClientConfig(
            [profile],
            [mapHealthy, mapRecover],
            localTrustAccepted: true,
            features: new FeaturesConfig(NetworkChangeMonitoring: true));

        var clientRoutes = new StubRouteRegistry();
        var clientOptions = new ClientForwardingOptions
        {
            ListenerRetryBackoff = [TimeSpan.FromSeconds(30)],
            RetryJitterFraction = 0
        };

        await using var clientEngine = new ClientForwardingEngine(connector, clientRoutes, new BoundedDuplexRelay(), options: clientOptions);
        await clientEngine.StartAsync(clientConfig, CancellationToken.None);

        IPEndPoint healthyEp = clientEngine.GetBoundEndpoint("map-healthy")!;
        Assert.NotNull(healthyEp);
        Assert.Equal(ListenerState.BindFailed, clientRoutes.GetRoute("map-recover")?.ListenerState);

        // Open an active session on map-healthy BEFORE triggering network change.
        using var activeSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await activeSock.ConnectAsync(healthyEp);
        await using var activeStream = new NetworkStream(activeSock, ownsSocket: false);
        byte[] ping1 = "PING_BEFORE_NET_CHANGE"u8.ToArray();
        await activeStream.WriteAsync(ping1);
        byte[] echo1 = new byte[ping1.Length];
        await ReadExactAsync(activeStream, echo1);
        Assert.Equal(ping1, echo1);

        // Free occupied port, then fire rapid burst of OS network changes through NetworkChangeMonitor.
        blocker.Stop();

        var source = new StubNetworkChangeSource();
        var reconciledTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var monitor = new NetworkChangeMonitor(
            _ =>
            {
                clientEngine.TriggerListenerReconciliation();
                reconciledTcs.TrySetResult();
                return Task.CompletedTask;
            },
            debounceInterval: TimeSpan.FromMilliseconds(50),
            source: source,
            enabled: clientConfig.Features.NetworkChangeMonitoring);
        monitor.Start();

        source.Raise();
        source.Raise();
        source.Raise();

        await reconciledTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1, monitor.TriggerCount);

        // Wait briefly for supervisor to wake and bind map-recover immediately (without waiting 30s backoff).
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (clientEngine.GetBoundEndpoint("map-recover") is null && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.NotNull(clientEngine.GetBoundEndpoint("map-recover"));
        Assert.Equal(ListenerState.Bound, clientRoutes.GetRoute("map-recover")?.ListenerState);

        // Existing healthy session MUST still be intact and usable!
        byte[] ping2 = "PING_AFTER_NET_CHANGE"u8.ToArray();
        await activeStream.WriteAsync(ping2);
        byte[] echo2 = new byte[ping2.Length];
        await ReadExactAsync(activeStream, echo2);
        Assert.Equal(ping2, echo2);

        activeSock.Shutdown(SocketShutdown.Send);
        await clientEngine.StopAsync();
        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task DiagnosticProbeService_SevenStages_Throttling_And_PeriodicProbes()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var clock = new FakeClock();
        var routeA = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        var routeDisabled = new RouteConfig("sql-off", "SQL Off", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], false, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig(
            [routeA, routeDisabled],
            features: new FeaturesConfig(PeriodicProbes: true));

        var gwPolicy = new StubPolicyStore(gwConfig);
        var gwRoutes = new StubRouteRegistry();
        var gwDialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });

        await using var gwProbe = new DiagnosticProbeService(gwPolicy, gwRoutes, targetDialer: gwDialer, clock: clock);

        // 1. Gateway 7-stage probe succeeds for enabled route.
        DiagnosticResult gwRes = await gwProbe.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None);
        Assert.Equal(7, gwRes.Stages.Count);
        Assert.Equal(DiagnosticStageId.LocalListener, gwRes.Stages[0].Id);
        Assert.Equal(DiagnosticStageState.Passed, gwRes.Stages[0].State);
        Assert.Equal(DiagnosticStageId.GatewayTcp, gwRes.Stages[1].Id);
        Assert.Equal(DiagnosticStageState.Unknown, gwRes.Stages[1].State);
        Assert.Equal(DiagnosticStageId.Tls, gwRes.Stages[2].Id);
        Assert.Equal(DiagnosticStageState.Unknown, gwRes.Stages[2].State);
        Assert.Equal(DiagnosticStageId.Authorization, gwRes.Stages[3].Id);
        Assert.Equal(DiagnosticStageState.Passed, gwRes.Stages[3].State);
        Assert.Equal(DiagnosticStageId.DestinationDns, gwRes.Stages[4].Id);
        Assert.Equal(DiagnosticStageState.Passed, gwRes.Stages[4].State);
        Assert.Equal(DiagnosticStageId.DestinationTcp, gwRes.Stages[5].Id);
        Assert.Equal(DiagnosticStageState.Passed, gwRes.Stages[5].State);
        Assert.Equal(DiagnosticStageId.SqlAuth, gwRes.Stages[6].Id);
        Assert.Equal(DiagnosticStageState.Skipped, gwRes.Stages[6].State);
        Assert.Equal(ReachabilityState.Reachable, gwRoutes.GetRoute("sql-a")?.Reachability);
        Assert.Equal(ReachabilitySource.Probe, gwRoutes.GetRoute("sql-a")?.ReachabilitySource);

        // 2. Immediate second probe within 10s -> RATE_LIMITED.
        DiagnosticProbeException rateEx = await Assert.ThrowsAsync<DiagnosticProbeException>(
            () => gwProbe.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None));
        Assert.Equal(ErrorCode.RateLimited, rateEx.ErrorCode);

        // 3. Advancing FakeClock by 10s lifts throttle; periodic cycle probes enabled routes.
        clock.Advance(TimeSpan.FromSeconds(10));
        int probedCount = await gwProbe.RunPeriodicProbeCycleAsync(CancellationToken.None);
        Assert.Equal(1, probedCount);

        // 4. Missing and disabled routes throw NotFound / RouteDenied.
        DiagnosticProbeException notFoundEx = await Assert.ThrowsAsync<DiagnosticProbeException>(
            () => gwProbe.ProbeRouteAsync("does-not-exist", Guid.NewGuid(), CancellationToken.None));
        Assert.Equal(ErrorCode.NotFound, notFoundEx.ErrorCode);

        DiagnosticProbeException disabledEx = await Assert.ThrowsAsync<DiagnosticProbeException>(
            () => gwProbe.ProbeRouteAsync("sql-off", Guid.NewGuid(), CancellationToken.None));
        Assert.Equal(ErrorCode.RouteDenied, disabledEx.ErrorCode);

        // 5. Client probe through GatewayForwardingEngine infers stages 1..6 Passed, 7 Skipped, and classifies TLS failure.
        var gwEngine = new GatewayForwardingEngine(
            gwPolicy,
            new StubSessionRegistry(),
            gwRoutes,
            new StubCircuitBreakerRegistry(),
            gwDialer,
            new BoundedDuplexRelay());

        var gwTasks = new ConcurrentBag<Task>();
        var clientConnector = new StubTransportConnector(async (_, _, ct) =>
        {
            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngine.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        ClientConfig clConfig = TestConfigFactory.CreateClientConfig(
            [TestConfigFactory.CreateProfile("gw-1")],
            [new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true)]);
        var clPolicy = new StubPolicyStore(clConfig);
        var clRoutes = new StubRouteRegistry();

        await using var clProbe = new DiagnosticProbeService(clPolicy, clRoutes, connector: clientConnector, clock: clock);
        DiagnosticResult clRes = await clProbe.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None);
        Assert.Equal(7, clRes.Stages.Count);
        Assert.All(clRes.Stages.Take(6), s => Assert.Equal(DiagnosticStageState.Passed, s.State));
        Assert.Equal(DiagnosticStageState.Skipped, clRes.Stages[6].State);

        // TLS failure scenario on client probe.
        clock.Advance(TimeSpan.FromSeconds(10));
        var failingTlsConnector = new StubTransportConnector((_, _, _) => throw new AuthenticationException("Bad cert"));
        await using var clTlsFailProbe = new DiagnosticProbeService(clPolicy, clRoutes, connector: failingTlsConnector, clock: clock);
        DiagnosticResult tlsFailRes = await clTlsFailProbe.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None);
        Assert.Equal(DiagnosticStageState.Passed, tlsFailRes.Stages[1].State); // GatewayTcp passed
        Assert.Equal(DiagnosticStageState.Failed, tlsFailRes.Stages[2].State); // Tls failed
        Assert.Equal(ErrorCode.TlsValidationFailed, tlsFailRes.Stages[2].Code);
        Assert.All(tlsFailRes.Stages.Skip(3), s => Assert.Equal(DiagnosticStageState.Skipped, s.State));

        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ClientEngine_EnforcesSessionQuota_MapsTransportException_AndFiltersDnsByIpv6()
    {
        // 1. Session quota full -> rejects local connection cleanly without dialing gateway.
        int connectorCalls = 0;
        var connector = new StubTransportConnector((_, _, _) =>
        {
            Interlocked.Increment(ref connectorCalls);
            throw new TransportException(ErrorCode.GatewayUnreachable, "Gateway unreachable.");
        });

        ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
        var mapping = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        ClientConfig config = TestConfigFactory.CreateClientConfig([profile], [mapping], localTrustAccepted: true);

        var fullSessionRegistry = new StubSessionRegistry(maxSessions: 0);
        var routes1 = new StubRouteRegistry();
        await using (var engineFull = new ClientForwardingEngine(connector, routes1, new BoundedDuplexRelay(), sessionRegistry: fullSessionRegistry))
        {
            await engineFull.StartAsync(config, CancellationToken.None);
            IPEndPoint ep = engineFull.GetBoundEndpoint("map-a")!;

            using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await sock.ConnectAsync(ep);
            byte[] buf = new byte[1];
            try
            {
                int read = await sock.ReceiveAsync(buf, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(0, read);
            }
            catch (SocketException)
            {
            }

            Assert.Equal(0, connectorCalls);
        }

        // 2. TransportException(GatewayUnreachable) maps accurately to ErrorCode.GatewayUnreachable (not TlsValidationFailed),
        //    and DNS selection skips IPv6 when features.ipv6 == false.
        IPAddress? observedResolvedIp = null;
        var dns = new TestDnsResolver((_, _) => Task.FromResult(new[]
        {
            IPAddress.IPv6Loopback,
            IPAddress.Parse("127.0.0.1").MapToIPv6()
        }));

        var unreachableConnector = new StubTransportConnector((_, resolvedIp, _) =>
        {
            observedResolvedIp = resolvedIp;
            throw new TransportException(ErrorCode.GatewayUnreachable, "Simulated TCP connect refused.");
        });

        ProfileConfig dnsProfile = TestConfigFactory.CreateProfile("gw-1", host: "gateway.internal.local");
        ClientConfig dnsConfig = TestConfigFactory.CreateClientConfig(
            [dnsProfile],
            [mapping],
            localTrustAccepted: true,
            features: new FeaturesConfig(Ipv6: false));

        var routes2 = new StubRouteRegistry();
        await using (var engineDns = new ClientForwardingEngine(unreachableConnector, routes2, new BoundedDuplexRelay(), dnsResolver: dns))
        {
            await engineDns.StartAsync(dnsConfig, CancellationToken.None);
            IPEndPoint ep = engineDns.GetBoundEndpoint("map-a")!;

            using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await sock.ConnectAsync(ep);
            byte[] buf = new byte[1];
            try
            {
                await sock.ReceiveAsync(buf, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (SocketException)
            {
            }

            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(2);
            while (routes2.GetRoute("map-a")?.LastErrorCode is null && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(AddressFamily.InterNetwork, observedResolvedIp?.AddressFamily);
            Assert.Equal(IPAddress.Loopback, observedResolvedIp);
            Assert.Equal(ErrorCode.GatewayUnreachable, routes2.GetRoute("map-a")?.LastErrorCode);
        }
    }

    [Fact]
    public async Task ClientEngine_ConcurrentReconfigure_And_ActiveServerRevalidation_WorkSafely()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var gwRoute = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig([gwRoute]);
        var gwEngine = new GatewayForwardingEngine(
            new StubPolicyStore(gwConfig),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay());

        var gwTasks = new ConcurrentBag<Task>();
        var connector = new StubTransportConnector(async (_, _, ct) =>
        {
            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngine.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
        var mapA = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        ClientConfig config1 = TestConfigFactory.CreateClientConfig([profile], [mapA], localTrustAccepted: true);

        int checks = 0;
        var revalidatedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new ClientForwardingOptions
        {
            CredentialRevalidationInterval = TimeSpan.FromMilliseconds(40),
            ActiveServerCertificateValidator = (_, _, _) =>
            {
                int n = Interlocked.Increment(ref checks);
                if (n >= 2)
                {
                    revalidatedTcs.TrySetResult();
                    return ValueTask.FromResult(false);
                }

                return ValueTask.FromResult(true);
            }
        };

        var routes = new StubRouteRegistry();
        await using var engine = new ClientForwardingEngine(connector, routes, new BoundedDuplexRelay(), options: options);
        await engine.StartAsync(config1, CancellationToken.None);

        // Concurrent ReconfigureAsync calls must not race on supervisors.
        Task[] reloads = Enumerable.Range(2, 6).Select(rev =>
            engine.ReconfigureAsync(config1 with { Revision = rev }, CancellationToken.None)).ToArray();
        await Task.WhenAll(reloads);

        IPEndPoint ep = engine.GetBoundEndpoint("map-a")!;
        Assert.NotNull(ep);

        using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            await sock.ConnectAsync(ep);
            await revalidatedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));

            byte[] buf = new byte[1];
            try
            {
                int r = await sock.ReceiveAsync(buf, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(0, r);
            }
            catch (SocketException)
            {
            }
        }

        await engine.StopAsync();
        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task DiagnosticProbeService_ClientTransportAndStg1Exceptions_MapToStagesAndKeepPeriodicLoopAlive()
    {
        var clock = new FakeClock();
        ClientConfig clConfig = TestConfigFactory.CreateClientConfig(
            [TestConfigFactory.CreateProfile("gw-1")],
            [new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true)],
            features: new FeaturesConfig(PeriodicProbes: true));

        var clPolicy = new StubPolicyStore(clConfig);
        var clRoutes = new StubRouteRegistry();

        // 1. TransportException(GatewayUnreachable) -> GatewayTcp failed, no unhandled throw.
        var tcpFailConnector = new StubTransportConnector((_, _, _) =>
            throw new TransportException(ErrorCode.GatewayUnreachable, "Gateway TCP refused."));
        await using (var probe1 = new DiagnosticProbeService(clPolicy, clRoutes, connector: tcpFailConnector, clock: clock))
        {
            DiagnosticResult res1 = await probe1.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None);
            Assert.Equal(DiagnosticStageState.Failed, res1.Stages[1].State);
            Assert.Equal(ErrorCode.GatewayUnreachable, res1.Stages[1].Code);
            Assert.Equal(ErrorCode.GatewayUnreachable, clRoutes.GetRoute("map-a")?.LastErrorCode);
        }

        // 2. TransportException(TlsValidationFailed) -> GatewayTcp passed, Tls failed.
        clock.Advance(TimeSpan.FromSeconds(10));
        var tlsFailConnector = new StubTransportConnector((_, _, _) =>
            throw new TransportException(ErrorCode.TlsValidationFailed, "Server cert untrusted."));
        await using (var probe2 = new DiagnosticProbeService(clPolicy, clRoutes, connector: tlsFailConnector, clock: clock))
        {
            DiagnosticResult res2 = await probe2.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None);
            Assert.Equal(DiagnosticStageState.Passed, res2.Stages[1].State);
            Assert.Equal(DiagnosticStageState.Failed, res2.Stages[2].State);
            Assert.Equal(ErrorCode.TlsValidationFailed, res2.Stages[2].Code);
            Assert.Equal(ErrorCode.TlsValidationFailed, clRoutes.GetRoute("map-a")?.LastErrorCode);
        }

        // 3. Stg1ProtocolException during STG1 read -> Authorization failed, no unhandled throw.
        clock.Advance(TimeSpan.FromSeconds(10));
        var stg1FailConnector = new StubTransportConnector((_, _, _) =>
            Task.FromResult<IAuthenticatedDuplex>(new ThrowingStreamDuplex(new Stg1ProtocolException(ErrorCode.ProtocolInvalid, "Bad WSS frame"))));
        await using (var probe3 = new DiagnosticProbeService(clPolicy, clRoutes, connector: stg1FailConnector, clock: clock))
        {
            DiagnosticResult res3 = await probe3.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None);
            Assert.Equal(DiagnosticStageState.Passed, res3.Stages[2].State);
            Assert.Equal(DiagnosticStageState.Failed, res3.Stages[3].State);
            Assert.Equal(ErrorCode.ProtocolInvalid, res3.Stages[3].Code);
            Assert.Equal(ErrorCode.ProtocolInvalid, clRoutes.GetRoute("map-a")?.LastErrorCode);
        }

        // 4. Periodic probe loop must NOT terminate when connector throws TransportException across cycles.
        int cycleCalls = 0;
        var periodicTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var periodicConnector = new StubTransportConnector((_, _, _) =>
        {
            int count = Interlocked.Increment(ref cycleCalls);
            if (count >= 2)
            {
                periodicTcs.TrySetResult();
            }

            throw new TransportException(ErrorCode.GatewayUnreachable, "Still unreachable.");
        });

        await using var periodicProbe = new DiagnosticProbeService(
            clPolicy,
            clRoutes,
            connector: periodicConnector,
            options: new DiagnosticProbeOptions
            {
                ThrottleWindow = TimeSpan.Zero,
                PeriodicIntervalOverride = TimeSpan.FromMilliseconds(25),
                PeriodicJitterFraction = 0
            });

        periodicProbe.StartPeriodicProbing();
        await periodicTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        await periodicProbe.StopPeriodicProbingAsync();
        Assert.True(cycleCalls >= 2);
    }

    [Fact]
    public async Task NetworkChangeMonitor_CallbackFault_DoesNotCrashAndCleansUpOnDispose()
    {
        var source = new StubNetworkChangeSource();
        var invokedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var monitor = new NetworkChangeMonitor(
            _ =>
            {
                invokedTcs.TrySetResult();
                throw new InvalidOperationException("Simulated callback failure.");
            },
            debounceInterval: TimeSpan.FromMilliseconds(15),
            source: source,
            enabled: true);

        monitor.Start();
        source.Raise();
        await invokedTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(1, monitor.TriggerCount);

        // Rapid burst right before DisposeAsync must not throw ObjectDisposedException.
        source.Raise();
        source.Raise();
        await monitor.DisposeAsync();
    }

    [Fact]
    public async Task DiagnosticProbeService_Caller1CancelsEarly_DoesNotCancelCoalescedCaller2()
    {
        await using var sqlFixture = new IsolatedSqlFixture();
        IPEndPoint echoEp = sqlFixture.StartLoopbackEchoServer();

        var gwRoute = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig([gwRoute]);
        var gwEngine = new GatewayForwardingEngine(
            new StubPolicyStore(gwConfig),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay());

        var clock = new FakeClock();
        ClientConfig clConfig = TestConfigFactory.CreateClientConfig(
            [TestConfigFactory.CreateProfile("gw-1")],
            [new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true)]);
        var clPolicy = new StubPolicyStore(clConfig);
        var clRoutes = new StubRouteRegistry();

        int connectorCalls = 0;
        var connectorEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseConnector = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken observedConnectorToken = default;
        var gwTasks = new ConcurrentBag<Task>();

        var connector = new StubTransportConnector(async (_, _, ct) =>
        {
            Interlocked.Increment(ref connectorCalls);
            observedConnectorToken = ct;
            connectorEntered.TrySetResult();
            await releaseConnector.Task.WaitAsync(ct).ConfigureAwait(false);

            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngine.HandleConnectionAsync(gwSide, ct));
            return clientSide;
        });

        await using var probeService = new DiagnosticProbeService(clPolicy, clRoutes, connector: connector, clock: clock);

        using var cts1 = new CancellationTokenSource();
        using var cts2 = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        Task<DiagnosticResult> caller1Task = probeService.ProbeRouteAsync("map-a", Guid.NewGuid(), cts1.Token);
        await connectorEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Task<DiagnosticResult> caller2Task = probeService.ProbeRouteAsync("map-a", Guid.NewGuid(), cts2.Token);
        Assert.Equal(1, Volatile.Read(ref connectorCalls));

        await cts1.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => caller1Task).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(observedConnectorToken.IsCancellationRequested);

        releaseConnector.TrySetResult();
        DiagnosticResult caller2Result = await caller2Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(7, caller2Result.Stages.Count);
        Assert.All(caller2Result.Stages.Take(6), s => Assert.Equal(DiagnosticStageState.Passed, s.State));
        Assert.Equal(DiagnosticStageState.Skipped, caller2Result.Stages[6].State);
        Assert.Equal(ReachabilityState.Reachable, clRoutes.GetRoute("map-a")?.Reachability);

        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task DiagnosticProbeService_CallerCancellation_DoesNotMapToProtocolInvalidOrFlipReachability()
    {
        var clock = new FakeClock();
        ClientConfig clConfig = TestConfigFactory.CreateClientConfig(
            [TestConfigFactory.CreateProfile("gw-1")],
            [new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true)]);
        var clPolicy = new StubPolicyStore(clConfig);
        var clRoutes = new StubRouteRegistry();
        clRoutes.UpdateReachability("map-a", ReachabilityState.Reachable, ReachabilitySource.Probe, clock.UtcNow);

        var stg1ReadEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var connector = new StubTransportConnector((_, _, _) =>
            Task.FromResult<IAuthenticatedDuplex>(new BlockingReadDuplex(stg1ReadEntered)));

        await using var probeService = new DiagnosticProbeService(
            clPolicy,
            clRoutes,
            connector: connector,
            clock: clock,
            options: new DiagnosticProbeOptions { ThrottleWindow = TimeSpan.Zero });

        using var cts = new CancellationTokenSource();
        Task<DiagnosticResult> probeTask = probeService.ProbeRouteAsync("map-a", Guid.NewGuid(), cts.Token);
        await stg1ReadEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probeTask).WaitAsync(TimeSpan.FromSeconds(5));

        RouteRuntimeStatus? status = clRoutes.GetRoute("map-a");
        Assert.NotNull(status);
        Assert.Equal(ReachabilityState.Reachable, status.Reachability);
        Assert.Null(status.LastErrorCode);
    }

    [Fact]
    public async Task DiagnosticProbeService_ProbeTimeout_MapsToTimeoutErrorRatherThanProtocolInvalid()
    {
        var clock = new FakeClock();
        var options = new DiagnosticProbeOptions
        {
            ThrottleWindow = TimeSpan.Zero,
            ProbeTimeout = TimeSpan.FromMilliseconds(80)
        };

        // 1. Client STG1 probe timeout -> GatewayUnreachable (not ProtocolInvalid).
        ClientConfig clConfig = TestConfigFactory.CreateClientConfig(
            [TestConfigFactory.CreateProfile("gw-1")],
            [new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true)]);
        var clRoutes = new StubRouteRegistry();
        var stg1ReadEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var clConnector = new StubTransportConnector((_, _, _) =>
            Task.FromResult<IAuthenticatedDuplex>(new BlockingReadDuplex(stg1ReadEntered)));

        await using (var clProbe = new DiagnosticProbeService(new StubPolicyStore(clConfig), clRoutes, connector: clConnector, clock: clock, options: options))
        {
            DiagnosticResult res = await clProbe.ProbeRouteAsync("map-a", Guid.NewGuid(), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(7, res.Stages.Count);
            Assert.Equal(DiagnosticStageId.Authorization, res.Stages[3].Id);
            Assert.Equal(DiagnosticStageState.Failed, res.Stages[3].State);
            Assert.Equal(ErrorCode.GatewayUnreachable, res.Stages[3].Code);
            Assert.Equal(ReachabilityState.Unavailable, clRoutes.GetRoute("map-a")?.Reachability);
            Assert.Equal(ErrorCode.GatewayUnreachable, clRoutes.GetRoute("map-a")?.LastErrorCode);
        }

        // 2. Gateway destination DNS probe timeout -> TargetTimeout (not ProtocolInvalid).
        var gwRoute = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "stalled-dns.internal", 1433, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig([gwRoute]);
        var gwRoutes = new StubRouteRegistry();
        var stalledDns = new TestDnsResolver(async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return [IPAddress.Loopback];
        });
        var dialer = new PolicyCheckedTargetDialer(stalledDns, new TargetDialOptions { AllowLoopbackTargets = true });

        await using (var gwProbe = new DiagnosticProbeService(new StubPolicyStore(gwConfig), gwRoutes, targetDialer: dialer, clock: clock, options: options))
        {
            DiagnosticResult res = await gwProbe.ProbeRouteAsync("sql-a", Guid.NewGuid(), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(7, res.Stages.Count);
            Assert.Equal(DiagnosticStageId.DestinationDns, res.Stages[4].Id);
            Assert.Equal(DiagnosticStageState.Failed, res.Stages[4].State);
            Assert.Equal(ErrorCode.TargetTimeout, res.Stages[4].Code);
            Assert.Equal(ReachabilityState.Unavailable, gwRoutes.GetRoute("sql-a")?.Reachability);
            Assert.Equal(ErrorCode.TargetTimeout, gwRoutes.GetRoute("sql-a")?.LastErrorCode);
        }
    }

    [Fact]
    public async Task ClientEngine_NonTlsUpstreamExceptions_MapAccuratelyAndNotToTlsValidationFailed()
    {
        var scenarios = new (string Name, Func<Task<IAuthenticatedDuplex>> Thrower, ErrorCode ExpectedCode, string ExpectedEventId)[]
        {
            ("timeout", () => Task.FromException<IAuthenticatedDuplex>(new TimeoutException("Timed out")), ErrorCode.GatewayUnreachable, "CLIENT_CONNECT_FAILED"),
            ("protocol", () => Task.FromResult<IAuthenticatedDuplex>(new ThrowingStreamDuplex(new Stg1ProtocolException(ErrorCode.ProtocolInvalid, "Malformed STG1"))), ErrorCode.ProtocolInvalid, "CLIENT_PROTOCOL_ERROR"),
            ("generic", () => Task.FromException<IAuthenticatedDuplex>(new InvalidOperationException("Unexpected failure")), ErrorCode.InternalError, "CLIENT_UPSTREAM_ERROR"),
            ("tls", () => Task.FromException<IAuthenticatedDuplex>(new AuthenticationException("Bad TLS")), ErrorCode.TlsValidationFailed, "CLIENT_UPSTREAM_ERROR")
        };

        foreach ((string _, Func<Task<IAuthenticatedDuplex>> thrower, ErrorCode expectedCode, string expectedEventId) in scenarios)
        {
            ProfileConfig profile = TestConfigFactory.CreateProfile("gw-1");
            var mapping = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
            ClientConfig config = TestConfigFactory.CreateClientConfig([profile], [mapping], localTrustAccepted: true);

            var connector = new StubTransportConnector((_, _, _) => thrower());
            var routes = new StubRouteRegistry();
            var logs = new StubLogEventStore();

            await using var engine = new ClientForwardingEngine(connector, routes, new BoundedDuplexRelay(), logStore: logs);
            await engine.StartAsync(config, CancellationToken.None);
            IPEndPoint ep = engine.GetBoundEndpoint("map-a")!;

            using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                await sock.ConnectAsync(ep);
                byte[] buf = new byte[1];
                try
                {
                    await sock.ReceiveAsync(buf, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(2));
                }
                catch (SocketException)
                {
                }
            }

            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(2);
            while (routes.GetRoute("map-a")?.LastErrorCode is null && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(expectedCode, routes.GetRoute("map-a")?.LastErrorCode);
            Assert.Contains(logs.Events, e => e.EventId == expectedEventId && e.ErrorCode == expectedCode);
        }
    }

    [Fact]
    public async Task ClientEngine_ReconfigureUnrelatedChanges_KeepsUntouchedMappingListenerBound()
    {
        using var concurrentEcho = StartConcurrentEchoServer();
        IPEndPoint echoEp = concurrentEcho.EndPoint;

        var gwRoute = new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", echoEp.Port, ["127.0.0.1/32"], true, false);
        GatewayConfig gwConfig = TestConfigFactory.CreateGatewayConfig([gwRoute]);
        var gwEngine = new GatewayForwardingEngine(
            new StubPolicyStore(gwConfig),
            new StubSessionRegistry(),
            new StubRouteRegistry(),
            new StubCircuitBreakerRegistry(),
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay());

        var gwTasks = new ConcurrentBag<Task>();
        var connector = new StubTransportConnector(async (_, _, _) =>
        {
            (SocketAuthenticatedDuplex clientSide, SocketAuthenticatedDuplex gwSide) =
                await SocketAuthenticatedDuplex.CreateConnectedPairAsync("id-1", TestConfigFactory.SampleFingerprint).ConfigureAwait(false);
            gwTasks.Add(gwEngine.HandleConnectionAsync(gwSide, CancellationToken.None));
            return clientSide;
        });

        ProfileConfig profile1 = TestConfigFactory.CreateProfile("gw-1");
        var mapA1 = new MappingConfig("map-a", "Map A", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        var mapB1 = new MappingConfig("map-b", "Map B", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        ClientConfig config1 = TestConfigFactory.CreateClientConfig([profile1], [mapA1, mapB1], localTrustAccepted: true);

        var routes = new RecordingListenerRouteRegistry();
        await using var clientEngine = new ClientForwardingEngine(connector, routes, new BoundedDuplexRelay());
        await clientEngine.StartAsync(config1, CancellationToken.None);

        IPEndPoint initialEpA = clientEngine.GetBoundEndpoint("map-a")!;
        Assert.NotNull(initialEpA);
        Assert.NotNull(clientEngine.GetBoundEndpoint("map-b"));

        // Keep an active SQL stream open across reconfiguration.
        using var activeSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await activeSock.ConnectAsync(initialEpA);
        await using var activeStream = new NetworkStream(activeSock, ownsSocket: false);
        byte[] beforePayload = "BEFORE_UNRELATED_RECONF"u8.ToArray();
        await activeStream.WriteAsync(beforePayload);
        byte[] beforeEcho = new byte[beforePayload.Length];
        await ReadExactAsync(activeStream, beforeEcho);
        Assert.Equal(beforePayload, beforeEcho);

        int transitionsBeforeReconf = routes.GetTransitionCount("map-a");

        // Reconfigure with bumped Revision, changed logging/management settings, toggled map-b, and freshly instantiated identical map-a/profile.
        ProfileConfig profile2 = TestConfigFactory.CreateProfile("gw-1") with
        {
            Label = "Profile gw-1 renamed",
            Trust = new TrustConfig([TestConfigFactory.SampleFingerprint], RevocationModeSetting.Online)
        };
        var mapA2 = new MappingConfig("map-a", "Map A renamed", RouteEnvironment.Test, "gw-1", "sql-a", "127.0.0.1", 0, true);
        var mapB2 = mapB1 with { Enabled = false };
        ClientConfig config2 = config1 with
        {
            Revision = 2,
            Logging = new LoggingConfig(DiagnosticRetentionDays: 30),
            Management = config1.Management with { Enabled = true },
            Profiles = [profile2],
            Mappings = [mapA2, mapB2]
        };

        await clientEngine.ReconfigureAsync(config2, CancellationToken.None);

        Assert.Equal(initialEpA, clientEngine.GetBoundEndpoint("map-a"));
        Assert.Null(clientEngine.GetBoundEndpoint("map-b"));
        Assert.Equal(transitionsBeforeReconf, routes.GetTransitionCount("map-a"));

        // Active stream on map-a continues uninterrupted and new connections bind to the same unchanged port.
        byte[] afterPayload = "AFTER_UNRELATED_RECONF"u8.ToArray();
        await activeStream.WriteAsync(afterPayload);
        byte[] afterEcho = new byte[afterPayload.Length];
        await ReadExactAsync(activeStream, afterEcho);
        Assert.Equal(afterPayload, afterEcho);

        using (var secondSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            await secondSock.ConnectAsync(initialEpA);
            await using var secondStream = new NetworkStream(secondSock, ownsSocket: false);
            byte[] secondPayload = "NEW_CONN_SAME_LISTENER"u8.ToArray();
            await secondStream.WriteAsync(secondPayload);
            byte[] secondEcho = new byte[secondPayload.Length];
            await ReadExactAsync(secondStream, secondEcho);
            Assert.Equal(secondPayload, secondEcho);
            secondSock.Shutdown(SocketShutdown.Send);
        }

        activeSock.Shutdown(SocketShutdown.Send);
        await clientEngine.StopAsync();
        await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5));
    }

    private sealed class RecordingListenerRouteRegistry : IRouteRegistry
    {
        private readonly StubRouteRegistry _inner = new();
        private readonly ConcurrentDictionary<string, List<ListenerState>> _transitions = new(StringComparer.Ordinal);

        public int GetTransitionCount(string routeId) =>
            _transitions.TryGetValue(routeId, out List<ListenerState>? list) ? list.Count : 0;

        public RouteRuntimeStatus? GetRoute(string routeId) => _inner.GetRoute(routeId);

        public PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null) => _inner.ListRoutes(limit, cursor);

        public IReadOnlyList<RouteRuntimeStatus> GetAllRoutes() => _inner.GetAllRoutes();

        public void UpdateListenerState(string routeId, ListenerState state, string? localEndpoint, ErrorCode? errorCode)
        {
            _transitions.AddOrUpdate(
                routeId,
                _ => [state],
                (_, list) =>
                {
                    lock (list)
                    {
                        list.Add(state);
                    }

                    return list;
                });
            _inner.UpdateListenerState(routeId, state, localEndpoint, errorCode);
        }

        public void UpdateReachability(string routeId, ReachabilityState reachability, ReachabilitySource source, DateTimeOffset observedAtUtc, ErrorCode? errorCode = null) =>
            _inner.UpdateReachability(routeId, reachability, source, observedAtUtc, errorCode);

        public void UpdateDrainState(string routeId, bool draining, DateTimeOffset? drainUntilUtc) =>
            _inner.UpdateDrainState(routeId, draining, drainUntilUtc);
    }

    private sealed class BlockingReadDuplex(TaskCompletionSource readEntered) : IAuthenticatedDuplex
    {
        public Guid ConnectionId { get; } = Guid.NewGuid();
        public string? PeerIdentityId => "id-1";
        public string? PeerFingerprintSha256 => TestConfigFactory.SampleFingerprint;
        public IPAddress RemoteAddress => IPAddress.Loopback;
        public int RemotePort => 7443;
        public TransportKind Transport => TransportKind.TcpTls;
        public Stream Stream { get; } = new BlockingReadStream(readEntered);

        public Task CompleteWritesAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public void Abort() { }
        public ValueTask DisposeAsync() => Stream.DisposeAsync();
    }

    private sealed class BlockingReadStream(TaskCompletionSource readEntered) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            readEntered.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private static ConcurrentEchoServer StartConcurrentEchoServer() => new();

    private sealed class ConcurrentEchoServer : IDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _acceptTask;

        public ConcurrentEchoServer()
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
                        client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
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
                                int read = await ns.ReadAsync(buf, _cts.Token).ConfigureAwait(false);
                                if (read == 0)
                                {
                                    break;
                                }

                                await ns.WriteAsync(buf.AsMemory(0, read), _cts.Token).ConfigureAwait(false);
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

    private sealed class ThrowingStreamDuplex(Exception readException) : IAuthenticatedDuplex
    {
        public Guid ConnectionId { get; } = Guid.NewGuid();
        public string? PeerIdentityId => "id-1";
        public string? PeerFingerprintSha256 => TestConfigFactory.SampleFingerprint;
        public IPAddress RemoteAddress => IPAddress.Loopback;
        public int RemotePort => 7443;
        public TransportKind Transport => TransportKind.WebSocket;
        public Stream Stream { get; } = new ThrowingStream(readException);

        public Task CompleteWritesAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public void Abort() { }
        public ValueTask DisposeAsync() => Stream.DisposeAsync();
    }

    private sealed class ThrowingStream(Exception readException) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(readException);

        public override int Read(byte[] buffer, int offset, int count) => throw readException;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset));
            if (read == 0)
            {
                throw new EndOfStreamException($"Expected {buffer.Length} bytes, received {offset}.");
            }

            offset += read;
        }
    }
}
