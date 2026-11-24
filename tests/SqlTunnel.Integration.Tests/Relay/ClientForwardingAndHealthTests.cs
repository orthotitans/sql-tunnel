namespace SqlTunnel.Integration.Tests.Relay;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Relay;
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
