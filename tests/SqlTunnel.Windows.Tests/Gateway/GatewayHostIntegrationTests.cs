namespace SqlTunnel.Windows.Tests.Gateway;

using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Gateway;
using SqlTunnel.Gateway.Cli;
using SqlTunnel.Gateway.Hosting;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Tls;
using Xunit;

public sealed class GatewayHostIntegrationTests : IDisposable
{
    private readonly string _tempRoot;

    public GatewayHostIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"sqltunnel-gw-host-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task GatewayHost_FullCompositionStartup_ServesManagementHttpAndPipe_AndShutsDownGracefully()
    {
        using var pki = new FakePkiFixture();
        string instanceId = $"gw-host-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "host-data");
        int listenerPort = GetUnusedLoopbackPort();
        int mgmtPort = GetUnusedLoopbackPort();
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            instanceId,
            listenerPort,
            mgmtPort,
            currentSid,
            pki,
            TransportKind.TcpTls,
            new FeaturesConfig(SupportBundle: true, AuditExport: true));

        string configPath = Path.Combine(_tempRoot, "gateway.json");
        await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource();

        GatewayCliOptions cliOptions = new()
        {
            Command = GatewayCommandKind.RunConsole,
            ConfigPath = configPath,
            DataRoot = dataRoot,
            InstanceId = instanceId
        };

        Task<CliExitCode> hostTask = Program.RunHostAsync(
            cliOptions,
            consoleMode: true,
            configureTestServices: services => ConfigureFakePkiServices(services, pki, fakeEventLog),
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2), AllowLoopbackGatewayBind = true },
            cancellationToken: stopCts.Token);

        try
        {
            // Wait until the named pipe reports Running + Ready
            StatusDto status = await WaitForRunningStatusAsync(instanceId, TimeSpan.FromSeconds(15));
            Assert.Equal(TunnelRole.Gateway, status.Role);
            Assert.Equal(instanceId, status.InstanceId);
            Assert.Equal(1, status.Revision);
            Assert.Equal(ServiceState.Running, status.ServiceState);
            Assert.Equal(ReadinessState.Ready, status.Readiness);
            Assert.True(status.ManagementHealthy);
            Assert.True(status.AuditHealthy);
            Assert.True(status.LoggingHealthy);
            Assert.True(status.CanMutate);

            // Verify data-plane TCP listener is bound and accepting TCP connections
            using (var tcpProbe = new TcpClient())
            {
                await tcpProbe.ConnectAsync(IPAddress.Loopback, listenerPort);
                Assert.True(tcpProbe.Connected);
            }

            // Verify CLI --status returns Success (0) while running
            var cliRunner = new GatewayCliRunner();
            using var statusOut = new StringWriter();
            using var statusErr = new StringWriter();
            CliExitCode statusExit = await cliRunner.ExecuteAsync(
                new GatewayCliOptions { Command = GatewayCommandKind.Status, InstanceId = instanceId },
                statusOut,
                statusErr,
                TextReader.Null,
                CancellationToken.None);
            Assert.Equal(CliExitCode.Success, statusExit);

            // Verify ManagementHttpHost unauthenticated request returns 401 AUTH_REQUIRED with security headers
            using (var unauthClient = new HttpClient())
            {
                using HttpResponseMessage unauthResp = await unauthClient.GetAsync($"http://127.0.0.1:{mgmtPort}/api/v1/status");
                Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);
                Assert.True(unauthResp.Headers.Contains("Content-Security-Policy"));
                Assert.Equal("nosniff", string.Join(",", unauthResp.Headers.GetValues("X-Content-Type-Options")));
            }

            // Verify ManagementHttpHost Windows Negotiate authenticated request returns 200 OK StatusDto
            using (var authHandler = new HttpClientHandler { UseDefaultCredentials = true })
            using (var authClient = new HttpClient(authHandler))
            {
                using HttpResponseMessage authResp = await authClient.GetAsync($"http://127.0.0.1:{mgmtPort}/api/v1/status");
                Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
                string body = await authResp.Content.ReadAsStringAsync();
                StatusDto? httpStatus = JsonSerializer.Deserialize<StatusDto>(body, TunnelJsonOptions.Default);
                Assert.NotNull(httpStatus);
                Assert.Equal(instanceId, httpStatus.InstanceId);
                Assert.Equal(ServiceState.Running, httpStatus.ServiceState);
            }

            // Verify Windows Event Log received startup lifecycle entry
            Assert.Contains(fakeEventLog.Entries, e => e.EventId == 1000 && e.Level == "Info");
        }
        finally
        {
            await stopCts.CancelAsync();
        }

        CliExitCode exitCode = await hostTask.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(CliExitCode.Success, exitCode);
        Assert.Contains(fakeEventLog.Entries, e => e.EventId == 1004 && e.Level == "Info");

        // Verify --status now reports stopped (exit code 4)
        var postStopRunner = new GatewayCliRunner();
        using var postOut = new StringWriter();
        using var postErr = new StringWriter();
        CliExitCode postExit = await postStopRunner.ExecuteAsync(
            new GatewayCliOptions { Command = GatewayCommandKind.Status, InstanceId = instanceId },
            postOut,
            postErr,
            TextReader.Null,
            CancellationToken.None);
        Assert.Equal(CliExitCode.ServiceStoppedOrDegraded, postExit);
    }

    [Fact]
    public async Task GatewayHost_WebSocketFeatureEnabled_BindsWssListenerCleanly()
    {
        using var pki = new FakePkiFixture();
        string instanceId = $"gw-wss-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "wss-data");
        int listenerPort = GetUnusedLoopbackPort();
        int mgmtPort = GetUnusedLoopbackPort();
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            instanceId,
            listenerPort,
            mgmtPort,
            currentSid,
            pki,
            TransportKind.WebSocket,
            new FeaturesConfig(WebSocket: true),
            webSocketPath: "/tunnel/v1");

        string configPath = Path.Combine(_tempRoot, "gateway-wss.json");
        await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource();

        Task<CliExitCode> hostTask = Program.RunHostAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.RunConsole,
                ConfigPath = configPath,
                DataRoot = dataRoot,
                InstanceId = instanceId
            },
            consoleMode: true,
            configureTestServices: services => ConfigureFakePkiServices(services, pki, fakeEventLog),
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2), AllowLoopbackGatewayBind = true },
            cancellationToken: stopCts.Token);

        try
        {
            StatusDto status = await WaitForRunningStatusAsync(instanceId, TimeSpan.FromSeconds(15));
            Assert.True(status.Features.WebSocket);
            Assert.Equal(ReadinessState.Ready, status.Readiness);

            using var tcpProbe = new TcpClient();
            await tcpProbe.ConnectAsync(IPAddress.Loopback, listenerPort);
            Assert.True(tcpProbe.Connected);
        }
        finally
        {
            await stopCts.CancelAsync();
        }

        Assert.Equal(CliExitCode.Success, await hostTask.WaitAsync(TimeSpan.FromSeconds(15)));
    }

    [Fact]
    public async Task GatewayHost_InvalidConfigAtStartup_ReportsFatalFailureAndNeverListens()
    {
        string instanceId = $"gw-bad-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "bad-data");
        string badConfigPath = Path.Combine(_tempRoot, "bad-gateway.json");
        await File.WriteAllTextAsync(badConfigPath, """{"schemaVersion":1,"role":"gateway","bad":true}""");

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        CliExitCode exit = await Program.RunHostAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.RunConsole,
                ConfigPath = badConfigPath,
                DataRoot = dataRoot,
                InstanceId = instanceId
            },
            consoleMode: true,
            configureTestServices: services => services.AddSingleton<IGatewayEventLogSink>(fakeEventLog),
            cancellationToken: stopCts.Token);

        Assert.Equal(CliExitCode.UsageOrValidation, exit);
        Assert.Contains(fakeEventLog.FatalReports, r => r.Category == ErrorCode.InvalidConfig);
        Assert.False(File.Exists(Path.Combine(dataRoot, "config.json")));
    }

    [Fact]
    public async Task GatewayHost_ManagementHttpPortOccupied_DataPlaneRemainsActiveAndNamedPipeWorks()
    {
        using var pki = new FakePkiFixture();
        string instanceId = $"gw-rel04-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "rel04-data");
        int listenerPort = GetUnusedLoopbackPort();
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        // Occupy the management HTTP port before starting Gateway
        using var occupyingListener = new TcpListener(IPAddress.Loopback, 0);
        occupyingListener.Start();
        int occupiedMgmtPort = ((IPEndPoint)occupyingListener.LocalEndpoint).Port;

        GatewayConfig config = CreateGatewayConfig(
            instanceId,
            listenerPort,
            occupiedMgmtPort,
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);

        string configPath = Path.Combine(_tempRoot, "gateway-rel04.json");
        await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource();

        Task<CliExitCode> hostTask = Program.RunHostAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.RunConsole,
                ConfigPath = configPath,
                DataRoot = dataRoot,
                InstanceId = instanceId
            },
            consoleMode: true,
            configureTestServices: services => ConfigureFakePkiServices(services, pki, fakeEventLog),
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2), AllowLoopbackGatewayBind = true },
            cancellationToken: stopCts.Token);

        try
        {
            StatusDto status = await WaitForAnyPipeStatusAsync(instanceId, TimeSpan.FromSeconds(15));
            Assert.Equal(ServiceState.Degraded, status.ServiceState);
            Assert.Equal(ReadinessState.Degraded, status.Readiness);
            Assert.False(status.ManagementHealthy);

            // Data plane listener MUST still be bound and accepting connections (REL-04-T01)
            using var tcpProbe = new TcpClient();
            await tcpProbe.ConnectAsync(IPAddress.Loopback, listenerPort);
            Assert.True(tcpProbe.Connected);
        }
        finally
        {
            await stopCts.CancelAsync();
        }

        Assert.Equal(CliExitCode.Success, await hostTask.WaitAsync(TimeSpan.FromSeconds(15)));
    }

    [Fact]
    public async Task GatewayListenerManager_ValidatesPeerCertificatesWithTunnelCertificateValidator()
    {
        using var pki = new FakePkiFixture();
        string dataRoot = Path.Combine(_tempRoot, "cert-val-data");
        Directory.CreateDirectory(dataRoot);
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            "cert-test",
            GetUnusedLoopbackPort(),
            GetUnusedLoopbackPort(),
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);

        var clock = new SystemClock();
        var certStore = new InMemoryCertStoreReader([pki.GatewayServerCert]);
        var rootProvider = new InMemoryRootProvider([pki.RootCa]);
        var revocationChecker = new InMemoryRevocationChecker(pki);
        var certValidator = new TunnelCertificateValidator(clock, rootProvider, revocationChecker);
        var routeRegistry = new RouteRegistry(clock);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var sessionRegistry = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var policyStore = new SqlTunnel.Core.Policy.PolicyEngine(sessionRegistry, routeRegistry, breaker, clock);
        policyStore.Publish(config, 1);

        var certInventory = new WindowsCertificateInventory(certStore, clock);
        var metrics = new TunnelMetricsRegistry(clock);
        var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        var forwardingEngine = new SqlTunnel.Transport.Relay.GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            new SqlTunnel.Transport.Relay.PolicyCheckedTargetDialer(),
            new SqlTunnel.Transport.Relay.BoundedDuplexRelay(clock),
            clock,
            logStore);

        await using var manager = new GatewayListenerManager(
            clock,
            policyStore,
            certInventory,
            certValidator,
            forwardingEngine,
            logStore,
            metrics,
            new RecordingEventLogSink());

        var ctx = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: config.Listener.Trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 50000,
            Transport: TransportKind.TcpTls);

        Assert.True(manager.ValidatePeerCertificate(pki.ClientAuthCert, chain: null, ctx));
        Assert.False(manager.ValidatePeerCertificate(pki.ExpiredClientCert, chain: null, ctx));
        Assert.False(manager.ValidatePeerCertificate(pki.WrongEkuCert, chain: null, ctx));
        Assert.False(manager.ValidatePeerCertificate(pki.UntrustedClientCert, chain: null, ctx));
        Assert.False(manager.ValidatePeerCertificate(pki.RevokedClientCert, chain: null, ctx));
        Assert.True(metrics.RejectedHandshakes >= 4);
    }

    [Fact]
    public async Task GatewayListenerManager_SingleIntermediateChainViaExtraStore_AcceptsTrustedAndRejectsUntrusted()
    {
        using var pki = new FakePkiFixture();
        using IntermediateChainBundle trustedChain = pki.CreateIntermediateChain(useUntrustedRoot: false);
        using IntermediateChainBundle untrustedChain = pki.CreateIntermediateChain(useUntrustedRoot: true);
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        string trustedClientFp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(trustedChain.ClientCert);
        string untrustedClientFp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(untrustedChain.ClientCert);
        GatewayConfig baseConfig = CreateGatewayConfig(
            "cert-intermediate",
            GetUnusedLoopbackPort(),
            GetUnusedLoopbackPort(),
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);
        var config = baseConfig with
        {
            Identities =
            [
                .. baseConfig.Identities,
                new IdentityConfig("id-chain-trusted", true, [trustedClientFp, untrustedClientFp], ["sql-a"])
            ]
        };

        var clock = new SystemClock();
        var certStore = new InMemoryCertStoreReader([pki.GatewayServerCert]);
        var rootProvider = new InMemoryRootProvider([pki.RootCa]);
        var revocationChecker = new CrlCertificateRevocationChecker(
            () => [pki.CrlDer, trustedChain.IntermediateCrlDer, untrustedChain.IntermediateCrlDer],
            clock);
        var certValidator = new TunnelCertificateValidator(clock, rootProvider, revocationChecker);
        var routeRegistry = new RouteRegistry(clock);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var sessionRegistry = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var policyStore = new SqlTunnel.Core.Policy.PolicyEngine(sessionRegistry, routeRegistry, breaker, clock);
        policyStore.Publish(config, 1);

        var certInventory = new WindowsCertificateInventory(certStore, clock);
        var metrics = new TunnelMetricsRegistry(clock);
        var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        var forwardingEngine = new SqlTunnel.Transport.Relay.GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            new SqlTunnel.Transport.Relay.PolicyCheckedTargetDialer(),
            new SqlTunnel.Transport.Relay.BoundedDuplexRelay(clock),
            clock,
            logStore);

        await using var manager = new GatewayListenerManager(
            clock,
            policyStore,
            certInventory,
            certValidator,
            forwardingEngine,
            logStore,
            metrics,
            new RecordingEventLogSink());

        var ctx = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: config.Listener.Trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 50001,
            Transport: TransportKind.TcpTls);

        using var trustedPartialChain = new X509Chain();
        trustedPartialChain.ChainPolicy.ExtraStore.Add(trustedChain.IntermediateCa);
        Assert.False(trustedPartialChain.Build(trustedChain.ClientCert));
        Assert.True(manager.ValidatePeerCertificate(trustedChain.ClientCert, trustedPartialChain, ctx));

        using var untrustedPartialChain = new X509Chain();
        untrustedPartialChain.ChainPolicy.ExtraStore.Add(untrustedChain.IntermediateCa);
        _ = untrustedPartialChain.Build(untrustedChain.ClientCert);
        Assert.False(manager.ValidatePeerCertificate(untrustedChain.ClientCert, untrustedPartialChain, ctx));
    }

    [Fact]
    public async Task GatewayHostedService_InvalidConfig_ThrowsFromStartAsyncBeforeServiceRunning()
    {
        var eventLog = new RecordingEventLogSink();
        var lifecycle = new FailingStartupLifecycle(new InvalidDataException("Missing or invalid gateway config."));
        var hostedService = new GatewayHostedService(
            lifecycle,
            new DummyHostLifetime(),
            eventLog,
            new SystemClock());

        await Assert.ThrowsAsync<InvalidDataException>(() => hostedService.StartAsync(CancellationToken.None));
        Assert.Equal(CliExitCode.UsageOrValidation, hostedService.StartupExitCode);
        Assert.Contains(eventLog.FatalReports, r => r.Category == ErrorCode.InvalidConfig);
    }

    [Fact]
    public async Task GatewayHost_LivePutConfigFailure_RollsBackConfigPolicyAndRestoresListener()
    {
        using var pki = new FakePkiFixture();
        string instanceId = $"gw-rb-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "rb-data");
        int listenerPort = GetUnusedLoopbackPort();
        int mgmtPort = GetUnusedLoopbackPort();
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            instanceId,
            listenerPort,
            mgmtPort,
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);

        string configPath = Path.Combine(_tempRoot, "gateway-rb.json");
        await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource();

        Task<CliExitCode> hostTask = Program.RunHostAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.RunConsole,
                ConfigPath = configPath,
                DataRoot = dataRoot,
                InstanceId = instanceId
            },
            consoleMode: true,
            configureTestServices: services => ConfigureFakePkiServices(services, pki, fakeEventLog),
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(1), AllowLoopbackGatewayBind = true },
            cancellationToken: stopCts.Token);

        try
        {
            StatusDto status = await WaitForRunningStatusAsync(instanceId, TimeSpan.FromSeconds(15));
            Assert.Equal(1, status.Revision);

            var pipeClient = new NamedPipeManagementClient(TunnelRole.Gateway, instanceId);

            // 1. Live commit with missing server cert fingerprint -> fails & rolls back without dropping listener.
            GatewayConfig missingCertCandidate = config with
            {
                Listener = config.Listener with
                {
                    Certificate = new CertificateRef(CertificateStoreLocation.LocalMachine, new string('F', 64))
                }
            };
            NamedPipeResponseDto missingCertResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(
                    NamedPipeConstants.ProtocolVersion,
                    OperationIds.PutConfig,
                    Body: JsonSerializer.SerializeToElement<TunnelConfig>(missingCertCandidate, TunnelJsonOptions.Default),
                    ExpectedRevision: "\"1\""));

            Assert.NotEqual(200, missingCertResp.Status);
            Assert.Equal(503, missingCertResp.Status);

            // 2. Live commit targeting an already-occupied port -> fails with 409 BIND_FAILED & rolls back.
            using var occupyingListener = new TcpListener(IPAddress.Loopback, 0);
            occupyingListener.Start();
            int occupiedPort = ((IPEndPoint)occupyingListener.LocalEndpoint).Port;

            GatewayConfig occupiedPortCandidate = config with
            {
                Listener = config.Listener with { Port = occupiedPort }
            };
            NamedPipeResponseDto occupiedResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(
                    NamedPipeConstants.ProtocolVersion,
                    OperationIds.PutConfig,
                    Body: JsonSerializer.SerializeToElement<TunnelConfig>(occupiedPortCandidate, TunnelJsonOptions.Default),
                    ExpectedRevision: "\"1\""));

            Assert.Equal(409, occupiedResp.Status);

            // Revision must remain 1 and original listener on listenerPort must still accept connections.
            NamedPipeResponseDto postStatusResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus));
            StatusDto? postStatus = postStatusResp.Body?.Deserialize<StatusDto>(TunnelJsonOptions.Default);
            Assert.NotNull(postStatus);
            Assert.Equal(1, postStatus.Revision);
            Assert.Equal(ServiceState.Running, postStatus.ServiceState);
            Assert.Equal(ReadinessState.Ready, postStatus.Readiness);

            using var tcpProbe = new TcpClient();
            await tcpProbe.ConnectAsync(IPAddress.Loopback, listenerPort);
            Assert.True(tcpProbe.Connected);
        }
        finally
        {
            await stopCts.CancelAsync();
        }

        Assert.Equal(CliExitCode.Success, await hostTask.WaitAsync(TimeSpan.FromSeconds(15)));
    }

    [Fact]
    public async Task GatewayListenerManager_ReconcileAndStopDuringActiveRecoveryLoop_DoNotDeadlock()
    {
        using var pki = new FakePkiFixture();
        using var occupyingListener = new TcpListener(IPAddress.Loopback, 0);
        occupyingListener.Start();
        int occupiedPort = ((IPEndPoint)occupyingListener.LocalEndpoint).Port;
        int freePort = GetUnusedLoopbackPort();
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig occupiedConfig = CreateGatewayConfig(
            "deadlock-test",
            occupiedPort,
            GetUnusedLoopbackPort(),
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);

        GatewayConfig freeConfig = occupiedConfig with
        {
            Listener = occupiedConfig.Listener with { Port = freePort }
        };

        var clock = new SystemClock();
        var certStore = new InMemoryCertStoreReader([pki.GatewayServerCert]);
        var rootProvider = new InMemoryRootProvider([pki.RootCa]);
        var certValidator = new TunnelCertificateValidator(clock, rootProvider, new InMemoryRevocationChecker(pki));
        var routeRegistry = new RouteRegistry(clock);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var sessionRegistry = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var policyStore = new PolicyEngine(sessionRegistry, routeRegistry, breaker, clock);
        policyStore.Publish(occupiedConfig, 1);

        var certInventory = new WindowsCertificateInventory(certStore, clock);
        var metrics = new TunnelMetricsRegistry(clock);
        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        var forwardingEngine = new SqlTunnel.Transport.Relay.GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            new SqlTunnel.Transport.Relay.PolicyCheckedTargetDialer(),
            new SqlTunnel.Transport.Relay.BoundedDuplexRelay(clock),
            clock,
            logStore);

        await using var manager = new GatewayListenerManager(
            clock,
            policyStore,
            certInventory,
            certValidator,
            forwardingEngine,
            logStore,
            metrics,
            new RecordingEventLogSink());

        // Start recovery loop on occupied port.
        await manager.ReconcileAsync(occupiedConfig, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(manager.IsBound);

        // Trigger early wake and concurrently reconcile to a free port (previously deadlocked).
        manager.TriggerEarlyRecovery();
        await manager.ReconcileAsync(freeConfig, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(manager.IsBound);

        // Also verify StopAsync completes without deadlocking if recovery loop is running.
        await manager.ReconcileAsync(occupiedConfig, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        manager.TriggerEarlyRecovery();
        await manager.StopAsync(TimeSpan.FromSeconds(1), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task GatewayListenerManager_AuditsTlsRejection_AndDoesNotBlacklistTransientRevocationErrors()
    {
        using var pki = new FakePkiFixture();
        string dataRoot = Path.Combine(_tempRoot, "audit-rev-data");
        Directory.CreateDirectory(dataRoot);
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            "audit-rev-test",
            GetUnusedLoopbackPort(),
            GetUnusedLoopbackPort(),
            currentSid,
            pki,
            TransportKind.TcpTls,
            FeaturesConfig.DefaultP0);

        var clock = new SystemClock();
        var certStore = new InMemoryCertStoreReader([pki.GatewayServerCert]);
        var rootProvider = new InMemoryRootProvider([pki.RootCa]);
        var switchingRevChecker = new SwitchableRevocationChecker();
        var certValidator = new TunnelCertificateValidator(clock, rootProvider, switchingRevChecker);
        var routeRegistry = new RouteRegistry(clock);
        var breaker = new CircuitBreakerRegistry(false, clock);
        var sessionRegistry = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var policyStore = new PolicyEngine(sessionRegistry, routeRegistry, breaker, clock);
        policyStore.Publish(config, 1);

        var certInventory = new WindowsCertificateInventory(certStore, clock);
        var metrics = new TunnelMetricsRegistry(clock);
        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        var auditSink = new RecordingAuditSink();
        var forwardingEngine = new SqlTunnel.Transport.Relay.GatewayForwardingEngine(
            policyStore,
            sessionRegistry,
            routeRegistry,
            breaker,
            new SqlTunnel.Transport.Relay.PolicyCheckedTargetDialer(),
            new SqlTunnel.Transport.Relay.BoundedDuplexRelay(clock),
            clock,
            logStore);

        await using var manager = new GatewayListenerManager(
            clock,
            policyStore,
            certInventory,
            certValidator,
            forwardingEngine,
            logStore,
            metrics,
            new RecordingEventLogSink(),
            auditSink);

        var ctx = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: config.Listener.Trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 50000,
            Transport: TransportKind.TcpTls);

        // 1. Peer cert rejection emits IAuditSink record.
        Assert.False(manager.ValidatePeerCertificate(pki.UntrustedClientCert, chain: null, ctx));
        Assert.Contains(auditSink.Events, e => e.Action == AuditActions.CertificateValidationFailed && e.Outcome == "rejected");

        // 2. Transient revocation failure during active session revalidation terminates session & audits without blacklisting.
        switchingRevChecker.NextResult = new RevocationCheckResult(RevocationCheckOutcome.UnknownOrUnreachable, "OCSP responder unreachable");
        bool transientValid = await manager.RevalidateActivePeerCertificateAsync(
            pki.ClientAuthCert,
            "workstation-01",
            pki.ClientAuthFingerprintSha256,
            ctx,
            "sql-a",
            CancellationToken.None);
        Assert.False(transientValid);
        Assert.False(policyStore.IsFingerprintRevoked(pki.ClientAuthFingerprintSha256));
        Assert.Contains(auditSink.Events, e => e.Action == AuditActions.SessionRevoked);

        // 3. Explicit revocation DOES blacklist fingerprint & audit cert.revoked.
        switchingRevChecker.NextResult = new RevocationCheckResult(RevocationCheckOutcome.Revoked, "Certificate revoked in CRL.");
        bool revokedValid = await manager.RevalidateActivePeerCertificateAsync(
            pki.ClientAuthCert,
            "workstation-01",
            pki.ClientAuthFingerprintSha256,
            ctx,
            "sql-a",
            CancellationToken.None);
        Assert.False(revokedValid);
        Assert.True(policyStore.IsFingerprintRevoked(pki.ClientAuthFingerprintSha256));
        Assert.Contains(auditSink.Events, e => e.Action == AuditActions.CertificateRevoked && e.Outcome == "revoked");

        // 4. Concurrently disposed peer certificate during revalidation fails closed without throwing or blacklisting.
        using X509Certificate2 disposedCert = X509CertificateLoader.LoadPkcs12(pki.ClientAuthCert.Export(X509ContentType.Pfx), null);
        disposedCert.Dispose();
        bool disposedValid = await manager.RevalidateActivePeerCertificateAsync(
            disposedCert,
            "workstation-01",
            "0000000000000000000000000000000000000000000000000000000000000000",
            ctx,
            "sql-a",
            CancellationToken.None);
        Assert.False(disposedValid);
    }

    [Fact]
    public async Task GatewayHost_LivePutConfigOverHttp_ChangesManagementPortAndGroup_WithoutSelfCancellation()
    {
        using var pki = new FakePkiFixture();
        string instanceId = $"gw-reload-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "reload-data");
        int listenerPort = GetUnusedLoopbackPort();
        int mgmtPort1 = GetUnusedLoopbackPort();
        int mgmtPort2 = GetUnusedLoopbackPort();
        Assert.NotEqual(mgmtPort1, mgmtPort2);
        string currentSid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value;

        GatewayConfig config = CreateGatewayConfig(
            instanceId,
            listenerPort,
            mgmtPort1,
            currentSid,
            pki,
            TransportKind.TcpTls,
            new FeaturesConfig(SupportBundle: true, AuditExport: true));

        string configPath = Path.Combine(_tempRoot, "gateway-reload.json");
        await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        var fakeEventLog = new RecordingEventLogSink();
        using var stopCts = new CancellationTokenSource();

        GatewayCliOptions cliOptions = new()
        {
            Command = GatewayCommandKind.RunConsole,
            ConfigPath = configPath,
            DataRoot = dataRoot,
            InstanceId = instanceId
        };

        Task<CliExitCode> hostTask = Program.RunHostAsync(
            cliOptions,
            consoleMode: true,
            configureTestServices: services => ConfigureFakePkiServices(services, pki, fakeEventLog),
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2), AllowLoopbackGatewayBind = true },
            cancellationToken: stopCts.Token);

        try
        {
            StatusDto initialStatus = await WaitForRunningStatusAsync(instanceId, TimeSpan.FromSeconds(15));
            Assert.Equal(1, initialStatus.Revision);

            // Verify pipe export via single DI dispatcher wrapped in PipeBinaryExportDispatcher works out of the box.
            var pipeClient = new NamedPipeManagementClient(TunnelRole.Gateway, instanceId);
            NamedPipeResponseDto pipeAuditResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ExportAudit),
                TimeSpan.FromSeconds(5));
            Assert.Equal(200, pipeAuditResp.Status);
            Assert.NotNull(pipeAuditResp.Body);
            byte[] initialZip = Convert.FromBase64String(pipeAuditResp.Body.Value.GetProperty("archiveBase64").GetString()!);
            using (var zip = new ZipArchive(new MemoryStream(initialZip), ZipArchiveMode.Read))
            {
                Assert.Contains(zip.Entries, e => e.Name == "manifest.json");
            }

            // Issue live PUT /api/v1/config over HTTP to change management port AND operatorGroup.
            string origin1 = $"http://127.0.0.1:{mgmtPort1}";
            using (var authHandler = new HttpClientHandler { UseDefaultCredentials = true })
            using (var http1 = new HttpClient(authHandler) { BaseAddress = new Uri(origin1) })
            {
                using HttpResponseMessage csrfResp = await http1.GetAsync("/api/v1/csrf");
                Assert.Equal(HttpStatusCode.OK, csrfResp.StatusCode);
                CsrfDto? csrf = await JsonSerializer.DeserializeAsync<CsrfDto>(
                    await csrfResp.Content.ReadAsStreamAsync(),
                    TunnelJsonOptions.Default);
                Assert.NotNull(csrf);

                GatewayConfig updatedConfig = config with
                {
                    Management = config.Management with
                    {
                        Port = mgmtPort2,
                        OperatorGroup = "S-1-5-32-544"
                    }
                };

                using var putReq = new HttpRequestMessage(HttpMethod.Put, "/api/v1/config")
                {
                    Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(updatedConfig, TunnelJsonOptions.Default))
                };
                putReq.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                putReq.Headers.TryAddWithoutValidation("Origin", origin1);
                putReq.Headers.TryAddWithoutValidation("X-CSRF-Token", csrf.Token);
                putReq.Headers.TryAddWithoutValidation("If-Match", "\"1\"");

                // MUST complete with 200 OK without self-cancelling the active HTTP request!
                using HttpResponseMessage putResp = await http1.SendAsync(putReq);
                Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
            }

            // Wait until the new management HTTP port responds at revision 2.
            string origin2 = $"http://127.0.0.1:{mgmtPort2}";
            StatusDto? reloadedHttpStatus = null;
            DateTimeOffset deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
            while (DateTimeOffset.UtcNow < deadline)
            {
                try
                {
                    using var handler2 = new HttpClientHandler { UseDefaultCredentials = true };
                    using var http2 = new HttpClient(handler2) { BaseAddress = new Uri(origin2) };
                    using HttpResponseMessage statusResp = await http2.GetAsync("/api/v1/status");
                    if (statusResp.StatusCode == HttpStatusCode.OK)
                    {
                        reloadedHttpStatus = JsonSerializer.Deserialize<StatusDto>(
                            await statusResp.Content.ReadAsStringAsync(),
                            TunnelJsonOptions.Default);
                        if (reloadedHttpStatus is { Revision: 2 })
                        {
                            break;
                        }
                    }
                }
                catch (HttpRequestException)
                {
                }

                await Task.Delay(50);
            }

            Assert.NotNull(reloadedHttpStatus);
            Assert.Equal(2, reloadedHttpStatus.Revision);
            Assert.Equal(ServiceState.Running, reloadedHttpStatus.ServiceState);

            // Pipe server remains healthy after transition and reflects revision 2.
            StatusDto reloadedPipeStatus = await WaitForRunningStatusAsync(instanceId, TimeSpan.FromSeconds(5));
            Assert.Equal(2, reloadedPipeStatus.Revision);
        }
        finally
        {
            await stopCts.CancelAsync();
        }

        CliExitCode exitCode = await hostTask.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(CliExitCode.Success, exitCode);
    }

    private sealed class FailingStartupLifecycle(Exception exceptionToThrow) : IServiceLifecycleController
    {
        public ServiceState State => ServiceState.Stopped;
        public ReadinessState Readiness => ReadinessState.NotReady;
        public DateTimeOffset StartedAtUtc => DateTimeOffset.UtcNow;
        public bool IsDataPlaneActive => false;
        public Task StartAsync(CancellationToken cancellationToken) => Task.FromException(exceptionToThrow);
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public StatusSnapshot GetStatus() => throw new NotSupportedException();
    }

    private sealed class DummyHostLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }

    private sealed class SwitchableRevocationChecker : ICertificateRevocationChecker
    {
        public RevocationCheckResult NextResult { get; set; } = new(RevocationCheckOutcome.Good);

        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) => NextResult;
    }

    private sealed class RecordingAuditSink : IAuditSink
    {
        public bool IsHealthy => true;
        public List<AuditEvent> Events { get; } = [];

        public Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            Events.Add(auditEvent);
            return Task.CompletedTask;
        }

        public Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken) =>
            Task.FromResult(Array.Empty<byte>());
    }

    private static void ConfigureFakePkiServices(
        IServiceCollection services,
        FakePkiFixture pki,
        RecordingEventLogSink eventLog)
    {
        services.AddSingleton<ICertificateStoreReader>(new InMemoryCertStoreReader([pki.GatewayServerCert]));
        services.AddSingleton<ITrustedRootProvider>(new InMemoryRootProvider([pki.RootCa]));
        services.AddSingleton<ICertificateRevocationChecker>(new InMemoryRevocationChecker(pki));
        services.AddSingleton<IGatewayEventLogSink>(eventLog);
    }

    private static async Task<StatusDto> WaitForRunningStatusAsync(string instanceId, TimeSpan timeout)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        var pipeClient = new NamedPipeManagementClient(TunnelRole.Gateway, instanceId);
        string lastObservation = "no attempts";

        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                NamedPipeResponseDto resp = await pipeClient.SendAsync(
                    new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus),
                    TimeSpan.FromSeconds(2));
                lastObservation = $"status={resp.Status}, body={resp.Body?.GetRawText()}";
                if (resp.Status == 200 && resp.Body is not null)
                {
                    StatusDto? dto = resp.Body.Value.Deserialize<StatusDto>(TunnelJsonOptions.Default);
                    if (dto is not null && dto.ServiceState == ServiceState.Running)
                    {
                        return dto;
                    }
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or IOException or FileNotFoundException)
            {
                lastObservation = $"{ex.GetType().Name}: {ex.Message}";
            }

            await Task.Delay(100);
        }

        throw new TimeoutException($"Gateway '{instanceId}' did not reach Running state within {timeout}. Last: {lastObservation}");
    }

    private static async Task<StatusDto> WaitForAnyPipeStatusAsync(string instanceId, TimeSpan timeout)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        var pipeClient = new NamedPipeManagementClient(TunnelRole.Gateway, instanceId);
        string lastObservation = "no attempts";

        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                NamedPipeResponseDto resp = await pipeClient.SendAsync(
                    new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus),
                    TimeSpan.FromSeconds(2));
                lastObservation = $"status={resp.Status}, body={resp.Body?.GetRawText()}";
                if (resp.Status == 200 && resp.Body is not null)
                {
                    StatusDto? dto = resp.Body.Value.Deserialize<StatusDto>(TunnelJsonOptions.Default);
                    if (dto is not null && dto.ServiceState is ServiceState.Running or ServiceState.Degraded)
                    {
                        return dto;
                    }
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or IOException or FileNotFoundException)
            {
                lastObservation = $"{ex.GetType().Name}: {ex.Message}";
            }

            await Task.Delay(100);
        }

        throw new TimeoutException($"Gateway '{instanceId}' pipe did not become reachable within {timeout}. Last: {lastObservation}");
    }

    private static GatewayConfig CreateGatewayConfig(
        string instanceId,
        int listenerPort,
        int mgmtPort,
        string adminSid,
        FakePkiFixture pki,
        TransportKind transport,
        FeaturesConfig features,
        string? webSocketPath = null) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = instanceId,
            Management = new ManagementConfig(true, "127.0.0.1", mgmtPort, adminSid, adminSid),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig(
                "127.0.0.1",
                listenerPort,
                transport,
                ["127.0.0.1/32"],
                new CertificateRef(CertificateStoreLocation.LocalMachine, pki.GatewayServerFingerprintSha256),
                new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online),
                webSocketPath),
            Routes =
            [
                new RouteConfig("sql-a", "SQL Server A", RouteEnvironment.Dev, "10.20.1.10", 1433, ["10.20.1.0/24"], true, false)
            ],
            Identities =
            [
                new IdentityConfig("workstation-01", true, [pki.ClientAuthFingerprintSha256], ["sql-a"])
            ],
            ProbeIntervalSeconds = 60
        };

    private static int GetUnusedLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class InMemoryCertStoreReader(IReadOnlyList<X509Certificate2> certs) : ICertificateStoreReader
    {
        public IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation) =>
            certs.Select(static c => X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null)).ToArray();

        public X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256)
        {
            foreach (X509Certificate2 cert in certs)
            {
                string fp = cert.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant();
                if (string.Equals(fp, normalizedFingerprintSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
                }
            }

            return null;
        }

        public bool HasAccessiblePrivateKey(X509Certificate2 certificate) => certificate.HasPrivateKey;
    }

    private sealed class InMemoryRootProvider(IReadOnlyList<X509Certificate2> roots) : ITrustedRootProvider
    {
        public IReadOnlyList<X509Certificate2> ResolveTrustedRoots(IReadOnlyList<string> trustedRootFingerprintsSha256) =>
            roots.Select(static r => X509CertificateLoader.LoadCertificate(r.RawData)).ToArray();
    }

    private sealed class InMemoryRevocationChecker(FakePkiFixture pki) : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) =>
            pki.IsRevokedInTestCrl(leafCertificate)
                ? new RevocationCheckResult(RevocationCheckOutcome.Revoked, "Certificate revoked in test CRL.")
                : new RevocationCheckResult(RevocationCheckOutcome.Good);
    }

    private sealed class RecordingEventLogSink : IGatewayEventLogSink
    {
        public List<(int EventId, string Level, string Message)> Entries { get; } = [];
        public List<StartupFailureReport> FatalReports { get; } = [];

        public void WriteInformation(int eventId, string message) => Entries.Add((eventId, "Info", message));
        public void WriteWarning(int eventId, string message) => Entries.Add((eventId, "Warning", message));
        public void WriteError(int eventId, string message) => Entries.Add((eventId, "Error", message));
        public void WriteFatal(StartupFailureReport report) => FatalReports.Add(report);
    }
}
