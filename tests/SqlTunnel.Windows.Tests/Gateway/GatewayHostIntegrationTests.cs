namespace SqlTunnel.Windows.Tests.Gateway;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Core.Abstractions;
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
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2) },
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
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2) },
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
            configureHostOptions: opts => opts with { StopDrainTimeoutOverride = TimeSpan.FromSeconds(2) },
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
