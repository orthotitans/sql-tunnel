namespace SqlTunnel.Windows.Tests.Client;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using SqlTunnel.Client;
using SqlTunnel.Client.Cli;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Tls;
using Xunit;

public sealed class ClientHostLifecycleTests
{
    [Fact]
    public async Task LocalTrustAcceptedFalse_RefusesSqlListeners_WhileManagementStartsCleanly()
    {
        string tempRoot = CreateTempDir();
        try
        {
            string instanceId = $"untrusted-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            int sqlLocalPort = GetFreeLoopbackPort();

            ClientConfig config = CreateClientConfig(
                instanceId,
                mgmtPort,
                sqlLocalPort,
                localTrustAccepted: false);

            string configPath = Path.Combine(tempRoot, "seed.json");
            await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, configPath);
            await using var controller = new ClientLifecycleController(paths);

            await controller.StartAsync(CancellationToken.None);

            // Local SQL loopback listener MUST NOT bind when localTrustAccepted is false.
            await AssertTcpConnectRefusedAsync(IPAddress.Loopback, sqlLocalPort);

            // Management HTTP host MUST respond cleanly on loopback (Negotiate auth in portable mode).
            using var handler = new HttpClientHandler { UseDefaultCredentials = true };
            using var http = new HttpClient(handler) { BaseAddress = new Uri($"http://127.0.0.1:{mgmtPort}") };
            using HttpResponseMessage httpResponse = await http.GetAsync("/api/v1/status");
            Assert.Equal(HttpStatusCode.OK, httpResponse.StatusCode);

            // Named pipe management server MUST respond cleanly with status and disabled listener state.
            var pipeClient = new NamedPipeManagementClient(
                TunnelRole.Client,
                instanceId,
                requireCurrentUserServer: OperatingSystem.IsWindows());

            NamedPipeResponseDto statusReply = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus));
            Assert.Equal(200, statusReply.Status);
            StatusDto? status = statusReply.Body?.Deserialize<StatusDto>(TunnelJsonOptions.Default);
            Assert.NotNull(status);
            Assert.Equal(ReadinessState.NotReady, status.Readiness);
            Assert.False(controller.IsDataPlaneActive);

            NamedPipeResponseDto routesReply = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListRoutes));
            Assert.Equal(200, routesReply.Status);
            RoutePageDto? routePage = routesReply.Body?.Deserialize<RoutePageDto>(TunnelJsonOptions.Default);
            Assert.NotNull(routePage);
            RouteSummaryDto mapping = Assert.Single(routePage.Items);
            Assert.Equal(ListenerState.Disabled, mapping.ListenerState);

            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task UnconfiguredClient_StartsManagement_AndWizardPutConfigActivatesListeners()
    {
        string tempRoot = CreateTempDir();
        try
        {
            string instanceId = $"wizard-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            int sqlLocalPort = GetFreeLoopbackPort();

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, explicitConfigPath: null);
            await using var controller = new ClientLifecycleController(
                paths,
                new ClientHostOptions
                {
                    ManagementPortOverride = mgmtPort
                });

            await controller.StartAsync(CancellationToken.None);
            Assert.Equal(ReadinessState.NotReady, controller.Readiness);
            Assert.False(controller.IsDataPlaneActive);

            var pipeClient = new NamedPipeManagementClient(
                TunnelRole.Client,
                instanceId,
                requireCurrentUserServer: OperatingSystem.IsWindows());

            NamedPipeResponseDto initialCfgResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetConfig));
            Assert.Equal(200, initialCfgResp.Status);
            Assert.Equal("\"1\"", initialCfgResp.Etag);

            ClientConfig completedWizard = CreateClientConfig(
                instanceId,
                mgmtPort,
                sqlLocalPort,
                localTrustAccepted: true);
            JsonElement body = JsonSerializer.SerializeToElement<TunnelConfig>(completedWizard, TunnelJsonOptions.Default);

            NamedPipeResponseDto putResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(
                    NamedPipeConstants.ProtocolVersion,
                    OperationIds.PutConfig,
                    Body: body,
                    ExpectedRevision: "\"1\""));
            Assert.Equal(200, putResp.Status);

            // Wait briefly for live reload to bind loopback listener.
            await WaitUntilAsync(async () =>
            {
                NamedPipeResponseDto routes = await pipeClient.SendAsync(
                    new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListRoutes));
                RoutePageDto? page = routes.Body?.Deserialize<RoutePageDto>(TunnelJsonOptions.Default);
                return page?.Items.Count == 1 && page.Items[0].ListenerState == ListenerState.Bound;
            }, TimeSpan.FromSeconds(5));

            Assert.True(controller.IsDataPlaneActive);
            Assert.Equal(ReadinessState.Ready, controller.Readiness);

            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task FullHostStartupAndShutdown_SupportsNamedPipeStatusAndAdminCliRoundTrip()
    {
        string tempRoot = CreateTempDir();
        try
        {
            string instanceId = $"live-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            int sqlLocalPort = GetFreeLoopbackPort();

            ClientConfig config = CreateClientConfig(
                instanceId,
                mgmtPort,
                sqlLocalPort,
                localTrustAccepted: true,
                ipv6Enabled: true,
                bindIpv6Loopback: true);

            string configPath = Path.Combine(tempRoot, "seed.json");
            await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, configPath);
            await using var controller = new ClientLifecycleController(paths);

            await controller.StartAsync(CancellationToken.None);

            // Named pipe status round-trip
            var pipeClient = new NamedPipeManagementClient(
                TunnelRole.Client,
                instanceId,
                requireCurrentUserServer: OperatingSystem.IsWindows());

            NamedPipeResponseDto pipeStatus = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus));
            Assert.Equal(200, pipeStatus.Status);
            StatusDto? statusDto = pipeStatus.Body?.Deserialize<StatusDto>(TunnelJsonOptions.Default);
            Assert.NotNull(statusDto);
            Assert.Equal(TunnelRole.Client, statusDto.Role);
            Assert.Equal(instanceId, statusDto.InstanceId);
            Assert.Equal(ServiceState.Running, statusDto.ServiceState);
            Assert.Equal(ReadinessState.Ready, statusDto.Readiness);

            // CLI --status round-trip
            using var statusOut = new StringWriter();
            using var statusErr = new StringWriter();
            int statusExit = await Program.RunCliAsync(
                ["--status", "--portable", "--instance", instanceId, "--data-root", tempRoot],
                statusOut,
                statusErr,
                TextReader.Null);
            Assert.Equal((int)CliExitCode.Success, statusExit);
            Assert.Contains("state=Running", statusOut.ToString(), StringComparison.OrdinalIgnoreCase);

            // CLI admin logs export round-trip
            string exportDir = Path.Combine(tempRoot, "exported-logs");
            using var logOut = new StringWriter();
            using var logErr = new StringWriter();
            int logExit = await Program.RunCliAsync(
                ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "logs", "export", exportDir],
                logOut,
                logErr,
                TextReader.Null);
            Assert.Equal((int)CliExitCode.Success, logExit);
            Assert.Single(Directory.GetFiles(exportDir, "sqltunnel-client-logs-*.jsonl"));

            // Verify IPv6 loopback listener is bound and IPv4 loopback on the same port is NOT dual-mode bound.
            using (var v6Client = new TcpClient(AddressFamily.InterNetworkV6))
            {
                await v6Client.ConnectAsync(IPAddress.IPv6Loopback, sqlLocalPort);
                Assert.True(v6Client.Connected);
            }

            await AssertTcpConnectRefusedAsync(IPAddress.Loopback, sqlLocalPort);

            await controller.StopAsync(CancellationToken.None);
            Assert.Equal(ServiceState.Stopped, controller.State);
        }
        finally
        {
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task MalformedConfig_FailsStartupAndNeverListens()
    {
        string tempRoot = CreateTempDir();
        try
        {
            string instanceId = $"badcfg-{Guid.NewGuid():N}"[..24];
            string badConfigPath = Path.Combine(tempRoot, "malformed.json");
            await File.WriteAllTextAsync(badConfigPath, "{ not valid json");

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, badConfigPath);
            await using var controller = new ClientLifecycleController(paths);

            await Assert.ThrowsAsync<InvalidDataException>(() => controller.StartAsync(CancellationToken.None));
            Assert.Equal(ServiceState.Stopped, controller.State);
        }
        finally
        {
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task ProfileRoutingTransportConnector_RejectsWebSocketWhenFeatureDisabled_WithoutFallback()
    {
        var policyStore = new SqlTunnel.Core.Policy.PolicyEngine();
        ClientConfig config = CreateClientConfig(
            "ws-disabled",
            GetFreeLoopbackPort(),
            GetFreeLoopbackPort(),
            localTrustAccepted: true,
            transport: TransportKind.WebSocket,
            webSocketEnabled: false);
        policyStore.Publish(config, 1);

        var connector = new ProfileRoutingTransportConnector(policyStore);
        TransportException ex = await Assert.ThrowsAsync<TransportException>(() =>
            connector.ConnectAsync(config.Profiles[0], IPAddress.Loopback, CancellationToken.None));

        Assert.Equal(ErrorCode.FeatureDisabled, ex.ErrorCode);
    }

    [Fact]
    public async Task MultiGatewayProfiles_AndNetworkChangeMonitor_AndSupportAuditZipExport_WorkEndToEnd()
    {
        string tempRoot = CreateTempDir();
        try
        {
            string instanceId = $"multi-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            int sqlPortA = GetFreeLoopbackPort();
            int sqlPortB = GetFreeLoopbackPort();
            var fakeNetChange = new FakeNetworkChangeSource();

            ClientConfig config = new()
            {
                SchemaVersion = 1,
                Revision = 1,
                InstanceId = instanceId,
                Management = new ManagementConfig(true, "127.0.0.1", mgmtPort, "SqlTunnelAdmins", "SqlTunnelOperators"),
                Limits = new LimitsConfig(),
                Logging = new LoggingConfig(),
                Features = new FeaturesConfig(
                    MultipleGateways: true,
                    NetworkChangeMonitoring: true,
                    SupportBundle: true,
                    AuditExport: true),
                LocalTrustAccepted = true,
                Profiles =
                [
                    new ProfileConfig(
                        "gw-1",
                        "Gateway One",
                        "gw1.internal.example",
                        7443,
                        TransportKind.TcpTls,
                        "gw1.internal.example",
                        new CertificateRef(CertificateStoreLocation.CurrentUser, new string('C', 64)),
                        new TrustConfig([new string('A', 64)], RevocationModeSetting.Online)),
                    new ProfileConfig(
                        "gw-2",
                        "Gateway Two",
                        "gw2.internal.example",
                        7443,
                        TransportKind.TcpTls,
                        "gw2.internal.example",
                        new CertificateRef(CertificateStoreLocation.CurrentUser, new string('D', 64)),
                        new TrustConfig([new string('A', 64)], RevocationModeSetting.Online))
                ],
                Mappings =
                [
                    new MappingConfig("sql-a", "SQL A", RouteEnvironment.Dev, "gw-1", "sql-a", "127.0.0.1", sqlPortA, true),
                    new MappingConfig("sql-b", "SQL B", RouteEnvironment.Dev, "gw-2", "sql-b", "127.0.0.1", sqlPortB, true)
                ]
            };

            string configPath = Path.Combine(tempRoot, "seed.json");
            await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, configPath);
            await using var controller = new ClientLifecycleController(
                paths,
                new ClientHostOptions { NetworkChangeSourceOverride = fakeNetChange });

            await controller.StartAsync(CancellationToken.None);

            // Trigger network change and verify reconciliation logs event
            fakeNetChange.Raise();
            var pipeClient = new NamedPipeManagementClient(
                TunnelRole.Client,
                instanceId,
                requireCurrentUserServer: OperatingSystem.IsWindows());

            await WaitUntilAsync(async () =>
            {
                NamedPipeResponseDto logsResp = await pipeClient.SendAsync(
                    new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListLogs));
                LogPageDto? logPage = logsResp.Body?.Deserialize<LogPageDto>(TunnelJsonOptions.Default);
                return logPage?.Items.Any(i => i.EventId == "NETWORK_CHANGED") == true;
            }, TimeSpan.FromSeconds(5));

            // Verify both multi-gateway mappings bound independently
            NamedPipeResponseDto routesResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListRoutes));
            RoutePageDto? routePage = routesResp.Body?.Deserialize<RoutePageDto>(TunnelJsonOptions.Default);
            Assert.NotNull(routePage);
            Assert.Equal(2, routePage.Items.Count);
            Assert.All(routePage.Items, r => Assert.Equal(ListenerState.Bound, r.ListenerState));

            // Verify admin support export and admin audit export produce valid ZIPs
            string supportZip = Path.Combine(tempRoot, "exports", "support.zip");
            using var supOut = new StringWriter();
            using var supErr = new StringWriter();
            int supExit = await Program.RunCliAsync(
                ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "support", "export", supportZip],
                supOut,
                supErr,
                TextReader.Null);
            Assert.Equal((int)CliExitCode.Success, supExit);
            Assert.True(File.Exists(supportZip));
            Assert.True(new FileInfo(supportZip).Length > 0);

            string auditZip = Path.Combine(tempRoot, "exports", "audit.zip");
            using var audOut = new StringWriter();
            using var audErr = new StringWriter();
            int audExit = await Program.RunCliAsync(
                ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "audit", "export", auditZip],
                audOut,
                audErr,
                TextReader.Null);
            Assert.Equal((int)CliExitCode.Success, audExit);
            Assert.True(File.Exists(auditZip));
            Assert.True(new FileInfo(auditZip).Length > 0);

            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task OccupiedManagementHttpPort_LeavesDataPlaneActive_AndReportsDegradedManagement()
    {
        string tempRoot = CreateTempDir();
        using var blocker = new TcpListener(IPAddress.Loopback, 0);
        blocker.Start();
        int occupiedMgmtPort = ((IPEndPoint)blocker.LocalEndpoint).Port;

        try
        {
            string instanceId = $"rel04-{Guid.NewGuid():N}"[..24];
            int sqlLocalPort = GetFreeLoopbackPort();
            ClientConfig config = CreateClientConfig(instanceId, occupiedMgmtPort, sqlLocalPort, localTrustAccepted: true);

            string configPath = Path.Combine(tempRoot, "seed.json");
            await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, configPath);
            await using var controller = new ClientLifecycleController(paths);

            await controller.StartAsync(CancellationToken.None);

            // REL-04: data plane remains active even though management HTTP failed to bind.
            Assert.True(controller.IsDataPlaneActive);
            StatusSnapshot status = controller.GetStatus();
            Assert.False(status.ManagementHealthy);
            Assert.Equal(ReadinessState.Degraded, status.Readiness);

            using var sqlCheck = new TcpClient(AddressFamily.InterNetwork);
            await sqlCheck.ConnectAsync(IPAddress.Loopback, sqlLocalPort);
            Assert.True(sqlCheck.Connected);

            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            blocker.Stop();
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public void ClientHostBuilder_Configures15SecondShutdownTimeout_AndDefaultsMarsQualifiedFalse()
    {
        ClientPaths paths = CreatePortablePaths("timeout-check", CreateTempDir(), explicitConfigPath: null);
        try
        {
            using IHost host = ClientHostBuilder.BuildHost(paths);
            HostOptions hostOptions = host.Services.GetRequiredService<IOptions<HostOptions>>().Value;
            Assert.Equal(TimeSpan.FromSeconds(15), hostOptions.ShutdownTimeout);
            Assert.False(ClientConfigStore.SupportedClientCapabilities.MarsQualified);
        }
        finally
        {
            TryDeleteDir(paths.DataRoot);
        }
    }

    [Fact]
    public async Task LivePutConfig_WhenNewMappingPortOccupied_RollsBackConfigAndPreservesPreviousListener()
    {
        string tempRoot = CreateTempDir();
        using var occupyingListener = new TcpListener(IPAddress.Loopback, 0);
        occupyingListener.Start();
        int occupiedPort = ((IPEndPoint)occupyingListener.LocalEndpoint).Port;

        try
        {
            string instanceId = $"cl-rb-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            int initialPort = GetFreeLoopbackPort();

            ClientConfig initialConfig = CreateClientConfig(instanceId, mgmtPort, initialPort, localTrustAccepted: true);
            string configPath = Path.Combine(tempRoot, "seed.json");
            await File.WriteAllBytesAsync(configPath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(initialConfig, TunnelJsonOptions.Indented));

            ClientPaths paths = CreatePortablePaths(instanceId, tempRoot, configPath);
            await using var controller = new ClientLifecycleController(paths);
            await controller.StartAsync(CancellationToken.None);

            var pipeClient = new NamedPipeManagementClient(
                TunnelRole.Client,
                instanceId,
                requireCurrentUserServer: OperatingSystem.IsWindows());

            ClientConfig badCandidate = initialConfig with
            {
                Mappings = [initialConfig.Mappings[0] with { LocalPort = occupiedPort }]
            };
            JsonElement body = JsonSerializer.SerializeToElement<TunnelConfig>(badCandidate, TunnelJsonOptions.Default);

            NamedPipeResponseDto putResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(
                    NamedPipeConstants.ProtocolVersion,
                    OperationIds.PutConfig,
                    Body: body,
                    ExpectedRevision: "\"1\""));

            Assert.NotEqual(200, putResp.Status);
            Assert.Equal(409, putResp.Status);

            // Revision must remain 1 and previous listener on initialPort must stay active.
            NamedPipeResponseDto statusResp = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus));
            StatusDto? status = statusResp.Body?.Deserialize<StatusDto>(TunnelJsonOptions.Default);
            Assert.NotNull(status);
            Assert.Equal(1, status.Revision);

            using (var tcpCheck = new TcpClient(AddressFamily.InterNetwork))
            {
                await tcpCheck.ConnectAsync(IPAddress.Loopback, initialPort);
                Assert.True(tcpCheck.Connected);
            }

            // admin status returns 4 when ServiceState is Degraded (simulated via occupied mgmt HTTP port is separate, verify healthy returns 0)
            using var adminOut = new StringWriter();
            using var adminErr = new StringWriter();
            int adminExit = await Program.RunCliAsync(
                ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "status"],
                adminOut,
                adminErr,
                TextReader.Null);
            Assert.Equal((int)CliExitCode.Success, adminExit);

            await controller.StopAsync(CancellationToken.None);
        }
        finally
        {
            occupyingListener.Stop();
            TryDeleteDir(tempRoot);
        }
    }

    [Fact]
    public async Task ProfileRoutingTransportConnector_CachesResolvedCertificateWithoutPerConnectionLeak()
    {
        using var pki = new FakePkiFixture();
        var storeReader = new CountingCertStoreReader([pki.ClientAuthCert]);
        var policyStore = new PolicyEngine();
        ClientConfig config = new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "cert-cache",
            Management = new ManagementConfig(true, "127.0.0.1", GetFreeLoopbackPort(), "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(ClientSetupSeconds: 1, HandshakeSeconds: 1),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            LocalTrustAccepted = true,
            Profiles =
            [
                new ProfileConfig(
                    "gw-1",
                    "Gateway 1",
                    "127.0.0.1",
                    GetFreeLoopbackPort(),
                    TransportKind.TcpTls,
                    "gateway.internal.example",
                    new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
                    new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online))
            ],
            Mappings = []
        };
        policyStore.Publish(config, 1);

        using var connector = new ProfileRoutingTransportConnector(policyStore, storeReader: storeReader);

        // Two failed connects to unused loopback port resolve the client certificate only once via cache.
        await Assert.ThrowsAsync<TransportException>(() =>
            connector.ConnectAsync(config.Profiles[0], IPAddress.Loopback, CancellationToken.None));
        await Assert.ThrowsAsync<TransportException>(() =>
            connector.ConnectAsync(config.Profiles[0], IPAddress.Loopback, CancellationToken.None));

        Assert.Equal(1, storeReader.FindCount);
    }

    [Fact]
    public async Task CertificateExpiryMonitor_SetEnabledFalse_CleanlyCancelsAndAwaitsLoopBeforeDispose()
    {
        var clock = new SystemClock();
        var policyStore = new PolicyEngine();
        var inventory = new WindowsCertificateInventory(new CountingCertStoreReader([]), clock);
        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        var eventLog = new WindowsEventLogSink(WindowsEventLogSink.DefaultEventSource, isPortable: true);

        await using var monitor = new CertificateExpiryMonitor(
            policyStore,
            inventory,
            logStore,
            eventLog,
            clock,
            checkInterval: TimeSpan.FromMilliseconds(20));

        monitor.SetEnabled(true);
        await Task.Delay(30);
        monitor.SetEnabled(false);
        monitor.SetEnabled(true);
        await monitor.SetEnabledAsync(false);
    }

    private sealed class CountingCertStoreReader(IReadOnlyList<X509Certificate2> certs) : ICertificateStoreReader
    {
        private int _findCount;
        public int FindCount => Volatile.Read(ref _findCount);

        public IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation) =>
            certs.Select(static c => X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null)).ToArray();

        public X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256)
        {
            Interlocked.Increment(ref _findCount);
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

    private sealed class FakeNetworkChangeSource : SqlTunnel.Transport.Health.INetworkChangeSource
    {
        public event EventHandler? NetworkChanged;

        public void Raise() => NetworkChanged?.Invoke(this, EventArgs.Empty);

        public void Dispose()
        {
        }
    }

    private static ClientPaths CreatePortablePaths(string instanceId, string dataRoot, string? explicitConfigPath)
    {
        string? ownerSid = OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent().User?.Value
            : null;

        return new ClientPaths
        {
            InstanceId = instanceId,
            DataRoot = dataRoot,
            LogsDirectory = Path.Combine(dataRoot, "logs"),
            AuditDirectory = Path.Combine(dataRoot, "audit"),
            ExplicitConfigPath = explicitConfigPath,
            IsPortable = true,
            PortableOwnerSid = ownerSid
        };
    }

    private static ClientConfig CreateClientConfig(
        string instanceId,
        int mgmtPort,
        int sqlLocalPort,
        bool localTrustAccepted,
        bool ipv6Enabled = false,
        bool bindIpv6Loopback = false,
        TransportKind transport = TransportKind.TcpTls,
        bool webSocketEnabled = false)
    {
        return new ClientConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = instanceId,
            Management = new ManagementConfig(true, "127.0.0.1", mgmtPort, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = new FeaturesConfig(
                WebSocket: webSocketEnabled,
                Ipv6: ipv6Enabled),
            LocalTrustAccepted = localTrustAccepted,
            Profiles =
            [
                new ProfileConfig(
                    "cloud-vm",
                    "Cloud VM",
                    "gateway.internal.example",
                    7443,
                    transport,
                    "gateway.internal.example",
                    new CertificateRef(CertificateStoreLocation.CurrentUser, new string('C', 64)),
                    new TrustConfig([new string('A', 64)], RevocationModeSetting.Online),
                    transport == TransportKind.WebSocket ? "/tunnel/v1" : null)
            ],
            Mappings =
            [
                new MappingConfig(
                    "sql-a",
                    "SQL Server A",
                    RouteEnvironment.Dev,
                    "cloud-vm",
                    "sql-a",
                    bindIpv6Loopback ? "::1" : "127.0.0.1",
                    sqlLocalPort,
                    Enabled: true,
                    SqlExpectedServerName: "sql-a.internal.example")
            ]
        };
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task AssertTcpConnectRefusedAsync(IPAddress address, int port)
    {
        using var client = new TcpClient(address.AddressFamily);
        await Assert.ThrowsAnyAsync<SocketException>(() => client.ConnectAsync(address, port));
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, TimeSpan timeout)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (await condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        Assert.Fail($"Condition was not satisfied within {timeout}.");
    }

    private static string CreateTempDir()
    {
        string path = Path.Combine(Path.GetTempPath(), $"sqltunnel-win-client-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }
}
