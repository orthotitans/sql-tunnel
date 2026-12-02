namespace SqlTunnel.Windows.Tests.Gateway;

using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Gateway.Cli;
using SqlTunnel.Gateway.Hosting;
using SqlTunnel.Gateway.Install;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Pipe;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class GatewayCliRunnerTests : IDisposable
{
    private readonly string _tempRoot;

    public GatewayCliRunnerTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"sqltunnel-gw-cli-tests-{Guid.NewGuid():N}");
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
    public async Task VersionAndHelp_ReturnSuccess()
    {
        var runner = new GatewayCliRunner();

        using var out1 = new StringWriter();
        using var err1 = new StringWriter();
        CliExitCode vExit = await runner.ExecuteAsync(
            new GatewayCliOptions { Command = GatewayCommandKind.Version },
            out1,
            err1,
            TextReader.Null,
            CancellationToken.None);

        Assert.Equal(CliExitCode.Success, vExit);
        Assert.Contains("SqlTunnel.Gateway", out1.ToString(), StringComparison.Ordinal);

        using var out2 = new StringWriter();
        using var err2 = new StringWriter();
        CliExitCode hExit = await runner.ExecuteAsync(
            new GatewayCliOptions { Command = GatewayCommandKind.Help },
            out2,
            err2,
            TextReader.Null,
            CancellationToken.None);

        Assert.Equal(CliExitCode.Success, hExit);
        Assert.Contains("--validate-config", out2.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ValidateConfig_ExampleGatewayJson_ReturnsSuccess()
    {
        string examplePath = Path.Combine(FindRepoRoot(), "config", "gateway.example.json");
        var runner = new GatewayCliRunner();

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliExitCode exit = await runner.ExecuteAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.ValidateConfig,
                ConfigPath = examplePath
            },
            stdout,
            stderr,
            TextReader.Null,
            CancellationToken.None);

        Assert.Equal(CliExitCode.Success, exit);
        Assert.Contains("is valid", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(string.IsNullOrEmpty(stderr.ToString()));
    }

    [Fact]
    public async Task ValidateConfig_InvalidOrMissingConfigs_ReturnUsageOrValidationWithoutMutating()
    {
        string validExample = await File.ReadAllTextAsync(Path.Combine(FindRepoRoot(), "config", "gateway.example.json"));
        var runner = new GatewayCliRunner();

        // 1. Missing file
        string missingPath = Path.Combine(_tempRoot, "missing.json");
        CliExitCode missingExit = await RunValidateAsync(runner, missingPath);
        Assert.Equal(CliExitCode.UsageOrValidation, missingExit);
        Assert.False(File.Exists(missingPath));

        // 2. Malformed JSON
        string malformedPath = Path.Combine(_tempRoot, "malformed.json");
        await File.WriteAllTextAsync(malformedPath, "{ invalid json");
        CliExitCode malformedExit = await RunValidateAsync(runner, malformedPath);
        Assert.Equal(CliExitCode.UsageOrValidation, malformedExit);

        // 3. Wildcard bind address
        JsonObject wildcardObj = JsonNode.Parse(validExample)!.AsObject();
        wildcardObj["listener"]!.AsObject()["bindAddress"] = "0.0.0.0";
        string wildcardPath = Path.Combine(_tempRoot, "wildcard.json");
        string wildcardContent = wildcardObj.ToJsonString();
        await File.WriteAllTextAsync(wildcardPath, wildcardContent);
        CliExitCode wildcardExit = await RunValidateAsync(runner, wildcardPath);
        Assert.Equal(CliExitCode.UsageOrValidation, wildcardExit);
        Assert.Equal(wildcardContent, await File.ReadAllTextAsync(wildcardPath));

        // 4. Unauthorized P2 flag
        JsonObject p2Obj = JsonNode.Parse(validExample)!.AsObject();
        p2Obj["features"]!.AsObject()["secondaryGateway"] = true;
        string p2Path = Path.Combine(_tempRoot, "p2.json");
        await File.WriteAllTextAsync(p2Path, p2Obj.ToJsonString());
        CliExitCode p2Exit = await RunValidateAsync(runner, p2Path);
        Assert.Equal(CliExitCode.UsageOrValidation, p2Exit);

        // 5. Client config passed to Gateway
        string clientExamplePath = Path.Combine(FindRepoRoot(), "config", "client.example.json");
        CliExitCode wrongRoleExit = await RunValidateAsync(runner, clientExamplePath);
        Assert.Equal(CliExitCode.UsageOrValidation, wrongRoleExit);
    }

    [Fact]
    public async Task Status_WhenPipeUnreachable_ReturnsServiceStoppedOrDegraded()
    {
        string instanceId = $"stopped-{Guid.NewGuid():N}"[..24];
        var runner = new GatewayCliRunner();

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliExitCode exit = await runner.ExecuteAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Status,
                InstanceId = instanceId
            },
            stdout,
            stderr,
            TextReader.Null,
            CancellationToken.None);

        Assert.Equal(CliExitCode.ServiceStoppedOrDegraded, exit);
        Assert.Contains("stopped", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void InstallAndUninstall_NonElevated_FailWithAccessDeniedAndNoPartialChanges()
    {
        var fakeScm = new FakeScmRunner();
        var installer = new WindowsServiceInstaller(
            new FakePrivilegeChecker(isAdmin: false),
            fakeScm,
            new ConfigValidator(),
            () => true,
            () => 19045,
            () => Architecture.X64,
            (_, _) => { });

        string dataRoot = Path.Combine(_tempRoot, "nonadmin-data");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        CliExitCode installExit = installer.Install(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Install,
                DataRoot = dataRoot,
                ConfigPath = Path.Combine(FindRepoRoot(), "config", "gateway.example.json")
            },
            @"C:\Program Files\SqlTunnel\Gateway\SqlTunnel.Gateway.exe",
            stdout,
            stderr);

        Assert.Equal(CliExitCode.AccessDenied, installExit);
        Assert.False(Directory.Exists(dataRoot));
        Assert.Empty(fakeScm.Calls);

        CliExitCode uninstallExit = installer.Uninstall(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Uninstall,
                DataRoot = dataRoot,
                Purge = true,
                Force = true
            },
            stdout,
            stderr,
            TextReader.Null);

        Assert.Equal(CliExitCode.AccessDenied, uninstallExit);
        Assert.Empty(fakeScm.Calls);
    }

    [Fact]
    public void InstallAndUninstall_Elevated_AreIdempotentAndRespectPurge()
    {
        var fakeScm = new FakeScmRunner();
        var installer = new WindowsServiceInstaller(
            new FakePrivilegeChecker(isAdmin: true),
            fakeScm,
            new ConfigValidator(),
            () => true,
            () => 19045,
            () => Architecture.X64,
            (_, _) => { });

        string dataRoot = Path.Combine(_tempRoot, "elevated-data");
        string exampleConfig = Path.Combine(FindRepoRoot(), "config", "gateway.example.json");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        // First install -> sc create
        CliExitCode install1 = installer.Install(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Install,
                InstanceId = "lab01",
                DataRoot = dataRoot,
                ConfigPath = exampleConfig
            },
            @"C:\Program Files\SqlTunnel\Gateway\SqlTunnel.Gateway.exe",
            stdout,
            stderr);

        Assert.Equal(CliExitCode.Success, install1);
        Assert.True(File.Exists(Path.Combine(dataRoot, "settings.json")));
        Assert.Contains(fakeScm.Calls, c => c.Length >= 2 && c[0] == "create" && c[1] == "SqlTunnelGateway-lab01");

        // Reinstall -> idempotent sc config, no duplicate create
        fakeScm.Calls.Clear();
        CliExitCode install2 = installer.Install(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Install,
                InstanceId = "lab01",
                DataRoot = dataRoot,
                ConfigPath = exampleConfig
            },
            @"C:\Program Files\SqlTunnel\Gateway\SqlTunnel.Gateway.exe",
            stdout,
            stderr);

        Assert.Equal(CliExitCode.Success, install2);
        Assert.DoesNotContain(fakeScm.Calls, c => c.Length >= 1 && c[0] == "create");
        Assert.Contains(fakeScm.Calls, c => c.Length >= 2 && c[0] == "config" && c[1] == "SqlTunnelGateway-lab01");

        // Uninstall without purge -> preserves dataRoot
        CliExitCode uninstallKeep = installer.Uninstall(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Uninstall,
                InstanceId = "lab01",
                DataRoot = dataRoot,
                Purge = false
            },
            stdout,
            stderr,
            TextReader.Null);

        Assert.Equal(CliExitCode.Success, uninstallKeep);
        Assert.True(Directory.Exists(dataRoot));

        // Reinstall and uninstall with purge -> removes dataRoot
        Assert.Equal(CliExitCode.Success, installer.Install(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Install,
                InstanceId = "lab01",
                DataRoot = dataRoot,
                ConfigPath = exampleConfig
            },
            @"C:\Program Files\SqlTunnel\Gateway\SqlTunnel.Gateway.exe",
            stdout,
            stderr));

        CliExitCode uninstallPurge = installer.Uninstall(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Uninstall,
                InstanceId = "lab01",
                DataRoot = dataRoot,
                Purge = true,
                Force = true
            },
            stdout,
            stderr,
            TextReader.Null);

        Assert.Equal(CliExitCode.Success, uninstallPurge);
        Assert.False(Directory.Exists(dataRoot));
    }

    [Fact]
    public async Task AdminCommands_OverRealNamedPipe_ExecuteAllOperationsEndToEnd()
    {
        string instanceId = $"cli-pipe-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "pipe-data");
        Directory.CreateDirectory(dataRoot);
        string currentSid = WindowsIdentity.GetCurrent().User!.Value;

        var features = new FeaturesConfig(
            Drain: true,
            SupportBundle: true,
            AuditExport: true);

        var config = CreateTestGatewayConfig(instanceId, currentSid, features);
        byte[] initialBytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(dataRoot, AtomicFileConfigStore.ActiveConfigFileName), initialBytes);

        var clock = new FakeClock();
        var validator = new ConfigValidator();
        var validationContext = new ConfigValidationContext(GatewayCapabilities.Supported);
        var auditSink = new JsonlAuditSink(Path.Combine(dataRoot, "audit"), clock: clock);
        var store = new AtomicFileConfigStore(dataRoot, validator, clock: clock, auditSink: auditSink, expectedRole: TunnelRole.Gateway, validationContext: validationContext);
        var coordinator = new GatewayConfigStoreCoordinator(store);
        await coordinator.LoadInitialAsync(CancellationToken.None);

        var routeRegistry = new RouteRegistry(clock);
        var sessionRegistry = new SessionRegistry(clock: clock, routeRegistry: routeRegistry);
        var policyEngine = new PolicyEngine(sessionRegistry, routeRegistry, clock: clock);
        policyEngine.Publish(config, 1);
        coordinator.AttachCommitHandler((nextGw, _) =>
        {
            policyEngine.Publish(nextGw, policyEngine.CurrentGeneration + 1);
            return Task.CompletedTask;
        });

        var logStore = new StructuredLogEventStore(
            new StructuredLogEventStoreOptions { LogDirectory = Path.Combine(dataRoot, "logs") },
            clock,
            routeRegistry: routeRegistry);

        for (int i = 0; i < 205; i++)
        {
            logStore.Record(new LogEventRecord(
                clock.UtcNow.AddSeconds(i),
                $"EVT-{i:D3}",
                LogSeverity.Info,
                $"Diagnostic log entry {i}",
                "sql-a",
                Guid.NewGuid(),
                null));
        }

        Guid sessionId = Guid.NewGuid();
        Assert.True(sessionRegistry.TryReserveSession(sessionId, Guid.NewGuid(), "sql-a", "workstation-01", new string('C', 64), 1, null, out ISessionLease? lease));
        lease!.TransitionToForwarding();

        var certInventory = new WindowsCertificateInventory();
        var diagProbe = new StubDiagnosticProbe(clock);
        var lifecycle = new StubLifecycleController(clock, coordinator, sessionRegistry, auditSink, logStore);
        var csrf = new StubCsrfIssuer();

        var dispatcher = new ManagementCommandDispatcher(
            clock,
            coordinator,
            validator,
            policyEngine,
            routeRegistry,
            sessionRegistry,
            certInventory,
            logStore,
            auditSink,
            diagProbe,
            lifecycle,
            csrf,
            validationContext);

        var pipeServer = new NamedPipeManagementServer(
            NamedPipeServerOptions.FromConfig(config, portableMode: false),
            new WindowsSidRoleResolver(WindowsRoleResolverOptions.FromConfig(config.Management, portableMode: false)),
            new PipeBinaryExportDispatcher(dispatcher));

        await pipeServer.StartAsync(CancellationToken.None);
        try
        {
            var runner = new GatewayCliRunner(
                validator,
                new AdminPipeCliHandler(id => new NamedPipeManagementClientAdapter(new NamedPipeManagementClient(TunnelRole.Gateway, id))));

            // --status
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["--status", "--instance", instanceId]));

            // admin status
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "status", "--instance", instanceId]));

            // admin config get
            (CliExitCode getCode, string getOut, _) = await RunCliWithOutputAsync(runner, ["admin", "config", "get", "--instance", instanceId]);
            Assert.Equal(CliExitCode.Success, getCode);
            Assert.Contains("sql-a", getOut, StringComparison.Ordinal);

            // admin config validate
            string candidatePath = Path.Combine(_tempRoot, "candidate.json");
            GatewayConfig updated = config with
            {
                Routes = [.. config.Routes.Select(r => r.Id == "sql-a" ? r with { Label = "SQL Server A Updated" } : r)]
            };
            await File.WriteAllBytesAsync(candidatePath, JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(updated, TunnelJsonOptions.Indented));
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "config", "validate", candidatePath, "--instance", instanceId]));

            // admin config set
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "config", "set", candidatePath, "--instance", instanceId]));
            Assert.Equal(2, coordinator.CurrentRevision);

            // admin routes list / test / drain
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "routes", "list", "--instance", instanceId]));
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "routes", "test", "sql-a", "--instance", instanceId]));
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "routes", "drain", "sql-a", "--seconds", "30", "--instance", instanceId]));

            // admin sessions list / terminate
            (CliExitCode sessListCode, string sessListOut, _) = await RunCliWithOutputAsync(runner, ["admin", "sessions", "list", "--instance", instanceId]);
            Assert.Equal(CliExitCode.Success, sessListCode);
            Assert.Contains(sessionId.ToString("D"), sessListOut, StringComparison.OrdinalIgnoreCase);

            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "sessions", "terminate", sessionId.ToString("D"), "--instance", instanceId]));

            // admin certs list
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "certs", "list", "--instance", instanceId]));

            // admin logs list & logs export (verifies multi-page cursor pagination!)
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "logs", "list", "--limit", "10", "--instance", instanceId]));
            string exportDir = Path.Combine(_tempRoot, "logs-export");
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "logs", "export", exportDir, "--instance", instanceId]));
            string[] exportedFiles = Directory.GetFiles(exportDir, "*.jsonl");
            Assert.Single(exportedFiles);
            string[] lines = await File.ReadAllLinesAsync(exportedFiles[0]);
            Assert.Equal(205, lines.Length);

            // admin support export <zip>
            string supportZip = Path.Combine(_tempRoot, "exports", "support.zip");
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "support", "export", supportZip, "--instance", instanceId]));
            Assert.True(File.Exists(supportZip));
            using (ZipArchive zip = ZipFile.OpenRead(supportZip))
            {
                Assert.NotEmpty(zip.Entries);
            }

            // admin audit export <zip>
            string auditZip = Path.Combine(_tempRoot, "exports", "audit.zip");
            Assert.Equal(CliExitCode.Success, await RunCliAsync(runner, ["admin", "audit", "export", auditZip, "--instance", instanceId]));
            Assert.True(File.Exists(auditZip));
            using (ZipArchive zip = ZipFile.OpenRead(auditZip))
            {
                Assert.Contains(zip.Entries, e => e.Name == "manifest.json");
            }
        }
        finally
        {
            await lease.DisposeAsync();
            await pipeServer.DisposeAsync();
            store.Dispose();
            logStore.Dispose();
            auditSink.Dispose();
        }
    }

    [Fact]
    public async Task Status_ResolvesInstanceIdFromDataRootConfigJson_AndAdminStatusReturns4WhenDegraded()
    {
        string instanceId = $"dr-inst-{Guid.NewGuid():N}"[..24];
        string dataRoot = Path.Combine(_tempRoot, "data-root-resolve");
        Directory.CreateDirectory(dataRoot);
        string currentSid = WindowsIdentity.GetCurrent().User!.Value;
        GatewayConfig config = CreateTestGatewayConfig(instanceId, currentSid, FeaturesConfig.DefaultP0);
        await File.WriteAllBytesAsync(
            Path.Combine(dataRoot, AtomicFileConfigStore.ActiveConfigFileName),
            JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(config, TunnelJsonOptions.Indented));

        string? capturedInstanceId = null;
        var adminHandler = new AdminPipeCliHandler(id =>
        {
            capturedInstanceId = id;
            return new StubDegradedStatusPipeClient(id);
        });
        var runner = new GatewayCliRunner(adminHandler: adminHandler);

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliExitCode exit = await runner.ExecuteAsync(
            new GatewayCliOptions
            {
                Command = GatewayCommandKind.Admin,
                AdminSubcommand = AdminSubcommandKind.Status,
                DataRoot = dataRoot
            },
            stdout,
            stderr,
            TextReader.Null,
            CancellationToken.None);

        Assert.Equal(instanceId, capturedInstanceId);
        Assert.Equal(CliExitCode.ServiceStoppedOrDegraded, exit);
    }

    [Fact]
    public async Task GatewayCapabilities_AndDiServiceRegistration_EnableOfflineUpgradeAndSingleDispatcher()
    {
        Assert.True(GatewayCapabilities.Supported.OfflineUpgrade);

        string dataRoot = Path.Combine(_tempRoot, "di-single-dispatcher");
        Directory.CreateDirectory(dataRoot);
        var hostOptions = new GatewayHostOptions
        {
            Paths = GatewayPaths.Resolve(configPath: null, dataRoot: dataRoot, consoleMode: true),
            AllowLoopbackGatewayBind = true
        };

        var services = new ServiceCollection();
        services.AddSqlTunnelGateway(hostOptions);
        await using ServiceProvider provider = services.BuildServiceProvider();

        GatewayLifecycleController controller = provider.GetRequiredService<GatewayLifecycleController>();
        IServiceLifecycleController lifecycle = provider.GetRequiredService<IServiceLifecycleController>();
        IManagementCommandDispatcher dispatcher1 = provider.GetRequiredService<IManagementCommandDispatcher>();
        IManagementCommandDispatcher dispatcher2 = provider.GetRequiredService<IManagementCommandDispatcher>();
        Lazy<IManagementCommandDispatcher> lazyDispatcher = provider.GetRequiredService<Lazy<IManagementCommandDispatcher>>();

        Assert.Same(controller, lifecycle);
        Assert.Same(dispatcher1, dispatcher2);
        Assert.Same(dispatcher1, lazyDispatcher.Value);
    }

    private sealed class StubDegradedStatusPipeClient(string instanceId) : IGatewayPipeClient
    {
        public string PipeName => $"SqlTunnel-Gateway-{instanceId}";

        public Task<NamedPipeResponseDto> SendAsync(
            NamedPipeRequestDto request,
            TimeSpan? timeoutOverride = null,
            CancellationToken cancellationToken = default)
        {
            StatusDto dto = new(
                TunnelRole.Gateway,
                "2.0.0",
                instanceId,
                1,
                ServiceState.Degraded,
                ReadinessState.Degraded,
                false,
                true,
                true,
                DateTimeOffset.UtcNow,
                DateTimeOffset.UtcNow,
                0,
                0,
                0,
                0,
                FeaturesConfig.DefaultP0,
                true);
            JsonElement body = JsonSerializer.SerializeToElement(dto, TunnelJsonOptions.Default);
            return Task.FromResult(new NamedPipeResponseDto(200, body, null, Guid.NewGuid()));
        }
    }

    private static async Task<CliExitCode> RunValidateAsync(GatewayCliRunner runner, string configPath)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        return await runner.ExecuteAsync(
            new GatewayCliOptions { Command = GatewayCommandKind.ValidateConfig, ConfigPath = configPath },
            stdout,
            stderr,
            TextReader.Null,
            CancellationToken.None);
    }

    private static async Task<CliExitCode> RunCliAsync(GatewayCliRunner runner, string[] args)
    {
        (CliExitCode code, _, _) = await RunCliWithOutputAsync(runner, args);
        return code;
    }

    private static async Task<(CliExitCode Code, string Stdout, string Stderr)> RunCliWithOutputAsync(GatewayCliRunner runner, string[] args)
    {
        GatewayCliParseResult parsed = GatewayCliParser.Parse(args);
        Assert.True(parsed.IsSuccess, parsed.ErrorMessage);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliExitCode code = await runner.ExecuteAsync(parsed.Options!, stdout, stderr, TextReader.Null, CancellationToken.None);
        return (code, stdout.ToString(), stderr.ToString());
    }

    private static GatewayConfig CreateTestGatewayConfig(string instanceId, string adminSid, FeaturesConfig features) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = instanceId,
            Management = new ManagementConfig(false, "127.0.0.1", 8787, adminSid, adminSid),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig(
                "10.20.0.10",
                17443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.LocalMachine, new string('B', 64)),
                new TrustConfig([new string('A', 64)], RevocationModeSetting.Online)),
            Routes =
            [
                new RouteConfig("sql-a", "SQL Server A", RouteEnvironment.Dev, "10.20.1.10", 1433, ["10.20.1.0/24"], true, false)
            ],
            Identities =
            [
                new IdentityConfig("workstation-01", true, [new string('C', 64)], ["sql-a"])
            ],
            ProbeIntervalSeconds = 60
        };

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir, "SqlTunnel.sln")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new DirectoryNotFoundException("Could not locate SqlTunnel.sln.");
    }

    private sealed class FakePrivilegeChecker(bool isAdmin) : IPrivilegeChecker
    {
        public bool IsAdministrator() => isAdmin;
    }

    private sealed class FakeScmRunner : IScmCommandRunner
    {
        private readonly HashSet<string> _services = new(StringComparer.OrdinalIgnoreCase);

        public List<string[]> Calls { get; } = [];

        public ScmCommandResult RunSc(params string[] args)
        {
            Calls.Add(args);
            if (args.Length >= 2)
            {
                if (args[0] == "create")
                {
                    _services.Add(args[1]);
                }
                else if (args[0] == "delete")
                {
                    _services.Remove(args[1]);
                }
            }

            return new ScmCommandResult(0, "SUCCESS");
        }

        public bool ServiceExists(string serviceName) => _services.Contains(serviceName);

        public bool TryStopAndWait(string serviceName, TimeSpan timeout) => true;
    }

    private sealed class StubDiagnosticProbe(IClock clock) : IDiagnosticProbe
    {
        public Task<DiagnosticResult> ProbeRouteAsync(string routeId, Guid correlationId, CancellationToken cancellationToken)
        {
            DiagnosticStageResult[] stages =
            [
                new(DiagnosticStageId.LocalListener, DiagnosticStageState.Passed, 1, null, "OK"),
                new(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Unknown, 0, null, "Client hop"),
                new(DiagnosticStageId.Tls, DiagnosticStageState.Unknown, 0, null, "Client hop"),
                new(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, 1, null, "OK"),
                new(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, 1, null, "OK"),
                new(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Passed, 1, null, "OK"),
                new(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "Skipped")
            ];
            return Task.FromResult(new DiagnosticResult(correlationId, routeId, clock.UtcNow, stages));
        }
    }

    private sealed class StubLifecycleController(
        IClock clock,
        IConfigStore store,
        ISessionRegistry sessions,
        IAuditSink audit,
        ILogEventStore logs) : IServiceLifecycleController
    {
        public ServiceState State => ServiceState.Running;
        public ReadinessState Readiness => ReadinessState.Ready;
        public DateTimeOffset StartedAtUtc { get; } = clock.UtcNow;
        public bool IsDataPlaneActive => true;
        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public StatusSnapshot GetStatus() => new(
            TunnelRole.Gateway,
            "2.0.0",
            store.Current!.InstanceId,
            store.CurrentRevision,
            ServiceState.Running,
            ReadinessState.Ready,
            true,
            audit.IsHealthy,
            logs.IsHealthy,
            StartedAtUtc,
            clock.UtcNow,
            sessions.ActiveCount,
            sessions.PendingCount,
            sessions.TotalBytesUp,
            sessions.TotalBytesDown,
            store.Current.Features,
            audit.IsHealthy);
    }

    private sealed class StubCsrfIssuer : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => "stub-csrf-token";
        public bool ValidateToken(AuthIdentity caller, string? token) => true;
    }
}
