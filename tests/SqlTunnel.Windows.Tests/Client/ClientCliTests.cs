namespace SqlTunnel.Windows.Tests.Client;

using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Client;
using SqlTunnel.Client.Cli;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;
using SqlTunnel.Management.Pipe;
using Xunit;

public sealed class ClientCliTests
{
    [Fact]
    public async Task VersionAndHelp_ReturnExitZero()
    {
        using var stdout1 = new StringWriter();
        using var stderr1 = new StringWriter();
        int versionCode = await Program.RunCliAsync(["--version"], stdout1, stderr1, TextReader.Null);
        Assert.Equal((int)CliExitCode.Success, versionCode);
        Assert.Contains("SqlTunnel.Client", stdout1.ToString(), StringComparison.Ordinal);

        using var stdout2 = new StringWriter();
        using var stderr2 = new StringWriter();
        int helpCode = await Program.RunCliAsync(["--help"], stdout2, stderr2, TextReader.Null);
        Assert.Equal((int)CliExitCode.Success, helpCode);
        Assert.Contains("--portable", stdout2.ToString(), StringComparison.Ordinal);
        Assert.Contains("admin logs export", stdout2.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--unknown-flag")]
    [InlineData("--config")]
    [InlineData("--purge")]
    [InlineData("admin")]
    public async Task InvalidCliUsage_ReturnsUsageOrValidationExitCode(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(args, stdout, stderr, TextReader.Null);

        Assert.Equal((int)CliExitCode.UsageOrValidation, code);
        Assert.False(string.IsNullOrWhiteSpace(stderr.ToString()));
    }

    [Fact]
    public async Task ValidateConfig_ClientExampleJson_ReturnsSuccess()
    {
        string examplePath = Path.Combine(FindRepoRoot(), "config", "client.example.json");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(["--validate-config", "--config", examplePath], stdout, stderr, TextReader.Null);

        Assert.Equal((int)CliExitCode.Success, code);
        Assert.Contains("is valid", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateConfig_InvalidJson_ReturnsUsageOrValidationWithoutMutating()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"sqltunnel-cli-val-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string badConfigPath = Path.Combine(tempDir, "bad-client.json");
            const string badContent = """{"schemaVersion": 1, "role": "client", "unexpected": true}""";
            await File.WriteAllTextAsync(badConfigPath, badContent);

            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            int code = await Program.RunCliAsync(
                ["--validate-config", "--config", badConfigPath, "--data-root", tempDir],
                stdout,
                stderr,
                TextReader.Null);

            Assert.Equal((int)CliExitCode.UsageOrValidation, code);
            Assert.Equal(badContent, await File.ReadAllTextAsync(badConfigPath));
            Assert.False(File.Exists(Path.Combine(tempDir, "config.json")));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Status_WhenServiceStopped_ReturnsServiceStoppedOrDegraded()
    {
        string instanceId = $"stopped-{Guid.NewGuid():N}"[..24];
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(
            ["--status", "--portable", "--instance", instanceId],
            stdout,
            stderr,
            TextReader.Null);

        Assert.Equal((int)CliExitCode.ServiceStoppedOrDegraded, code);
        Assert.Contains("stopped", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminRoutesList_WhenPipeUnreachable_ReturnsConnectivityFailure()
    {
        string instanceId = $"missing-{Guid.NewGuid():N}"[..24];
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(
            ["--portable", "--instance", instanceId, "admin", "routes", "list"],
            stdout,
            stderr,
            TextReader.Null);

        Assert.Equal((int)CliExitCode.ConnectivityFailure, code);
    }

    [Fact]
    public async Task InstallWithPortableFlag_ReturnsUsageOrValidation()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(["--install", "--portable"], stdout, stderr, TextReader.Null);

        Assert.Equal((int)CliExitCode.UsageOrValidation, code);
    }

    [Theory]
    [InlineData(ErrorCode.InvalidConfig, CliExitCode.UsageOrValidation)]
    [InlineData(ErrorCode.AccessDenied, CliExitCode.AccessDenied)]
    [InlineData(ErrorCode.Conflict, CliExitCode.Conflict)]
    [InlineData(ErrorCode.RevisionMismatch, CliExitCode.Conflict)]
    [InlineData(ErrorCode.FeatureDisabled, CliExitCode.Conflict)]
    [InlineData(ErrorCode.RateLimited, CliExitCode.ConnectivityFailure)]
    [InlineData(ErrorCode.GatewayUnreachable, CliExitCode.ConnectivityFailure)]
    [InlineData(ErrorCode.TlsValidationFailed, CliExitCode.ConnectivityFailure)]
    [InlineData(ErrorCode.InternalError, CliExitCode.InternalFailure)]
    public void MapErrorCodeToExitCode_MapsErrorCatalogCodes(ErrorCode errorCode, CliExitCode expectedExitCode)
    {
        Assert.Equal(expectedExitCode, ClientAdminCommands.MapErrorCodeToExitCode(errorCode));
    }

    [Fact]
    public async Task InteractiveRunWithoutConsoleOrPortable_ReturnsUsageOrValidation()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await Program.RunCliAsync(
            [],
            stdout,
            stderr,
            TextReader.Null,
            isUserInteractiveOverride: true);

        Assert.Equal((int)CliExitCode.UsageOrValidation, code);
        Assert.Contains("--console", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminExport_PipeFirstWhenUnderLimit_AndHttpFallbackOnlyWhenArchiveExceedsPipeLimit()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string tempRoot = Path.Combine(Path.GetTempPath(), $"sqltunnel-cli-export-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string instanceId = $"cli-exp-{Guid.NewGuid():N}"[..24];
            int mgmtPort = GetFreeLoopbackPort();
            string currentSid = WindowsIdentity.GetCurrent().User!.Value;

            // Small ZIP fits inside 1 MiB pipe envelope; large ZIP (~900 KiB raw -> >1 MiB base64 JSON) triggers HTTP fallback.
            byte[] smallZip = CreateSingleEntryZipBytes("small.txt", "hello-pipe"u8.ToArray());
            byte[] largeRandom = new byte[900 * 1024];
            RandomNumberGenerator.Fill(largeRandom);
            byte[] largeZip = CreateSingleEntryZipBytes("large.bin", largeRandom);

            var csrfService = new CsrfTokenService(SystemClock.Instance);
            var dispatcher = new StubBinaryExportDispatcher(instanceId, currentSid, mgmtPort, csrfService)
            {
                ExportPayload = smallZip
            };

            var pipeOptions = new NamedPipeServerOptions
            {
                Role = TunnelRole.Client,
                InstanceId = instanceId,
                PortableMode = true,
                PortableOwnerSid = currentSid,
                MaxConcurrentInstances = 2
            };
            IWindowsRoleResolver roleResolver = new FixedRoleResolver(
                new AuthIdentity(currentSid, WindowsIdentity.GetCurrent().Name, ManagementRole.Admin, true));

            await using var pipeServer = new NamedPipeManagementServer(
                pipeOptions,
                roleResolver,
                new PipeBinaryExportDispatcher(dispatcher));
            await pipeServer.StartAsync(CancellationToken.None);

            // 1. Archive <= 1 MiB succeeds purely over Named Pipe even with HTTP disabled (zero HTTP host running!).
            dispatcher.ManagementEnabled = false;
            string pipeZipPath = Path.Combine(tempRoot, "pipe-audit.zip");
            using (var out1 = new StringWriter())
            using (var err1 = new StringWriter())
            {
                int exit1 = await Program.RunCliAsync(
                    ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "audit", "export", pipeZipPath],
                    out1,
                    err1,
                    TextReader.Null);
                Assert.Equal((int)CliExitCode.Success, exit1);
            }
            Assert.Equal(smallZip, await File.ReadAllBytesAsync(pipeZipPath));

            // 2. Archive > 1 MiB with management.enabled = false fails cleanly without attempting HTTP.
            dispatcher.ExportPayload = largeZip;
            string blockedZipPath = Path.Combine(tempRoot, "blocked-audit.zip");
            using (var out2 = new StringWriter())
            using (var err2 = new StringWriter())
            {
                int exit2 = await Program.RunCliAsync(
                    ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "audit", "export", blockedZipPath],
                    out2,
                    err2,
                    TextReader.Null);
                Assert.Equal((int)CliExitCode.InternalFailure, exit2);
                Assert.Contains("disabled", err2.ToString(), StringComparison.OrdinalIgnoreCase);
            }
            Assert.False(File.Exists(blockedZipPath));

            // 3. Archive > 1 MiB with management.enabled = true falls back to HTTP POST and writes the full ZIP.
            dispatcher.ManagementEnabled = true;
            var hostOptions = new ManagementHostOptions
            {
                ManagementConfig = new ManagementConfig(true, "127.0.0.1", mgmtPort, currentSid, currentSid),
                Role = TunnelRole.Client,
                InstanceId = instanceId,
                PortableMode = true,
                PortableOwnerSid = currentSid,
                ConfigureAdditionalServices = services =>
                {
                    services.AddSingleton(csrfService);
                    services.AddSingleton(roleResolver);
                    services.AddSingleton<IManagementCommandDispatcher>(dispatcher);
                }
            };

            await using WebApplication httpApp = ManagementHttpHost.Build(hostOptions);
            await httpApp.StartAsync(CancellationToken.None);
            try
            {
                string httpZipPath = Path.Combine(tempRoot, "http-fallback-audit.zip");
                using var out3 = new StringWriter();
                using var err3 = new StringWriter();
                int exit3 = await Program.RunCliAsync(
                    ["--portable", "--instance", instanceId, "--data-root", tempRoot, "admin", "audit", "export", httpZipPath],
                    out3,
                    err3,
                    TextReader.Null);
                Assert.Equal((int)CliExitCode.Success, exit3);
                Assert.Equal(largeZip, await File.ReadAllBytesAsync(httpZipPath));
            }
            finally
            {
                await httpApp.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static byte[] CreateSingleEntryZipBytes(string entryName, byte[] content)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry entry = zip.CreateEntry(entryName, CompressionLevel.NoCompression);
            using Stream s = entry.Open();
            s.Write(content, 0, content.Length);
        }

        return ms.ToArray();
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class FixedRoleResolver(AuthIdentity identity) : IWindowsRoleResolver
    {
        public RoleResolutionResult Resolve(System.Security.Claims.ClaimsPrincipal? principal) =>
            new(ResolvedManagementRole.Admin, identity);

        public RoleResolutionResult ResolveCurrentWindowsIdentity() =>
            new(ResolvedManagementRole.Admin, identity);
    }

    private sealed class StubBinaryExportDispatcher(
        string instanceId,
        string adminGroup,
        int port,
        CsrfTokenService csrfService) : IManagementCommandDispatcher
    {
        public bool ManagementEnabled { get; set; }

        public byte[] ExportPayload { get; set; } = [];

        public Task<ManagementCommandResponse> DispatchAsync(
            ManagementCommandRequest request,
            AuthIdentity caller,
            CancellationToken cancellationToken)
        {
            Guid correlationId = Guid.NewGuid();
            if (string.Equals(request.Operation, OperationIds.GetCsrf, StringComparison.Ordinal))
            {
                return Task.FromResult(new ManagementCommandResponse(
                    200,
                    new CsrfDto(csrfService.IssueToken(caller.ActorSid)),
                    null,
                    correlationId));
            }

            if (string.Equals(request.Operation, OperationIds.GetConfig, StringComparison.Ordinal))
            {
                var config = new ClientConfig
                {
                    SchemaVersion = 1,
                    Revision = 1,
                    InstanceId = instanceId,
                    Management = new ManagementConfig(ManagementEnabled, "127.0.0.1", port, adminGroup, adminGroup),
                    Limits = new LimitsConfig(),
                    Logging = new LoggingConfig(),
                    Features = new FeaturesConfig(SupportBundle: true, AuditExport: true),
                    LocalTrustAccepted = true,
                    Profiles = [],
                    Mappings = []
                };
                return Task.FromResult(new ManagementCommandResponse(200, config, null, correlationId));
            }

            if (string.Equals(request.Operation, OperationIds.ExportAudit, StringComparison.Ordinal) ||
                string.Equals(request.Operation, OperationIds.ExportSupport, StringComparison.Ordinal))
            {
                return Task.FromResult(new ManagementCommandResponse(
                    200,
                    Body: null,
                    Etag: null,
                    CorrelationId: correlationId,
                    BinaryPayload: ExportPayload,
                    ContentType: "application/zip"));
            }

            return Task.FromResult(new ManagementCommandResponse(404, null, null, correlationId));
        }
    }

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "SqlTunnel.sln")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new DirectoryNotFoundException("Unable to locate SqlTunnel.sln from test base directory.");
    }
}
