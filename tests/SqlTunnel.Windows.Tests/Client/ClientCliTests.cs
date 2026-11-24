namespace SqlTunnel.Windows.Tests.Client;

using SqlTunnel.Client;
using SqlTunnel.Client.Cli;
using SqlTunnel.Core.Errors;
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
