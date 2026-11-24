namespace SqlTunnel.Windows.Tests.Lifecycle;

using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using SqlTunnel.Core.Configuration.Models;

internal sealed record ProcessExecutionResult(
    int ExitCode,
    string StandardOutput,
    string StandardError)
{
    public string CombinedOutput => string.IsNullOrWhiteSpace(StandardError)
        ? StandardOutput
        : string.IsNullOrWhiteSpace(StandardOutput)
            ? StandardError
            : $"{StandardOutput}{Environment.NewLine}{StandardError}";
}

internal static class LifecycleTestFixture
{
    public static bool IsCurrentProcessElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string CreateTempDirectory(string area)
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "SqlTunnel.Windows.Tests",
            area,
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    public static void TryDeleteDirectory(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        try
        {
            Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public static string FindRepoRoot()
    {
        DirectoryInfo? current = new(AppContext.BaseDirectory);
        while (current is not null)
        {
            string slnPath = Path.Combine(current.FullName, "SqlTunnel.sln");
            string scriptsPath = Path.Combine(current.FullName, "scripts");
            if (File.Exists(slnPath) && Directory.Exists(scriptsPath))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException(
            $"Could not locate repository root containing SqlTunnel.sln and scripts/ starting from '{AppContext.BaseDirectory}'.");
    }

    public static Task<ProcessExecutionResult> RunPwshFileAsync(
        string scriptPath,
        IReadOnlyList<string> arguments,
        string? workingDirectory = null,
        CancellationToken cancellationToken = default)
    {
        var args = new List<string>(arguments.Count + 5)
        {
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            scriptPath
        };
        args.AddRange(arguments);

        return RunProcessAsync("pwsh", args, workingDirectory ?? FindRepoRoot(), cancellationToken);
    }

    public static Task<ProcessExecutionResult> RunPwshCommandAsync(
        string command,
        string? workingDirectory = null,
        CancellationToken cancellationToken = default)
    {
        var args = new[]
        {
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            command
        };

        return RunProcessAsync("pwsh", args, workingDirectory ?? FindRepoRoot(), cancellationToken);
    }

    public static async Task<ProcessExecutionResult> RunProcessAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        CancellationToken cancellationToken = default)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                WorkingDirectory = workingDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };

        foreach (string arg in arguments)
        {
            process.StartInfo.ArgumentList.Add(arg);
        }

        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start process '{fileName}'.");
        }

        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(45));

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }

            throw new TimeoutException($"Process '{fileName}' timed out after 45 seconds.");
        }

        string stdout = await stdoutTask;
        string stderr = await stderrTask;
        return new ProcessExecutionResult(process.ExitCode, stdout, stderr);
    }

    public static ClientConfig CreatePortableClientConfig(long revision = 1) =>
        new()
        {
            SchemaVersion = 1,
            Revision = revision,
            InstanceId = "portable-01",
            Management = new ManagementConfig(true, "127.0.0.1", 8788, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            LocalTrustAccepted = true,
            Profiles =
            [
                new ProfileConfig(
                    "cloud-vm",
                    "Cloud VM",
                    "gateway.internal.example",
                    7443,
                    TransportKind.TcpTls,
                    "gateway.internal.example",
                    new CertificateRef(CertificateStoreLocation.CurrentUser, new string('C', 64)),
                    new TrustConfig([new string('A', 64)], RevocationModeSetting.Online))
            ],
            Mappings =
            [
                new MappingConfig(
                    "sql-a",
                    "SQL Server A",
                    RouteEnvironment.Dev,
                    "cloud-vm",
                    "sql-a",
                    "127.0.0.1",
                    14331,
                    true,
                    "sql-a.internal.example")
            ]
        };
}
