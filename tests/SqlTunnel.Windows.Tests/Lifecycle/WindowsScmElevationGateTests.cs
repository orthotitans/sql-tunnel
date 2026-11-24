namespace SqlTunnel.Windows.Tests.Lifecycle;

using System.Security.Principal;
using System.ServiceProcess;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Qualifies Windows SCM read-only checks and documents elevation-gated lifecycle operations (WIN-02, WIN-04, WIN-05, WIN-08).
/// Never spoofs elevation or fakes SCM mutation success.
/// </summary>
public sealed class WindowsScmElevationGateTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly string _tempRoot;

    public WindowsScmElevationGateTests(ITestOutputHelper output)
    {
        _output = output;
        _tempRoot = LifecycleTestFixture.CreateTempDirectory("ScmGate");
    }

    public void Dispose()
    {
        LifecycleTestFixture.TryDeleteDirectory(_tempRoot);
    }

    [Fact]
    public async Task ServiceController_AndScQuery_ReadOnlyChecksWorkCleanly()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        bool isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);

        ServiceController[] services = ServiceController.GetServices();
        Assert.NotEmpty(services);
        foreach (ServiceController svc in services)
        {
            svc.Dispose();
        }

        // Verify sc.exe query works read-only on a standard built-in service (EventLog)
        // and cleanly returns 1060 for a nonexistent SqlTunnel test service name.
        ProcessExecutionResult eventLogQuery = await LifecycleTestFixture.RunProcessAsync(
            "sc.exe",
            ["query", "EventLog"],
            Environment.SystemDirectory);

        Assert.Equal(0, eventLogQuery.ExitCode);
        Assert.Contains("SERVICE_NAME: EventLog", eventLogQuery.StandardOutput, StringComparison.OrdinalIgnoreCase);

        string missingServiceName = $"SqlTunnelMissing-{Guid.NewGuid():N}"[..24];
        ProcessExecutionResult missingQuery = await LifecycleTestFixture.RunProcessAsync(
            "sc.exe",
            ["query", missingServiceName],
            Environment.SystemDirectory);

        Assert.Equal(1060, missingQuery.ExitCode);

        _output.WriteLine(
            isAdmin
                ? "Current runner IS Administrator: elevated SCM install/start/stop/reboot qualification can execute on a dedicated CI runner."
                : "Current runner is NON-ELEVATED: admin-elevated SCM install (WIN-02), delayed-auto reboot (WIN-04), crash recovery (WIN-04), and service stop drain (WIN-05) tests are elevation-gated and NOT faked.");
    }

    [Fact]
    public async Task LifecycleScripts_WithoutDryRunWhenNonElevated_FailClosedWithAccessDeniedExitCode()
    {
        if (LifecycleTestFixture.IsCurrentProcessElevated())
        {
            _output.WriteLine("Runner is elevated; non-elevated fail-closed exit code 3 gate is skipped to avoid mutating the host.");
            return;
        }

        string repoRoot = LifecycleTestFixture.FindRepoRoot();
        string installScript = Path.Combine(repoRoot, "scripts", "install", "Install-SqlTunnel.ps1");
        string uninstallScript = Path.Combine(repoRoot, "scripts", "uninstall", "Uninstall-SqlTunnel.ps1");
        string upgradeScript = Path.Combine(repoRoot, "scripts", "upgrade", "Upgrade-SqlTunnel.ps1");
        string rollbackScript = Path.Combine(repoRoot, "scripts", "rollback", "Rollback-SqlTunnel.ps1");

        string fakeInstallRoot = Path.Combine(_tempRoot, "ProgramFiles");
        string fakeDataRoot = Path.Combine(_tempRoot, "ProgramData");
        string fakeSourceDir = Path.Combine(_tempRoot, "Source");
        Directory.CreateDirectory(fakeSourceDir);

        ProcessExecutionResult installRes = await LifecycleTestFixture.RunPwshFileAsync(
            installScript,
            [
                "-Role", "Client",
                "-SourceDir", fakeSourceDir,
                "-InstallRoot", fakeInstallRoot,
                "-DataRoot", fakeDataRoot,
                "-ConfigPath", Path.Combine(repoRoot, "config", "client.example.json")
            ],
            repoRoot);

        Assert.NotEqual(0, installRes.ExitCode);
        Assert.Contains("Administrator privileges are required", installRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(fakeInstallRoot), "Non-elevated install must fail before creating InstallRoot (WIN-02-T02).");
        Assert.False(Directory.Exists(fakeDataRoot), "Non-elevated install must fail before creating DataRoot (WIN-02-T02).");

        ProcessExecutionResult uninstallRes = await LifecycleTestFixture.RunPwshFileAsync(
            uninstallScript,
            ["-Role", "Client", "-InstallRoot", fakeInstallRoot, "-DataRoot", fakeDataRoot],
            repoRoot);

        Assert.NotEqual(0, uninstallRes.ExitCode);
        Assert.Contains("Administrator privileges are required", uninstallRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);

        ProcessExecutionResult upgradeRes = await LifecycleTestFixture.RunPwshFileAsync(
            upgradeScript,
            ["-Role", "Client", "-ReleaseDir", fakeSourceDir, "-InstallRoot", fakeInstallRoot, "-DataRoot", fakeDataRoot],
            repoRoot);

        Assert.NotEqual(0, upgradeRes.ExitCode);
        Assert.Contains("Administrator privileges are required", upgradeRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);

        ProcessExecutionResult rollbackRes = await LifecycleTestFixture.RunPwshFileAsync(
            rollbackScript,
            ["-Role", "Client", "-InstallRoot", fakeInstallRoot, "-DataRoot", fakeDataRoot],
            repoRoot);

        Assert.NotEqual(0, rollbackRes.ExitCode);
        Assert.Contains("Administrator privileges are required", rollbackRes.CombinedOutput, StringComparison.OrdinalIgnoreCase);
    }
}
