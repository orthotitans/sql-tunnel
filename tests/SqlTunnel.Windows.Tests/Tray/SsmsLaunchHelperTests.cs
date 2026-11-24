namespace SqlTunnel.Windows.Tests.Tray;

using System.ComponentModel;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Tray;
using Xunit;

public sealed class SsmsLaunchHelperTests
{
    [Fact]
    public void BuildLaunchSpec_ValidRoute_ProducesPasswordFreeArgumentList()
    {
        RouteSummaryDto route = CreateRoute(enabled: true, localEndpoint: "127.0.0.1:14331");

        SsmsLaunchSpec spec = SsmsLaunchHelper.BuildLaunchSpec(route, @"C:\SSMS\Ssms.exe");

        Assert.Equal(@"C:\SSMS\Ssms.exe", spec.ExecutablePath);
        Assert.Equal(["-S", "127.0.0.1,14331"], spec.Arguments);
        Assert.Equal("ssms.exe -S 127.0.0.1,14331", spec.DisplayCommand);
        Assert.DoesNotContain(spec.Arguments, static a =>
            a.Contains("-P", StringComparison.OrdinalIgnoreCase) ||
            a.Contains("-U", StringComparison.OrdinalIgnoreCase) ||
            a.Contains("password", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("127.0.0.1,14331 & calc.exe")]
    [InlineData("127.0.0.1,14331;notepad.exe")]
    [InlineData("127.0.0.1,14331 | whoami")]
    [InlineData("127.0.0.1,14331 -U sa -P secret")]
    [InlineData("127.0.0.1,14331\r\n-P secret")]
    [InlineData("10.0.0.2,1433")]
    [InlineData("evil.example.com,1433")]
    public void ValidateServerArgument_InjectionOrNonLoopback_ThrowsArgumentException(string unsafeTarget)
    {
        Assert.Throws<ArgumentException>(() => SsmsLaunchHelper.ValidateServerArgument(unsafeTarget));
    }

    [Fact]
    public void Launch_WhenSsmsInstalledAndRouteEnabled_InvokesLauncherWithoutShellExecution()
    {
        RecordingProcessLauncher launcher = new();
        const string expectedExe = @"C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\Ssms.exe";
        SsmsLaunchHelper helper = new(
            launcher,
            fileExists: path => string.Equals(path, expectedExe, StringComparison.OrdinalIgnoreCase),
            candidatePaths: [expectedExe]);

        RouteSummaryDto route = CreateRoute(enabled: true, localEndpoint: "[::1]:14335");
        SsmsLaunchResult result = helper.Launch(route);

        Assert.True(result.Succeeded);
        Assert.Null(result.ErrorMessage);
        Assert.Equal(expectedExe, launcher.LastExecutable);
        Assert.Equal(["-S", "[::1],14335"], launcher.LastArguments);
    }

    [Fact]
    public void Launch_WhenSsmsMissing_ReturnsGracefulFailure()
    {
        RecordingProcessLauncher launcher = new();
        SsmsLaunchHelper helper = new(
            launcher,
            fileExists: _ => false,
            candidatePaths: [@"C:\Missing\Ssms.exe"]);

        RouteSummaryDto route = CreateRoute(enabled: true, localEndpoint: "127.0.0.1:14331");
        SsmsLaunchResult result = helper.Launch(route);

        Assert.False(result.Succeeded);
        Assert.Contains("not found", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Null(launcher.LastExecutable);
    }

    [Fact]
    public void Launch_WhenDisabledOrProcessThrows_ReturnsGracefulFailure()
    {
        RecordingProcessLauncher launcher = new() { ThrowOnLaunch = new Win32Exception("Access denied") };
        const string expectedExe = @"C:\SSMS\Ssms.exe";
        SsmsLaunchHelper helper = new(
            launcher,
            fileExists: path => string.Equals(path, expectedExe, StringComparison.Ordinal),
            candidatePaths: [expectedExe]);

        SsmsLaunchResult disabledResult = helper.Launch(CreateRoute(enabled: false, localEndpoint: "127.0.0.1:14331"));
        Assert.False(disabledResult.Succeeded);
        Assert.Contains("disabled", disabledResult.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        SsmsLaunchResult failedStart = helper.Launch(CreateRoute(enabled: true, localEndpoint: "127.0.0.1:14331"));
        Assert.False(failedStart.Succeeded);
        Assert.Contains("Unable to launch SSMS", failedStart.ErrorMessage, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://127.0.0.1:8788/")]
    [InlineData("http://[::1]:8788/")]
    public void OpenManagementUi_LoopbackHttpUri_Succeeds(string uriString)
    {
        RecordingProcessLauncher launcher = new();
        SsmsLaunchHelper helper = new(launcher);

        Uri target = new(uriString, UriKind.Absolute);
        helper.OpenManagementUi(target);

        Assert.Equal(target, launcher.LastOpenedUri);
    }

    [Theory]
    [InlineData("https://example.com/")]
    [InlineData("http://10.0.0.5:8788/")]
    [InlineData("http://localhost:8788/")]
    [InlineData("file:///C:/Windows/System32/cmd.exe")]
    [InlineData("http://127.0.0.1:8788/?next=https://evil.test")]
    public void ValidateManagementUiUri_UnsafeUri_Throws(string uriString)
    {
        Uri unsafeUri = new(uriString, UriKind.Absolute);
        Assert.ThrowsAny<ArgumentException>(() => SsmsLaunchHelper.ValidateManagementUiUri(unsafeUri));
    }

    private static RouteSummaryDto CreateRoute(bool enabled, string? localEndpoint) =>
        new(
            Id: "route-1",
            Label: "Reporting SQL",
            Environment: RouteEnvironment.Dev,
            Enabled: enabled,
            ListenerState: enabled ? ListenerState.Bound : ListenerState.Disabled,
            Reachability: ReachabilityState.Reachable,
            LastCheckedAt: DateTimeOffset.UtcNow,
            ActiveSessions: 0,
            LocalEndpoint: localEndpoint,
            LastErrorCode: null);

    private sealed class RecordingProcessLauncher : IProcessLauncher
    {
        public string? LastExecutable { get; private set; }

        public IReadOnlyList<string>? LastArguments { get; private set; }

        public Uri? LastOpenedUri { get; private set; }

        public Exception? ThrowOnLaunch { get; init; }

        public void LaunchExecutable(string fileName, IReadOnlyList<string> arguments)
        {
            if (ThrowOnLaunch is not null)
            {
                throw ThrowOnLaunch;
            }

            LastExecutable = fileName;
            LastArguments = [.. arguments];
        }

        public void OpenUri(Uri uri) => LastOpenedUri = uri;
    }
}
