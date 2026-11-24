namespace SqlTunnel.Windows.Tests.Client;

using SqlTunnel.Client.Cli;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Configuration.Models;
using Xunit;

public sealed class ClientPathsTests
{
    [Fact]
    public void PortableMode_DefaultsDataRootToLocalAppData_AndCurrentUserCertStore()
    {
        bool parsed = ClientCliParser.TryParse(["--portable", "--console"], out ClientCliOptions cli, out string? error);
        Assert.True(parsed, error);

        string fakeLocalAppData = Path.Combine(Path.GetTempPath(), "sqltunnel-localappdata");
        string fakeProgramData = Path.Combine(Path.GetTempPath(), "sqltunnel-programdata");

        ClientPaths paths = ClientPaths.Resolve(
            cli,
            localAppDataOverride: fakeLocalAppData,
            programDataOverride: fakeProgramData,
            currentUserSidOverride: "S-1-5-21-1000-2000-3000-1001");

        Assert.True(paths.IsPortable);
        Assert.Equal(Path.GetFullPath(Path.Combine(fakeLocalAppData, "SqlTunnel", "Client")), paths.DataRoot);
        Assert.Equal(CertificateStoreLocation.CurrentUser, paths.DefaultCertificateStore);
        Assert.Equal("S-1-5-21-1000-2000-3000-1001", paths.PortableOwnerSid);
        Assert.Equal("default", paths.InstanceId);
    }

    [Fact]
    public void StandardMode_DefaultsDataRootToProgramData_AndLocalMachineCertStore()
    {
        bool parsed = ClientCliParser.TryParse(["--instance", "workstation-1"], out ClientCliOptions cli, out string? error);
        Assert.True(parsed, error);

        string fakeLocalAppData = Path.Combine(Path.GetTempPath(), "sqltunnel-localappdata");
        string fakeProgramData = Path.Combine(Path.GetTempPath(), "sqltunnel-programdata");

        ClientPaths paths = ClientPaths.Resolve(
            cli,
            localAppDataOverride: fakeLocalAppData,
            programDataOverride: fakeProgramData);

        Assert.False(paths.IsPortable);
        Assert.Equal(Path.GetFullPath(Path.Combine(fakeProgramData, "SqlTunnel", "Client-workstation-1")), paths.DataRoot);
        Assert.Equal(CertificateStoreLocation.LocalMachine, paths.DefaultCertificateStore);
        Assert.Null(paths.PortableOwnerSid);
        Assert.Equal("workstation-1", paths.InstanceId);
        Assert.Equal("SqlTunnelClient-workstation-1", paths.ServiceName);
    }

    [Fact]
    public void ExplicitDataRoot_OverridesPortableAndServiceDefaults()
    {
        string customRoot = Path.Combine(Path.GetTempPath(), "sqltunnel-custom-root");
        bool parsed = ClientCliParser.TryParse(["--portable", "--data-root", customRoot], out ClientCliOptions cli, out string? error);
        Assert.True(parsed, error);

        ClientPaths paths = ClientPaths.Resolve(cli, currentUserSidOverride: "S-1-5-21-1-2-3-1000");

        Assert.Equal(Path.GetFullPath(customRoot), paths.DataRoot);
        Assert.Equal(Path.Combine(Path.GetFullPath(customRoot), "logs"), paths.LogsDirectory);
        Assert.Equal(Path.Combine(Path.GetFullPath(customRoot), "audit"), paths.AuditDirectory);
    }

    [Fact]
    public void ConsoleMode_WithoutPortable_DefaultsDataRootToLocalAppData_AndCurrentUserCertStore()
    {
        bool parsed = ClientCliParser.TryParse(["--console", "--instance", "devbox"], out ClientCliOptions cli, out string? error);
        Assert.True(parsed, error);

        string fakeLocalAppData = Path.Combine(Path.GetTempPath(), "sqltunnel-localappdata");
        string fakeProgramData = Path.Combine(Path.GetTempPath(), "sqltunnel-programdata");

        ClientPaths paths = ClientPaths.Resolve(
            cli,
            localAppDataOverride: fakeLocalAppData,
            programDataOverride: fakeProgramData);

        Assert.False(paths.IsPortable);
        Assert.True(paths.IsConsole);
        Assert.Equal(Path.GetFullPath(Path.Combine(fakeLocalAppData, "SqlTunnel", "Client-devbox")), paths.DataRoot);
        Assert.Equal(CertificateStoreLocation.CurrentUser, paths.DefaultCertificateStore);
    }
}
