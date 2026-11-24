namespace SqlTunnel.Windows.Tests;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Management.Contracts;
using Xunit;

public sealed class WindowsFixtureSmokeTests
{
    [Fact]
    public void NamedPipeName_FollowsContractConvention()
    {
        Assert.Equal("SqlTunnel-Gateway-default", NamedPipeConstants.GetPipeName(TunnelRole.Gateway, "default"));
        Assert.Equal("SqlTunnel-Client-default", NamedPipeConstants.GetPipeName(TunnelRole.Client, "default"));
    }
}
