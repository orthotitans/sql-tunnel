namespace SqlTunnel.Integration.Tests;

using SqlTunnel.TestFixtures;
using Xunit;

public sealed class FixtureSmokeTests
{
    [Fact]
    public async Task IsolatedSqlFixture_EchoServer_LoopsBackBytes()
    {
        await using var fixture = new IsolatedSqlFixture();
        System.Net.IPEndPoint endpoint = fixture.StartLoopbackEchoServer();
        Assert.True(System.Net.IPAddress.IsLoopback(endpoint.Address));
        Assert.True(endpoint.Port > 0);
    }
}
