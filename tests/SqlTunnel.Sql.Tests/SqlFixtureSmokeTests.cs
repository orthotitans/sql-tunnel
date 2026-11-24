namespace SqlTunnel.Sql.Tests;

using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SqlFixtureSmokeTests
{
    [Fact]
    public void IsolatedSqlFixture_UsesLocalDbOnly()
    {
        string cs = IsolatedSqlFixture.BuildLocalDbConnectionString();
        Assert.Contains(@"(localdb)\MSSQLLocalDB", cs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Encrypt=True", cs, StringComparison.OrdinalIgnoreCase);
    }
}
