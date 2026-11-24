namespace SqlTunnel.Sql.Tests;

using Microsoft.Data.SqlClient;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SqlFixtureSmokeTests
{
    [Fact]
    public void IsolatedSqlFixture_UsesLocalDbWithStrictTlsOnly()
    {
        string cs = IsolatedSqlFixture.BuildLocalDbConnectionString();
        Assert.Contains(@"(localdb)\MSSQLLocalDB", cs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Encrypt=True", cs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("TrustServerCertificate=False", cs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("TrustServerCertificate=True", cs, StringComparison.OrdinalIgnoreCase);

        var parsed = new SqlConnectionStringBuilder(cs);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, parsed.Encrypt);
        Assert.False(parsed.TrustServerCertificate);
    }
}
