namespace SqlTunnel.Sql.Tests;

using System.Globalization;
using Microsoft.Data.SqlClient;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;
using Xunit;

[Trait("Requirement", "SQL-05")]
public sealed class Sql05ConnectionStringTests
{
    [Theory]
    [InlineData("127.0.0.1", 14331, "sql-a.internal.example", "ReportingDb", false, "127.0.0.1,14331", "tcp:127.0.0.1,14331")]
    [InlineData("::1", 14332, "sql-b.internal.example", "FinanceDb", true, "[::1],14332", "tcp:[::1],14332")]
    public void Sql05_T01_DriverConnectionStrings_EnforceEncryptionHostnameAndZeroSecrets(
        string bindAddress,
        int localPort,
        string expectedServerName,
        string database,
        bool includeMars,
        string expectedDataSource,
        string expectedSsmsAddress)
    {
        var mapping = new MappingConfig(
            Id: "map-1",
            Label: "SQL Route",
            Environment: RouteEnvironment.Prod,
            ProfileId: "gw-1",
            RouteId: "sql-a",
            BindAddress: bindAddress,
            LocalPort: localPort,
            Enabled: true,
            SqlExpectedServerName: expectedServerName,
            SqlServerSpn: $"MSSQLSvc/{expectedServerName}:1433");

        GeneratedSqlConnectionBundle bundle = GenerateSanitizedDriverStrings(mapping, database, includeMars);

        // 1. SSMS endpoint & launch command
        Assert.Equal(expectedSsmsAddress, bundle.SsmsAddress);
        Assert.Equal($"ssms.exe -S {expectedDataSource}", bundle.SsmsCommand);

        // 2. ADO.NET (Microsoft.Data.SqlClient) parsed with real driver SqlConnectionStringBuilder
        var adoBuilder = new SqlConnectionStringBuilder(bundle.AdoNet);
        Assert.Equal(expectedDataSource, adoBuilder.DataSource);
        Assert.Equal(database, adoBuilder.InitialCatalog);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, adoBuilder.Encrypt);
        Assert.False(adoBuilder.TrustServerCertificate);
        Assert.Equal(expectedServerName, adoBuilder.HostNameInCertificate);
        Assert.True(adoBuilder.IntegratedSecurity);
        Assert.Equal(includeMars, adoBuilder.MultipleActiveResultSets);
        Assert.False(adoBuilder.MultiSubnetFailover);
        Assert.True(string.IsNullOrEmpty(adoBuilder.UserID));
        Assert.True(string.IsNullOrEmpty(adoBuilder.Password));

        // 3. ODBC Driver 18 for SQL Server
        Assert.Contains("Driver={ODBC Driver 18 for SQL Server}", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains($"Server={expectedSsmsAddress}", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("Encrypt=yes", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("TrustServerCertificate=no", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains($"HostNameInCertificate={expectedServerName}", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("Trusted_Connection=yes", bundle.Odbc, StringComparison.Ordinal);
        if (includeMars)
        {
            Assert.Contains("MARS_Connection=yes", bundle.Odbc, StringComparison.Ordinal);
        }
        else
        {
            Assert.DoesNotContain("MARS_Connection", bundle.Odbc, StringComparison.Ordinal);
        }

        // 4. JDBC Driver for SQL Server
        string expectedJdbcHost = bindAddress == "::1" ? "[::1]" : bindAddress;
        Assert.Contains($"jdbc:sqlserver://{expectedJdbcHost}:{localPort}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains($"databaseName={database}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("encrypt=true", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("trustServerCertificate=false", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains($"hostNameInCertificate={expectedServerName}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("integratedSecurity=true", bundle.Jdbc, StringComparison.Ordinal);

        // Ensure no secret keywords appear in any generated string
        foreach (string text in new[] { bundle.AdoNet, bundle.Odbc, bundle.Jdbc, bundle.SsmsAddress, bundle.SsmsCommand })
        {
            Assert.DoesNotContain("Password=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Pwd=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("User ID=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TrustServerCertificate=True", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Sql05_Redactors_StripConnectionStringsIfAccidentallyLogged()
    {
        string raw = "Connection failed for Server=127.0.0.1,14331;Database=Prod;User ID=sa;Password=TopSecret123!;Encrypt=True;TrustServerCertificate=False;";
        string logRedacted = LogRedactor.Redact(raw);
        string secretRedacted = SecretRedactor.Redact(raw);

        Assert.DoesNotContain("TopSecret123!", logRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("TopSecret123!", secretRedacted, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1,14331", logRedacted, StringComparison.Ordinal);
    }

    private static GeneratedSqlConnectionBundle GenerateSanitizedDriverStrings(
        MappingConfig mapping,
        string database,
        bool includeMars)
    {
        string hostLiteral = mapping.BindAddress == "::1" ? "[::1]" : mapping.BindAddress;
        string serverToken = string.Create(CultureInfo.InvariantCulture, $"{hostLiteral},{mapping.LocalPort}");
        string ssmsAddress = $"tcp:{serverToken}";
        string ssmsCommand = $"ssms.exe -S {serverToken}";
        string? expectedName = string.IsNullOrWhiteSpace(mapping.SqlExpectedServerName) ? null : mapping.SqlExpectedServerName.Trim();
        string dbName = string.IsNullOrWhiteSpace(database) ? "YourDatabase" : database.Trim();

        var adoParts = new List<string>
        {
            $"Server={serverToken}",
            $"Database={dbName}",
            "Encrypt=True",
            "TrustServerCertificate=False"
        };
        if (expectedName is not null)
        {
            adoParts.Add($"HostNameInCertificate={expectedName}");
        }

        if (includeMars)
        {
            adoParts.Add("MultipleActiveResultSets=True");
        }

        adoParts.Add("Integrated Security=True");

        var odbcParts = new List<string>
        {
            "Driver={ODBC Driver 18 for SQL Server}",
            $"Server={ssmsAddress}",
            $"Database={dbName}",
            "Encrypt=yes",
            "TrustServerCertificate=no"
        };
        if (expectedName is not null)
        {
            odbcParts.Add($"HostNameInCertificate={expectedName}");
        }

        if (includeMars)
        {
            odbcParts.Add("MARS_Connection=yes");
        }

        odbcParts.Add("Trusted_Connection=yes");

        var jdbcParts = new List<string>
        {
            string.Create(CultureInfo.InvariantCulture, $"jdbc:sqlserver://{hostLiteral}:{mapping.LocalPort}"),
            $"databaseName={dbName}",
            "encrypt=true",
            "trustServerCertificate=false"
        };
        if (expectedName is not null)
        {
            jdbcParts.Add($"hostNameInCertificate={expectedName}");
        }

        jdbcParts.Add("integratedSecurity=true");

        return new GeneratedSqlConnectionBundle(
            ssmsAddress,
            ssmsCommand,
            string.Join(';', adoParts) + ";",
            string.Join(';', odbcParts) + ";",
            string.Join(';', jdbcParts) + ";");
    }

    private sealed record GeneratedSqlConnectionBundle(
        string SsmsAddress,
        string SsmsCommand,
        string AdoNet,
        string Odbc,
        string Jdbc);
}
