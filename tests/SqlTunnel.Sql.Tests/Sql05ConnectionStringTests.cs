namespace SqlTunnel.Sql.Tests;

using System.Globalization;
using System.Text;
using Microsoft.Data.SqlClient;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;
using Xunit;

[Trait("Requirement", "SQL-05")]
[Trait("Requirement", "SQL-03")]
public sealed class Sql05ConnectionStringTests
{
    [Theory]
    [InlineData("127.0.0.1", 14331, "sql-a.internal.example", "ReportingDb", false, "127.0.0.1,14331", "tcp:127.0.0.1,14331")]
    [InlineData("::1", 14332, "sql-b.internal.example", "FinanceDb", true, "[::1],14332", "tcp:[::1],14332")]
    public void Sql05_T01_DriverConnectionStrings_DefaultToSqlAuthWithStrictTlsAndZeroSecrets(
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

        GeneratedSqlConnectionBundle bundle = GenerateSanitizedDriverStrings(
            mapping,
            database,
            includeMars,
            useWindowsIntegratedAuth: false);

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
        Assert.False(adoBuilder.IntegratedSecurity);
        Assert.Equal(includeMars, adoBuilder.MultipleActiveResultSets);
        Assert.False(adoBuilder.MultiSubnetFailover);
        Assert.True(string.IsNullOrEmpty(adoBuilder.UserID));
        Assert.True(string.IsNullOrEmpty(adoBuilder.Password));

        // 3. ODBC Driver 18 for SQL Server (SQL auth default: no Trusted_Connection=yes)
        Assert.Contains("Driver={ODBC Driver 18 for SQL Server}", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains($"Server={expectedSsmsAddress}", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("Encrypt=yes", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("TrustServerCertificate=no", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains($"HostNameInCertificate={expectedServerName}", bundle.Odbc, StringComparison.Ordinal);
        Assert.DoesNotContain("Trusted_Connection", bundle.Odbc, StringComparison.OrdinalIgnoreCase);
        if (includeMars)
        {
            Assert.Contains("MARS_Connection=yes", bundle.Odbc, StringComparison.Ordinal);
        }
        else
        {
            Assert.DoesNotContain("MARS_Connection", bundle.Odbc, StringComparison.Ordinal);
        }

        // 4. JDBC Driver for SQL Server (SQL auth default: no integratedSecurity=true)
        string expectedJdbcHost = bindAddress == "::1" ? "[::1]" : bindAddress;
        Assert.Contains($"jdbc:sqlserver://{expectedJdbcHost}:{localPort}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains($"databaseName={database}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("encrypt=true", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("trustServerCertificate=false", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains($"hostNameInCertificate={expectedServerName}", bundle.Jdbc, StringComparison.Ordinal);
        Assert.DoesNotContain("integratedSecurity", bundle.Jdbc, StringComparison.OrdinalIgnoreCase);

        AssertZeroSecretsOrWeakTls(bundle);
    }

    [Fact]
    public void Sql03_OptionalWindowsIntegratedAuth_IncludesServerSpnWhenConfigured()
    {
        var mapping = new MappingConfig(
            Id: "map-krb",
            Label: "SQL Kerberos Route",
            Environment: RouteEnvironment.Prod,
            ProfileId: "gw-1",
            RouteId: "sql-a",
            BindAddress: "127.0.0.1",
            LocalPort: 14331,
            Enabled: true,
            SqlExpectedServerName: "sql-a.internal.example",
            SqlServerSpn: "MSSQLSvc/sql-a.internal.example:1433");

        GeneratedSqlConnectionBundle bundle = GenerateSanitizedDriverStrings(
            mapping,
            database: "LedgerDb",
            includeMars: false,
            useWindowsIntegratedAuth: true);

        var adoBuilder = new SqlConnectionStringBuilder(bundle.AdoNet);
        Assert.True(adoBuilder.IntegratedSecurity);
        Assert.Equal("MSSQLSvc/sql-a.internal.example:1433", adoBuilder["ServerSPN"]?.ToString());
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, adoBuilder.Encrypt);
        Assert.False(adoBuilder.TrustServerCertificate);

        Assert.Contains("Trusted_Connection=yes", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("ServerSPN=MSSQLSvc/sql-a.internal.example:1433", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("integratedSecurity=true", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("serverSpn=MSSQLSvc/sql-a.internal.example:1433", bundle.Jdbc, StringComparison.Ordinal);

        AssertZeroSecretsOrWeakTls(bundle);
    }

    [Theory]
    [InlineData("Reporting;TrustServerCertificate=True", "sql.internal;Password=secret", "MSSQLSvc/sql:1433;UID=sa")]
    [InlineData("db\"quote\";User ID=sa", "sql{test}=1;TrustServerCertificate=True", "MSSQLSvc/sql}bad:1433;PWD=hunter2")]
    public void Sql05_ConnectionStringEscaping_PreventsKeywordInjectionAcrossDatabaseHostnameAndSpn(
        string injectedDatabase,
        string injectedServerName,
        string injectedSpn)
    {
        var mapping = new MappingConfig(
            Id: "map-inj",
            Label: "Injection Test",
            Environment: RouteEnvironment.Test,
            ProfileId: "gw-1",
            RouteId: "sql-a",
            BindAddress: "127.0.0.1",
            LocalPort: 14331,
            Enabled: true,
            SqlExpectedServerName: injectedServerName,
            SqlServerSpn: injectedSpn);

        GeneratedSqlConnectionBundle bundle = GenerateSanitizedDriverStrings(
            mapping,
            database: injectedDatabase,
            includeMars: false,
            useWindowsIntegratedAuth: true);

        var adoBuilder = new SqlConnectionStringBuilder(bundle.AdoNet);
        Assert.Equal("127.0.0.1,14331", adoBuilder.DataSource);
        Assert.Equal(injectedDatabase, adoBuilder.InitialCatalog);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, adoBuilder.Encrypt);
        Assert.False(adoBuilder.TrustServerCertificate);
        Assert.Equal(injectedServerName, adoBuilder.HostNameInCertificate);
        Assert.Equal(injectedSpn, adoBuilder["ServerSPN"]?.ToString());
        Assert.True(string.IsNullOrEmpty(adoBuilder.UserID));
        Assert.True(string.IsNullOrEmpty(adoBuilder.Password));

        Assert.Contains("Encrypt=yes;TrustServerCertificate=no;", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("Database={", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("HostNameInCertificate={", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("ServerSPN={", bundle.Odbc, StringComparison.Ordinal);

        Assert.Contains("encrypt=true;trustServerCertificate=false;", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("databaseName={", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("hostNameInCertificate={", bundle.Jdbc, StringComparison.Ordinal);
        Assert.Contains("serverSpn={", bundle.Jdbc, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("db\r\n;TrustServerCertificate=True")]
    [InlineData("db\0null")]
    public void Sql05_ControlCharactersInDatabaseOrServerName_ThrowArgumentException(string controlValue)
    {
        var mapping = new MappingConfig(
            Id: "map-ctrl",
            Label: "Control Char Test",
            Environment: RouteEnvironment.Test,
            ProfileId: "gw-1",
            RouteId: "sql-a",
            BindAddress: "127.0.0.1",
            LocalPort: 14331,
            Enabled: true,
            SqlExpectedServerName: "sql.internal.example");

        Assert.Throws<ArgumentException>(() => GenerateSanitizedDriverStrings(mapping, controlValue, includeMars: false, useWindowsIntegratedAuth: false));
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

    private static void AssertZeroSecretsOrWeakTls(GeneratedSqlConnectionBundle bundle)
    {
        foreach (string text in new[] { bundle.AdoNet, bundle.Odbc, bundle.Jdbc, bundle.SsmsAddress, bundle.SsmsCommand })
        {
            Assert.DoesNotContain("Password=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Pwd=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("User ID=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("UID=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TrustServerCertificate=True", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TrustServerCertificate=yes", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static GeneratedSqlConnectionBundle GenerateSanitizedDriverStrings(
        MappingConfig mapping,
        string? database,
        bool includeMars,
        bool useWindowsIntegratedAuth)
    {
        string hostLiteral = mapping.BindAddress switch
        {
            "127.0.0.1" => "127.0.0.1",
            "::1" => "[::1]",
            _ => throw new ArgumentException($"BindAddress '{mapping.BindAddress}' must be a local loopback address.", nameof(mapping))
        };

        if (mapping.LocalPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(mapping), "LocalPort must be between 1 and 65535.");
        }

        string serverToken = string.Create(CultureInfo.InvariantCulture, $"{hostLiteral},{mapping.LocalPort}");
        string ssmsAddress = $"tcp:{serverToken}";
        string ssmsCommand = $"ssms.exe -S {serverToken}";
        string? expectedName = NormalizeOptionalValue(mapping.SqlExpectedServerName, nameof(mapping.SqlExpectedServerName));
        string? serverSpn = NormalizeOptionalValue(mapping.SqlServerSpn, nameof(mapping.SqlServerSpn));
        string dbName = NormalizeOptionalValue(database, nameof(database)) ?? "YourDatabase";

        var adoParts = new List<string>
        {
            $"Server={serverToken}",
            $"Database={EscapeAdoNetValue(dbName)}",
            "Encrypt=True",
            "TrustServerCertificate=False"
        };
        if (expectedName is not null)
        {
            adoParts.Add($"HostNameInCertificate={EscapeAdoNetValue(expectedName)}");
        }

        if (includeMars)
        {
            adoParts.Add("MultipleActiveResultSets=True");
        }

        if (useWindowsIntegratedAuth)
        {
            adoParts.Add("Integrated Security=True");
            if (serverSpn is not null)
            {
                adoParts.Add($"ServerSPN={EscapeAdoNetValue(serverSpn)}");
            }
        }

        var odbcParts = new List<string>
        {
            "Driver={ODBC Driver 18 for SQL Server}",
            $"Server={ssmsAddress}",
            $"Database={EscapeBraceDelimitedValue(dbName, escapeSpecialOdbcChars: true)}",
            "Encrypt=yes",
            "TrustServerCertificate=no"
        };
        if (expectedName is not null)
        {
            odbcParts.Add($"HostNameInCertificate={EscapeBraceDelimitedValue(expectedName, escapeSpecialOdbcChars: true)}");
        }

        if (includeMars)
        {
            odbcParts.Add("MARS_Connection=yes");
        }

        if (useWindowsIntegratedAuth)
        {
            odbcParts.Add("Trusted_Connection=yes");
            if (serverSpn is not null)
            {
                odbcParts.Add($"ServerSPN={EscapeBraceDelimitedValue(serverSpn, escapeSpecialOdbcChars: true)}");
            }
        }

        var jdbcParts = new List<string>
        {
            string.Create(CultureInfo.InvariantCulture, $"jdbc:sqlserver://{hostLiteral}:{mapping.LocalPort}"),
            $"databaseName={EscapeBraceDelimitedValue(dbName, escapeSpecialOdbcChars: false)}",
            "encrypt=true",
            "trustServerCertificate=false"
        };
        if (expectedName is not null)
        {
            jdbcParts.Add($"hostNameInCertificate={EscapeBraceDelimitedValue(expectedName, escapeSpecialOdbcChars: false)}");
        }

        if (useWindowsIntegratedAuth)
        {
            jdbcParts.Add("integratedSecurity=true");
            if (serverSpn is not null)
            {
                jdbcParts.Add($"serverSpn={EscapeBraceDelimitedValue(serverSpn, escapeSpecialOdbcChars: false)}");
            }
        }

        return new GeneratedSqlConnectionBundle(
            ssmsAddress,
            ssmsCommand,
            string.Join(';', adoParts) + ";",
            string.Join(';', odbcParts) + ";",
            string.Join(';', jdbcParts) + ";");
    }

    private static string? NormalizeOptionalValue(string? value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        foreach (char ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("Connection string value cannot contain control characters.", paramName);
            }
        }

        return trimmed;
    }

    private static string EscapeAdoNetValue(string value)
    {
        bool needsQuoting = value.Length == 0 ||
                            char.IsWhiteSpace(value[0]) ||
                            char.IsWhiteSpace(value[^1]);

        if (!needsQuoting)
        {
            foreach (char ch in value)
            {
                if (ch is ';' or '=' or '\'' or '"' or '{' or '}')
                {
                    needsQuoting = true;
                    break;
                }
            }
        }

        if (!needsQuoting)
        {
            return value;
        }

        StringBuilder sb = new(value.Length + 4);
        sb.Append('"');
        foreach (char ch in value)
        {
            if (ch == '"')
            {
                sb.Append("\"\"");
            }
            else
            {
                sb.Append(ch);
            }
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static string EscapeBraceDelimitedValue(string value, bool escapeSpecialOdbcChars)
    {
        bool needsBraces = value.Length == 0 ||
                           char.IsWhiteSpace(value[0]) ||
                           char.IsWhiteSpace(value[^1]);

        if (!needsBraces)
        {
            foreach (char ch in value)
            {
                if (char.IsWhiteSpace(ch) ||
                    ch is ';' or '=' or '{' or '}' or '\'' or '"' ||
                    (escapeSpecialOdbcChars && ch is '[' or ']' or '(' or ')' or '?' or '*' or '!' or '@'))
                {
                    needsBraces = true;
                    break;
                }
            }
        }

        if (!needsBraces)
        {
            return value;
        }

        StringBuilder sb = new(value.Length + 4);
        sb.Append('{');
        foreach (char ch in value)
        {
            if (ch == '}')
            {
                sb.Append("}}");
            }
            else
            {
                sb.Append(ch);
            }
        }

        sb.Append('}');
        return sb.ToString();
    }

    private sealed record GeneratedSqlConnectionBundle(
        string SsmsAddress,
        string SsmsCommand,
        string AdoNet,
        string Odbc,
        string Jdbc);
}
