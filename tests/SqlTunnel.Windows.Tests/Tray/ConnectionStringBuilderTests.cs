namespace SqlTunnel.Windows.Tests.Tray;

using System.Data.Common;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Tray;
using Xunit;

public sealed class ConnectionStringBuilderTests
{
    [Fact]
    public void Build_StandardIpv4Mapping_DefaultsToSqlAuthAndEnforcesStrictEncryption()
    {
        RouteSummaryDto route = CreateRoute("127.0.0.1:14331", "sql-a.internal.example");

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route);

        Assert.Equal("tcp:127.0.0.1,14331", bundle.SsmsAddress);
        Assert.Equal("127.0.0.1,14331", bundle.SsmsServerArgument);
        Assert.Equal(
            "Server=127.0.0.1,14331;Database=YourDatabase;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=False;",
            bundle.AdoNet);
        Assert.Equal(
            "Driver={ODBC Driver 18 for SQL Server};Server=tcp:127.0.0.1,14331;Database=YourDatabase;Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate=sql-a.internal.example;Trusted_Connection=no;",
            bundle.Odbc);
        Assert.Equal(
            "jdbc:sqlserver://127.0.0.1:14331;databaseName=YourDatabase;encrypt=true;trustServerCertificate=false;hostNameInCertificate=sql-a.internal.example;integratedSecurity=false;",
            bundle.Jdbc);

        Assert.DoesNotContain("Integrated Security=True", bundle.AdoNet, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Trusted_Connection=yes", bundle.Odbc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("integratedSecurity=true", bundle.Jdbc, StringComparison.OrdinalIgnoreCase);
        AssertNeverWeakensValidationOrEmbedsSecrets(bundle);
    }

    [Fact]
    public void Build_WindowsKerberosOptIn_EmitsIntegratedSecurityAndServerSpn()
    {
        RouteSummaryDto route = CreateRoute("127.0.0.1:14331", "sql-a.internal.example");

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(
            route,
            databaseName: "ReportingDb",
            includeMars: true,
            authMode: SqlAuthMode.WindowsKerberos,
            sqlServerSpn: "MSSQLSvc/sql-a.internal.example:1433");

        Assert.Equal(
            "Server=127.0.0.1,14331;Database=ReportingDb;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;MultipleActiveResultSets=True;Integrated Security=True;ServerSPN=MSSQLSvc/sql-a.internal.example:1433;",
            bundle.AdoNet);
        Assert.Equal(
            "Driver={ODBC Driver 18 for SQL Server};Server=tcp:127.0.0.1,14331;Database=ReportingDb;Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate=sql-a.internal.example;MARS_Connection=yes;Trusted_Connection=yes;ServerSPN=MSSQLSvc/sql-a.internal.example:1433;",
            bundle.Odbc);
        Assert.Equal(
            "jdbc:sqlserver://127.0.0.1:14331;databaseName=ReportingDb;encrypt=true;trustServerCertificate=false;hostNameInCertificate=sql-a.internal.example;integratedSecurity=true;serverSpn=MSSQLSvc/sql-a.internal.example:1433;",
            bundle.Jdbc);
        AssertNeverWeakensValidationOrEmbedsSecrets(bundle);
    }

    [Fact]
    public void Build_Ipv6LoopbackMapping_FormatsBracketedEndpoint()
    {
        RouteSummaryDto route = CreateRoute("[::1]:14332", "sql-v6.internal.example");

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route);

        Assert.Equal("tcp:[::1],14332", bundle.SsmsAddress);
        Assert.Equal("[::1],14332", bundle.SsmsServerArgument);
        Assert.Contains("Server=[::1],14332;Database=YourDatabase;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-v6.internal.example;", bundle.AdoNet, StringComparison.Ordinal);
        Assert.Contains("Server=tcp:[::1],14332;", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("jdbc:sqlserver://[::1]:14332;", bundle.Jdbc, StringComparison.Ordinal);
        AssertNeverWeakensValidationOrEmbedsSecrets(bundle);
    }

    [Fact]
    public void Build_WithoutExpectedServerName_OmitsHostNameInCertificateAndKeepsStrictTls()
    {
        RouteSummaryDto route = CreateRoute("127.0.0.1:14331", expectedServerName: null);

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route);

        Assert.DoesNotContain("HostNameInCertificate", bundle.AdoNet, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("HostNameInCertificate", bundle.Odbc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hostNameInCertificate", bundle.Jdbc, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Encrypt=True;TrustServerCertificate=False;", bundle.AdoNet, StringComparison.Ordinal);
        AssertNeverWeakensValidationOrEmbedsSecrets(bundle);
    }

    [Theory]
    [InlineData("sql.internal;TrustServerCertificate=True")]
    [InlineData("sql\"bad\";Password=secret")]
    [InlineData("sql{test}=1;UID=sa")]
    [InlineData("sql}brace;PWD=hunter2")]
    public void Build_InjectionPayloadInExpectedServerName_IsSafelyEscapedAndCannotOverrideKeywords(string payload)
    {
        RouteSummaryDto route = CreateRoute("127.0.0.1:14331", payload);

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route);

        // Verify via ADO.NET's real parser that injected keywords stay strictly inside HostNameInCertificate.
        DbConnectionStringBuilder parsed = new() { ConnectionString = bundle.AdoNet };
        Assert.Equal("127.0.0.1,14331", parsed["Server"]);
        Assert.Equal("True", parsed["Encrypt"]);
        Assert.Equal("False", parsed["TrustServerCertificate"]);
        Assert.Equal(payload, parsed["HostNameInCertificate"]);
        Assert.False(parsed.ContainsKey("Password"));
        Assert.False(parsed.ContainsKey("PWD"));
        Assert.False(parsed.ContainsKey("UID"));
        Assert.False(parsed.ContainsKey("User ID"));

        // Verify ODBC and JDBC brace-delimited escaping wraps special characters and doubles '}'.
        Assert.Contains("Encrypt=yes;TrustServerCertificate=no;HostNameInCertificate={", bundle.Odbc, StringComparison.Ordinal);
        Assert.Contains("encrypt=true;trustServerCertificate=false;hostNameInCertificate={", bundle.Jdbc, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("sql\r\n;TrustServerCertificate=True")]
    [InlineData("sql\0null")]
    public void Build_ControlCharactersInServerName_ThrowsArgumentException(string unsafeServerName)
    {
        RouteSummaryDto route = CreateRoute("127.0.0.1:14331", unsafeServerName);

        Assert.Throws<ArgumentException>(() => ConnectionStringBuilder.Build(route));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0.0.0.0:14331")]
    [InlineData("192.168.1.25:14331")]
    [InlineData("db.internal.example:14331")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:70000")]
    [InlineData("127.0.0.1:14331;TrustServerCertificate=True")]
    public void Build_NonLoopbackOrMalformedEndpoint_Throws(string? badEndpoint)
    {
        RouteSummaryDto route = CreateRoute(badEndpoint, "sql.internal.example");

        Assert.Throws<InvalidOperationException>(() => ConnectionStringBuilder.Build(route));
    }

    private static RouteSummaryDto CreateRoute(string? localEndpoint, string? expectedServerName) =>
        new(
            Id: "map-prod-a",
            Label: "Prod SQL A",
            Environment: RouteEnvironment.Prod,
            Enabled: true,
            ListenerState: ListenerState.Bound,
            Reachability: ReachabilityState.Reachable,
            LastCheckedAt: DateTimeOffset.UtcNow,
            ActiveSessions: 0,
            LocalEndpoint: localEndpoint,
            LastErrorCode: null,
            SqlExpectedServerName: expectedServerName);

    private static void AssertNeverWeakensValidationOrEmbedsSecrets(SqlConnectionStringBundle bundle)
    {
        string[] all = [bundle.AdoNet, bundle.Odbc, bundle.Jdbc];
        foreach (string conn in all)
        {
            Assert.DoesNotContain("TrustServerCertificate=True", conn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TrustServerCertificate=yes", conn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Password=", conn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("PWD=", conn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("User ID=", conn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("UID=", conn, StringComparison.OrdinalIgnoreCase);
        }
    }
}
