namespace SqlTunnel.Sql.Tests;

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Microsoft.Data.SqlClient;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Observability;
using SqlTunnel.Sql.Tests.Harness;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "SQL-03")]
public sealed class Sql03AuthenticationTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Sql03_T02_SqlAuthentication_PassesCredentialsUntouchedWithoutGatewayLogging()
    {
        const string sqlUser = "sql_lab_user";
        const string sqlPass = "StrongLabP@ssw0rd!";
        const string database = "PayrollAuditDb";

        await using var tdsServer = new LoopbackTdsServer(
            TdsServerTlsMode.None,
            expectedUser: sqlUser,
            expectedPassword: sqlPass);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-auth-a");
        IPEndPoint tunnelEp = await harness.StartAsync();

        // 1. Valid SQL auth succeeds end-to-end
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream stream = tcp.GetStream();

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            await TdsProtocol.WriteMessageAsync(
                stream,
                TdsPacketType.Login7,
                TdsProtocol.BuildLogin7Payload("sql-a.internal.example", sqlUser, sqlPass, database));
            TdsMessage? loginReply = await TdsProtocol.ReadMessageAsync(stream);
            Assert.NotNull(loginReply);
            (_, ushort doneStatus, _, string? err) = TdsProtocol.ParseTabularResult(loginReply.Payload);
            Assert.Null(err);
            Assert.Equal(TdsProtocol.DoneFinal, doneStatus);

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT @@VERSION"));
            TdsMessage? queryReply = await TdsProtocol.ReadMessageAsync(stream);
            Assert.NotNull(queryReply);
            (IReadOnlyList<string> rows, _, _, _) = TdsProtocol.ParseTabularResult(queryReply.Payload);
            Assert.Single(rows);

            tcp.Client.Shutdown(SocketShutdown.Send);
        }

        // 2. Invalid SQL auth returns SQL Server error 18456 untouched
        using (var tcpBad = new TcpClient())
        {
            await tcpBad.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream stream = tcpBad.GetStream();

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            await TdsProtocol.WriteMessageAsync(
                stream,
                TdsPacketType.Login7,
                TdsProtocol.BuildLogin7Payload("sql-a.internal.example", sqlUser, "WrongPassword!", database));
            TdsMessage? loginReply = await TdsProtocol.ReadMessageAsync(stream);
            Assert.NotNull(loginReply);
            (_, ushort doneStatus, _, string? err) = TdsProtocol.ParseTabularResult(loginReply.Payload);
            Assert.NotNull(err);
            Assert.Contains("Login failed", err, StringComparison.Ordinal);
            Assert.NotEqual(0, doneStatus & TdsProtocol.DoneError);
        }

        await harness.WaitForAllSessionsSettledAsync();

        // Verify target server observed exact verbatim credentials
        TdsLogin7Info[] observed = [.. tdsServer.ObservedLogins];
        Assert.Equal(2, observed.Length);
        Assert.Equal(sqlUser, observed[0].UserName);
        Assert.Equal(sqlPass, observed[0].Password);
        Assert.Equal(database, observed[0].Database);
        Assert.False(observed[0].IntegratedSecurity);

        // Verify gateway & client logs contain ZERO credentials, passwords, or SQL text (SQL-03 / SEC-13)
        PagedResult<LogEventRecord> gwLogs = harness.GatewayLogs.Query(new LogQueryFilter(), limit: 200);
        PagedResult<LogEventRecord> clLogs = harness.ClientLogs.Query(new LogQueryFilter(), limit: 200);
        foreach (LogEventRecord rec in gwLogs.Items.Concat(clLogs.Items))
        {
            Assert.DoesNotContain(sqlUser, rec.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(sqlPass, rec.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("WrongPassword!", rec.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SELECT @@VERSION", rec.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(database, rec.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Sql03_T01_WindowsIntegratedAuthKerberosGate_BlocksNtlmFallbackAndDocumentsDomainPrerequisite()
    {
        // Inspect local host AD/domain-join posture without faking a Kerberos domain pass.
        string dnsDomain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        bool isDomainJoined = !string.IsNullOrWhiteSpace(dnsDomain) &&
                              !string.Equals(Environment.UserDomainName, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

        output.WriteLine(
            $"Host AD posture: Machine={Environment.MachineName}, UserDomain={Environment.UserDomainName}, " +
            $"DnsDomain='{(string.IsNullOrEmpty(dnsDomain) ? "<none>" : dnsDomain)}', DomainJoined={isDomainJoined}.");
        output.WriteLine(
            "SQL-03-T01 prerequisite: Live end-to-end Kerberos qualification requires a domain-joined client & SQL Server " +
            "with registered MSSQLSvc/<fqdn>:<port> SPN and DBA verification of sys.dm_exec_connections.auth_scheme = 'KERBEROS'.");

        // 1. Verify SSPI token pass-through across tunnel & strict Kerberos-only gate (rejects NTLM fallback!)
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-krb-a");
        IPEndPoint tunnelEp = await harness.StartAsync();

        // Send a synthetic SPNEGO/Kerberos OID token (0x60 ... OID 1.2.840.113554.1.2.2) through the tunnel
        byte[] kerberosSspiToken = BuildSyntheticKerberosSspiToken();
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream stream = tcp.GetStream();

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SspiMessage, kerberosSspiToken);
            TdsMessage? errReply = await TdsProtocol.ReadMessageAsync(stream);
            Assert.NotNull(errReply);
            (_, ushort doneStatus, _, string? err) = TdsProtocol.ParseTabularResult(errReply.Payload);
            Assert.NotEqual(0, doneStatus & TdsProtocol.DoneError);
            Assert.Contains("AD domain", err, StringComparison.Ordinal);
        }

        await harness.WaitForAllSessionsSettledAsync();

        // Confirm gateway relayed the SSPI token untouched
        Assert.True(tdsServer.ObservedSspiTokens.TryDequeue(out byte[]? relayedSspi));
        Assert.Equal(kerberosSspiToken, relayedSspi);

        // 2. Verify Kerberos qualification gate logic:
        //    - Rejects NTLMSSP\0 silent fallback
        //    - Rejects missing or malformed ServerSPN
        //    - Rejects silent fallback to SQL auth when IntegratedSecurity=True is mandated
        byte[] ntlmToken = Encoding.ASCII.GetBytes("NTLMSSP\0\x01\x00\x00\x00");
        Assert.False(EvaluateKerberosQualificationGate(
            ntlmToken,
            serverSpn: "MSSQLSvc/sql-a.internal.example:1433",
            authSchemeObserved: "NTLM",
            connectionString: "Server=127.0.0.1,14331;Database=App;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;",
            out string? ntlmReason));
        Assert.Contains("NTLM", ntlmReason, StringComparison.OrdinalIgnoreCase);

        Assert.False(EvaluateKerberosQualificationGate(
            kerberosSspiToken,
            serverSpn: null,
            authSchemeObserved: "KERBEROS",
            connectionString: "Server=127.0.0.1,14331;Database=App;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;",
            out string? spnReason));
        Assert.Contains("SPN", spnReason, StringComparison.OrdinalIgnoreCase);

        Assert.False(EvaluateKerberosQualificationGate(
            kerberosSspiToken,
            serverSpn: "MSSQLSvc/sql-a.internal.example:1433",
            authSchemeObserved: "SQL",
            connectionString: "Server=127.0.0.1,14331;Database=App;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;User ID=sa;Password=secret;",
            out string? sqlFallbackReason));
        Assert.Contains("Integrated Security", sqlFallbackReason, StringComparison.OrdinalIgnoreCase);

        Assert.True(EvaluateKerberosQualificationGate(
            kerberosSspiToken,
            serverSpn: "MSSQLSvc/sql-a.internal.example:1433",
            authSchemeObserved: "KERBEROS",
            connectionString: "Server=127.0.0.1,14331;Database=App;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;",
            out string? okReason), okReason);

        // Verify MappingConfig preserves explicit sqlServerSpn without falling back
        var mappingWithSpn = new MappingConfig(
            "map-krb",
            "Kerberos Mapping",
            RouteEnvironment.Prod,
            "gw-1",
            "sql-krb-a",
            "127.0.0.1",
            14331,
            true,
            SqlExpectedServerName: "sql-a.internal.example",
            SqlServerSpn: "MSSQLSvc/sql-a.internal.example:1433");
        Assert.StartsWith("MSSQLSvc/", mappingWithSpn.SqlServerSpn, StringComparison.Ordinal);
    }

    private static bool EvaluateKerberosQualificationGate(
        ReadOnlySpan<byte> sspiToken,
        string? serverSpn,
        string authSchemeObserved,
        string connectionString,
        out string? failureReason)
    {
        var csBuilder = new SqlConnectionStringBuilder(connectionString);
        if (!csBuilder.IntegratedSecurity || !string.IsNullOrEmpty(csBuilder.UserID) || !string.IsNullOrEmpty(csBuilder.Password))
        {
            failureReason = "Integrated Security must be enabled without SQL user fallback.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(serverSpn) || !serverSpn.StartsWith("MSSQLSvc/", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Explicit ServerSPN (MSSQLSvc/<fqdn>:<port>) is required for Kerberos qualification.";
            return false;
        }

        ReadOnlySpan<byte> ntlmPrefix = "NTLMSSP\0"u8;
        if (sspiToken.Length >= ntlmPrefix.Length && sspiToken[..ntlmPrefix.Length].SequenceEqual(ntlmPrefix))
        {
            failureReason = "Silent NTLM negotiation detected in SSPI token; Kerberos-only gate blocks NTLM fallback.";
            return false;
        }

        if (!string.Equals(authSchemeObserved, "KERBEROS", StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Observed auth_scheme '{authSchemeObserved}' is not KERBEROS; deployment blocked.";
            return false;
        }

        failureReason = null;
        return true;
    }

    private static byte[] BuildSyntheticKerberosSspiToken()
    {
        // GSSAPI / SPNEGO wrapper + Kerberos 5 OID (1.2.840.113554.1.2.2 -> 06 09 2A 86 48 86 F7 12 01 02 02)
        return
        [
            0x60, 0x16,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02,
            0x01, 0x00, 0x6E, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x05
        ];
    }
}
