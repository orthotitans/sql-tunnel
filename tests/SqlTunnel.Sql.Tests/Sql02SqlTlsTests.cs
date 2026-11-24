namespace SqlTunnel.Sql.Tests;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Data.SqlClient;
using SqlTunnel.Sql.Tests.Harness;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "SQL-02")]
public sealed class Sql02SqlTlsTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Sql02_InnerSqlTlsInsideTunnel_PassesClientHelloServerHelloAndAppDataUntouched()
    {
        using var sqlPki = new SqlServerPkiFixture("sql-a.internal.example");

        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.Tds74PreloginTls, sqlPki.ServerCert);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(
            tdsServer.Endpoint.Port,
            routeId: "sql-tls-a",
            captureWireBytes: true);
        IPEndPoint tunnelEp = await harness.StartAsync();

        using var tcp = new TcpClient();
        tcp.NoDelay = true;
        await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
        await using NetworkStream netStream = tcp.GetStream();

        // 1. TDS Prelogin negotiating ENCRYPT_ON
        byte[] prelogin = TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptOn, marsEnabled: false);
        await TdsProtocol.WriteMessageAsync(netStream, TdsPacketType.Prelogin, prelogin);
        TdsMessage? preResp = await TdsProtocol.ReadMessageAsync(netStream);
        Assert.NotNull(preResp);
        TdsPreloginInfo preInfo = TdsProtocol.ParsePreloginPayload(preResp.Payload);
        Assert.Equal(TdsEncryptionOption.EncryptOn, preInfo.Encryption);

        // 2. Inner real SslStream handshake (TDS 7.4 Prelogin-wrapped TLS) validating HostNameInCertificate
        var preloginTlsWrapper = new TdsPreloginTlsStream(netStream, isServer: false);
        await using var innerSsl = new SslStream(
            preloginTlsWrapper,
            leaveInnerStreamOpen: false,
            (_, cert, _, _) => ValidateSqlServerCertificate(
                cert,
                sqlPki.RootCa,
                expectedHostName: "sql-a.internal.example",
                trustServerCertificate: false));

        await innerSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "sql-a.internal.example",
            EnabledSslProtocols = SslProtocols.Tls12,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });
        preloginTlsWrapper.CompleteHandshake();

        Assert.True(innerSsl.IsAuthenticated);
        Assert.True(innerSsl.SslProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);

        // 3. Exchange encrypted SQL Login7 & Batch inside inner TLS (which rides inside outer mTLS tunnel!)
        byte[] login7 = TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "FinanceDb");
        await TdsProtocol.WriteMessageAsync(innerSsl, TdsPacketType.Login7, login7);
        TdsMessage? loginAck = await TdsProtocol.ReadMessageAsync(innerSsl);
        Assert.NotNull(loginAck);
        (_, ushort loginDone, _, string? loginErr) = TdsProtocol.ParseTabularResult(loginAck.Payload);
        Assert.Null(loginErr);
        Assert.Equal(TdsProtocol.DoneFinal, loginDone);

        await TdsProtocol.WriteMessageAsync(innerSsl, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT @@VERSION"));
        TdsMessage? queryResp = await TdsProtocol.ReadMessageAsync(innerSsl);
        Assert.NotNull(queryResp);
        (IReadOnlyList<string> rows, _, _, _) = TdsProtocol.ParseTabularResult(queryResp.Payload);
        Assert.Single(rows);

        tcp.Client.Shutdown(SocketShutdown.Send);
        await harness.WaitForAllSessionsSettledAsync();

        // 4. Inspect wire bytes relayed through the gateway: prove ClientHello, ServerHello, and ApplicationData
        //    traversed the tunnel untouched (outer gateway never terminated or modified inner SQL TLS!).
        byte[] upBytes = harness.GetCapturedClientToTargetBytes();
        byte[] downBytes = harness.GetCapturedTargetToClientBytes();

        Assert.True(ContainsTlsHandshakeRecord(upBytes, handshakeType: 0x01), "Expected inner TLS ClientHello record (0x16 0x03 .. 0x01) in tunneled client->server bytes.");
        Assert.True(ContainsTlsHandshakeRecord(downBytes, handshakeType: 0x02), "Expected inner TLS ServerHello record (0x16 0x03 .. 0x02) in tunneled server->client bytes.");
        Assert.True(ContainsTlsRecordType(upBytes, recordType: 0x17), "Expected inner TLS ApplicationData record (0x17) in tunneled client->server bytes.");
        Assert.True(ContainsTlsRecordType(downBytes, recordType: 0x17), "Expected inner TLS ApplicationData record (0x17) in tunneled server->client bytes.");

        // Ensure plaintext SQL query never leaked outside inner TLS onto the tunnel wire
        byte[] queryUtf16 = System.Text.Encoding.Unicode.GetBytes("SELECT @@VERSION");
        Assert.Equal(-1, upBytes.AsSpan().IndexOf(queryUtf16));

        output.WriteLine($"SQL-02 verified: OuterTLS={harness.LastNegotiatedTlsProtocol}, InnerSqlTLS={innerSsl.SslProtocol}, HostNameInCertificate=sql-a.internal.example");
    }

    [Fact]
    public async Task Sql02_T01_HostnameMismatchAndUntrustedSqlCert_FailClosedThroughTunnel()
    {
        using var sqlPki = new SqlServerPkiFixture("sql-a.internal.example");
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.Tds74PreloginTls, sqlPki.ServerCert);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-tls-neg");
        IPEndPoint tunnelEp = await harness.StartAsync();

        // Case A: HostNameInCertificate mismatch ("wrong-sql.internal.example" vs cert SAN "sql-a.internal.example")
        await Assert.ThrowsAsync<AuthenticationException>(async () =>
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream net = tcp.GetStream();

            await TdsProtocol.WriteMessageAsync(net, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptOn, false));
            _ = await TdsProtocol.ReadMessageAsync(net);

            var wrapper = new TdsPreloginTlsStream(net, isServer: false);
            await using var ssl = new SslStream(
                wrapper,
                false,
                (_, cert, _, _) => ValidateSqlServerCertificate(
                    cert,
                    sqlPki.RootCa,
                    expectedHostName: "wrong-sql.internal.example",
                    trustServerCertificate: false));

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "wrong-sql.internal.example",
                EnabledSslProtocols = SslProtocols.Tls12,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });
        });

        // Case B: Untrusted SQL Server Root CA when TrustServerCertificate=False
        using var rogueSqlPki = new SqlServerPkiFixture("sql-a.internal.example");
        await Assert.ThrowsAsync<AuthenticationException>(async () =>
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream net = tcp.GetStream();

            await TdsProtocol.WriteMessageAsync(net, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptOn, false));
            _ = await TdsProtocol.ReadMessageAsync(net);

            var wrapper = new TdsPreloginTlsStream(net, isServer: false);
            await using var ssl = new SslStream(
                wrapper,
                false,
                (_, cert, _, _) => ValidateSqlServerCertificate(
                    cert,
                    rogueSqlPki.RootCa, // different root CA
                    expectedHostName: "sql-a.internal.example",
                    trustServerCertificate: false));

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "sql-a.internal.example",
                EnabledSslProtocols = SslProtocols.Tls12,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });
        });

        await harness.WaitForAllSessionsSettledAsync();
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
    }

    [Theory]
    [InlineData("Server=127.0.0.1,14331;Database=AppDb;Encrypt=True;TrustServerCertificate=True;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;", "TrustServerCertificate=True")]
    [InlineData("Server=127.0.0.1,14331;Database=AppDb;Encrypt=False;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;", "Encrypt")]
    [InlineData("Server=127.0.0.1,14331;Database=AppDb;Encrypt=True;TrustServerCertificate=False;Integrated Security=True;", "HostNameInCertificate")]
    public void Sql02_ConnectionStringPolicy_RejectsTrustServerCertificateTrue_Unencrypted_OrMissingHostnameVerification(
        string unsafeConnectionString,
        string expectedFailureReason)
    {
        var builder = new SqlConnectionStringBuilder(unsafeConnectionString);
        bool isApproved = ValidateTunnelSqlClientPolicy(
            builder,
            sqlExpectedServerName: "sql-a.internal.example",
            out string? failureReason);

        Assert.False(isApproved);
        Assert.NotNull(failureReason);
        Assert.Contains(expectedFailureReason, failureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sql02_ConnectionStringPolicy_AcceptsMandatoryEncryptWithHostNameInCertificate()
    {
        string safe = "Server=127.0.0.1,14331;Database=AppDb;Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql-a.internal.example;Integrated Security=True;";
        var builder = new SqlConnectionStringBuilder(safe);

        bool isApproved = ValidateTunnelSqlClientPolicy(
            builder,
            sqlExpectedServerName: "sql-a.internal.example",
            out string? failureReason);

        Assert.True(isApproved, failureReason);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, builder.Encrypt);
        Assert.False(builder.TrustServerCertificate);
        Assert.Equal("sql-a.internal.example", builder.HostNameInCertificate);
    }

    private static bool ValidateTunnelSqlClientPolicy(
        SqlConnectionStringBuilder builder,
        string? sqlExpectedServerName,
        out string? failureReason)
    {
        if (builder.TrustServerCertificate)
        {
            failureReason = "TrustServerCertificate=True is prohibited by SQL-02.";
            return false;
        }

        if (builder.Encrypt == SqlConnectionEncryptOption.Optional)
        {
            failureReason = "Encrypt must be Mandatory/Strict (True), not Optional/False.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(sqlExpectedServerName) &&
            !string.Equals(builder.HostNameInCertificate, sqlExpectedServerName, StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "HostNameInCertificate must be explicitly set to expected SQL Server identity when connecting via loopback.";
            return false;
        }

        failureReason = null;
        return true;
    }

    private static bool ValidateSqlServerCertificate(
        X509Certificate? certificate,
        X509Certificate2 trustedSqlRootCa,
        string expectedHostName,
        bool trustServerCertificate)
    {
        if (trustServerCertificate || certificate is null)
        {
            return false;
        }

        using var cert2 = new X509Certificate2(certificate);
        if (!cert2.MatchesHostname(expectedHostName, allowWildcards: false, allowCommonName: false))
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(trustedSqlRootCa);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return chain.Build(cert2);
    }

    private static bool ContainsTlsHandshakeRecord(ReadOnlySpan<byte> wireBytes, byte handshakeType)
    {
        // Searches for TLS record header [0x16, 0x03, 0x01..0x04, lenHi, lenLo, handshakeType]
        for (int i = 0; i <= wireBytes.Length - 6; i++)
        {
            if (wireBytes[i] == 0x16 &&
                wireBytes[i + 1] == 0x03 &&
                wireBytes[i + 2] >= 0x01 &&
                wireBytes[i + 2] <= 0x04 &&
                wireBytes[i + 5] == handshakeType)
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsTlsRecordType(ReadOnlySpan<byte> wireBytes, byte recordType)
    {
        for (int i = 0; i <= wireBytes.Length - 5; i++)
        {
            if (wireBytes[i] == recordType &&
                wireBytes[i + 1] == 0x03 &&
                wireBytes[i + 2] >= 0x01 &&
                wireBytes[i + 2] <= 0x04)
            {
                return true;
            }
        }

        return false;
    }

    private sealed class SqlServerPkiFixture : IDisposable
    {
        public X509Certificate2 RootCa { get; }
        public X509Certificate2 ServerCert { get; }

        public SqlServerPkiFixture(string serverDnsName)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using var caRsa = RSA.Create(2048);
            var caReq = new CertificateRequest("CN=Lab SQL Root CA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using X509Certificate2 ephCa = caReq.CreateSelfSigned(now.AddDays(-5), now.AddYears(1));
            RootCa = X509CertificateLoader.LoadPkcs12(ephCa.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

            using var srvRsa = RSA.Create(2048);
            var srvReq = new CertificateRequest($"CN={serverDnsName}", srvRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            srvReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            srvReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            srvReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(serverDnsName);
            srvReq.CertificateExtensions.Add(san.Build());

            Span<byte> serial = stackalloc byte[16];
            RandomNumberGenerator.Fill(serial);
            serial[0] &= 0x7F;
            if (serial[0] == 0)
            {
                serial[0] = 1;
            }

            using X509Certificate2 signed = srvReq.Create(RootCa, now.AddDays(-1), now.AddDays(90), serial);
            using X509Certificate2 withKey = signed.CopyWithPrivateKey(srvRsa);
            ServerCert = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
        }

        public void Dispose()
        {
            ServerCert.Dispose();
            RootCa.Dispose();
        }
    }
}
