namespace SqlTunnel.Sql.Tests;

using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using SqlTunnel.Sql.Tests.Harness;
using SqlTunnel.TestFixtures;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "SQL-01")]
public sealed class Sql01TransparencyTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Sql01_EndToEndTdsSession_TransactionsAndLargeRowset_AreBitForBitTransparentThroughTunnel()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(
            tdsServer.Endpoint.Port,
            routeId: "sql-named-inst",
            captureWireBytes: true);
        IPEndPoint tunnelEp = await harness.StartAsync();

        // 1. Direct baseline run
        TdsWorkloadTranscript directTranscript = await ExecuteFullWorkloadAsync(tdsServer.Endpoint, "DIRECT-MARKER");

        // 2. Tunneled run through ClientForwardingEngine -> mTLS SslStream + STG1 -> GatewayForwardingEngine -> TCP target
        TdsWorkloadTranscript tunneledTranscript = await ExecuteFullWorkloadAsync(tunnelEp, "TUNNEL-MARKER");

        Assert.True(harness.LastNegotiatedTlsProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal("sqltunnel/1", harness.LastNegotiatedAlpn);
        Assert.Equal(1, harness.TunnelConnectionsOpened);

        // Verify functional equivalence with direct baseline
        Assert.Equal(directTranscript.VersionRow, tunneledTranscript.VersionRow);
        Assert.Equal(5000, tunneledTranscript.LargeRowset.Count);
        Assert.Equal(directTranscript.LargeRowset, tunneledTranscript.LargeRowset);
        Assert.Equal(directTranscript.OutboundWireBytes.Length, tunneledTranscript.OutboundWireBytes.Length);
        Assert.Equal(directTranscript.InboundWireBytes.Length, tunneledTranscript.InboundWireBytes.Length);
        Assert.Equal(SHA256.HashData(directTranscript.InboundWireBytes), SHA256.HashData(tunneledTranscript.InboundWireBytes));

        // Verify bit-for-bit transparency through outer mTLS + STG1 + 32 KiB relay (zero TDS packet modification/replay)
        byte[] capturedUp = harness.GetCapturedClientToTargetBytes();
        byte[] capturedDown = harness.GetCapturedTargetToClientBytes();
        Assert.Equal(tunneledTranscript.OutboundWireBytes, capturedUp);
        Assert.Equal(tunneledTranscript.InboundWireBytes, capturedDown);

        // Verify transaction commit and rollback semantics reached target cleanly
        Assert.Contains("COMMIT:DIRECT-MARKER", tdsServer.CommittedMarkers);
        Assert.Contains("COMMIT:TUNNEL-MARKER", tdsServer.CommittedMarkers);
        Assert.Contains("ROLLBACK:TUNNEL-MARKER", tdsServer.RolledBackMarkers);
        Assert.DoesNotContain("ROLLBACK:TUNNEL-MARKER", tdsServer.CommittedMarkers);

        await harness.WaitForAllSessionsSettledAsync();
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);
        Assert.Equal(capturedUp.Length, harness.GatewaySessions.TotalBytesUp);
        Assert.Equal(capturedDown.Length, harness.GatewaySessions.TotalBytesDown);

        output.WriteLine(
            $"SQL-01 verified: TLS={harness.LastNegotiatedTlsProtocol}, ALPN={harness.LastNegotiatedAlpn}, " +
            $"Up={capturedUp.Length} bytes, Down={capturedDown.Length} bytes, LargeRows={tunneledTranscript.LargeRowset.Count}");
    }

    [Fact]
    public async Task Sql01_T01_FixedPortNamedInstanceMapping_ConnectsWithoutSqlBrowserUdp()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-inst-01");
        IPEndPoint mappedEp = await harness.StartAsync();

        // Explicit fixed port loopback endpoint: no UDP 1434 SQL Browser discovery needed.
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(mappedEp.Address, mappedEp.Port);
        await using NetworkStream stream = tcp.GetStream();

        byte[] prelogin = TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, marsEnabled: false, instanceName: "NAMED01");
        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, prelogin);
        TdsMessage? preloginReply = await TdsProtocol.ReadMessageAsync(stream);
        Assert.NotNull(preloginReply);
        Assert.Equal(TdsPacketType.TabularResult, preloginReply.Type);

        tcp.Client.Shutdown(SocketShutdown.Send);
        await harness.WaitForAllSessionsSettledAsync();
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
    }

    [Fact]
    public async Task LocalDb_AvailabilityProbe_ExecutesLiveSelectVersionWhenAvailable()
    {
        bool available = await IsolatedSqlFixture.IsLocalDbAvailableAsync();
        if (!available)
        {
            output.WriteLine("MSSQLLocalDB is not reachable in this environment; live LocalDB SELECT @@VERSION skipped cleanly.");
            return;
        }

        await using var conn = new SqlConnection(IsolatedSqlFixture.BuildLocalDbConnectionString());
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT @@VERSION";
        object? result = await cmd.ExecuteScalarAsync();
        string? version = result as string;
        Assert.False(string.IsNullOrWhiteSpace(version));
        Assert.Contains("Microsoft SQL Server", version, StringComparison.OrdinalIgnoreCase);
        output.WriteLine($"Live MSSQLLocalDB verified: {version.Split('\n')[0].Trim()}");
    }

    private static async Task<TdsWorkloadTranscript> ExecuteFullWorkloadAsync(IPEndPoint target, string markerPrefix)
    {
        using var tcp = new TcpClient();
        tcp.NoDelay = true;
        await tcp.ConnectAsync(target.Address, target.Port);
        await using NetworkStream stream = tcp.GetStream();

        using var outWire = new MemoryStream();
        using var inWire = new MemoryStream();

        async Task SendAsync(TdsPacketType type, byte[] payload)
        {
            byte[] packet = TdsProtocol.EncodePacket(type, TdsPacketStatus.EndOfMessage, payload);
            outWire.Write(packet);
            await stream.WriteAsync(packet);
            await stream.FlushAsync();
        }

        async Task<TdsMessage> ReceiveAsync()
        {
            TdsMessage? msg = await TdsProtocol.ReadMessageAsync(stream);
            Assert.NotNull(msg);
            inWire.Write(msg.RawWireBytes);
            return msg;
        }

        // Prelogin
        await SendAsync(TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
        TdsMessage preResp = await ReceiveAsync();
        Assert.Equal(TdsPacketType.TabularResult, preResp.Type);

        // Login7
        await SendAsync(
            TdsPacketType.Login7,
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "TestDb"));
        TdsMessage loginResp = await ReceiveAsync();
        (_, ushort loginDoneStatus, _, string? loginErr) = TdsProtocol.ParseTabularResult(loginResp.Payload);
        Assert.Null(loginErr);
        Assert.Equal(TdsProtocol.DoneFinal, loginDoneStatus);

        // SELECT @@VERSION
        await SendAsync(TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT @@VERSION"));
        TdsMessage verMsg = await ReceiveAsync();
        (IReadOnlyList<string> verRows, _, _, _) = TdsProtocol.ParseTabularResult(verMsg.Payload);
        string versionRow = Assert.Single(verRows);

        // Transaction COMMIT
        await SendAsync(TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmBeginXact));
        _ = await ReceiveAsync();
        await SendAsync(TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload($"INSERT_MARKER COMMIT:{markerPrefix}"));
        _ = await ReceiveAsync();
        await SendAsync(TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmCommitXact));
        _ = await ReceiveAsync();

        // Transaction ROLLBACK
        await SendAsync(TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmBeginXact));
        _ = await ReceiveAsync();
        await SendAsync(TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload($"INSERT_MARKER ROLLBACK:{markerPrefix}"));
        _ = await ReceiveAsync();
        await SendAsync(TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmRollbackXact));
        _ = await ReceiveAsync();

        // Large multi-packet rowset (5,000 rows > 250 KiB spanning >60 TDS packets)
        await SendAsync(TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT LARGE_ROWSET 5000"));
        TdsMessage largeMsg = await ReceiveAsync();
        (IReadOnlyList<string> largeRows, ushort doneStatus, ulong rowCount, _) = TdsProtocol.ParseTabularResult(largeMsg.Payload);
        Assert.Equal((ulong)5000, rowCount);
        Assert.Equal(TdsProtocol.DoneCount, doneStatus & TdsProtocol.DoneCount);

        tcp.Client.Shutdown(SocketShutdown.Send);
        return new TdsWorkloadTranscript(versionRow, largeRows, outWire.ToArray(), inWire.ToArray());
    }

    private sealed record TdsWorkloadTranscript(
        string VersionRow,
        IReadOnlyList<string> LargeRowset,
        byte[] OutboundWireBytes,
        byte[] InboundWireBytes);
}
