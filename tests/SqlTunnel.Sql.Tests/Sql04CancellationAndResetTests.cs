namespace SqlTunnel.Sql.Tests;

using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Sql.Tests.Harness;
using SqlTunnel.Transport.Relay;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "SQL-04")]
public sealed class Sql04CancellationAndResetTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Sql04_TdsAttentionPacket_CancelsActiveQueryAndPreservesSession()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-attn");
        IPEndPoint tunnelEp = await harness.StartAsync();

        using var tcp = new TcpClient();
        tcp.NoDelay = true;
        await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
        await using NetworkStream stream = tcp.GetStream();

        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        await TdsProtocol.WriteMessageAsync(
            stream,
            TdsPacketType.Login7,
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "TestDb"));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        // Start a long-running query (WAITFOR DELAY)
        await TdsProtocol.WriteMessageAsync(
            stream,
            TdsPacketType.SqlBatch,
            TdsProtocol.BuildSqlBatchPayload("WAITFOR DELAY '00:00:30'"),
            spid: 51);

        // Give the batch a brief moment to reach target server, then send TDS Attention (0x06)
        await Task.Delay(50);
        await TdsProtocol.WritePacketAsync(stream, TdsPacketType.Attention, TdsPacketStatus.EndOfMessage, ReadOnlyMemory<byte>.Empty, spid: 51);

        TdsMessage? attnAck = await TdsProtocol.ReadMessageAsync(stream).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(attnAck);
        Assert.Equal(TdsPacketType.TabularResult, attnAck.Type);
        (_, ushort doneStatus, _, _) = TdsProtocol.ParseTabularResult(attnAck.Payload);
        Assert.NotEqual(0, doneStatus & TdsProtocol.DoneAttn);
        Assert.Equal(1, tdsServer.AttentionReceivedCount);

        // Session remains healthy for subsequent queries
        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT @@VERSION"), spid: 51);
        TdsMessage? verReply = await TdsProtocol.ReadMessageAsync(stream).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(verReply);
        (IReadOnlyList<string> rows, _, _, _) = TdsProtocol.ParseTabularResult(verReply.Payload);
        Assert.Single(rows);

        tcp.Client.Shutdown(SocketShutdown.Send);
        await harness.WaitForAllSessionsSettledAsync();
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);

        output.WriteLine("SQL-04 TDS Attention (0x06) verified with timely DONE_ATTN and post-cancel query reuse.");
    }

    [Fact]
    public async Task Sql04_AbruptClientReset_TearsDownRelayAndReleasesAllSessionLeases()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        var shortRelayOptions = new RelayOptions
        {
            HalfCloseDrainTimeout = TimeSpan.FromMilliseconds(500),
            StopDrainTimeout = TimeSpan.FromMilliseconds(500)
        };

        await using var harness = new SqlTunnelLoopbackHarness(
            tdsServer.Endpoint.Port,
            routeId: "sql-client-rst",
            relayOptions: shortRelayOptions);
        IPEndPoint tunnelEp = await harness.StartAsync();

        var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await clientSocket.ConnectAsync(tunnelEp);
        await using (var stream = new NetworkStream(clientSocket, ownsSocket: false))
        {
            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            await TdsProtocol.WriteMessageAsync(
                stream,
                TdsPacketType.Login7,
                TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "TestDb"));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            Assert.Equal(1, harness.GatewaySessions.ActiveCount);

            // Start long query then abruptly RST client socket without FIN/Shutdown
            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("WAITFOR DELAY '00:00:30'"));
            await Task.Delay(30);
            clientSocket.Close(timeout: 0);
        }

        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);
        Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
    }

    [Fact]
    public async Task Sql04_AbruptServerReset_PropagatesFailureAndReleasesAllSessionLeases()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None)
        {
            SimulateServerResetOnQuery = true
        };
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-srv-rst");
        IPEndPoint tunnelEp = await harness.StartAsync();

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
        await using NetworkStream stream = tcp.GetStream();

        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        await TdsProtocol.WriteMessageAsync(
            stream,
            TdsPacketType.Login7,
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "TestDb"));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("SELECT @@VERSION"));

        // Server performs abrupt Close(0) on query -> client must observe transport error or EOF promptly
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            TdsMessage? msg = await TdsProtocol.ReadMessageAsync(stream).WaitAsync(TimeSpan.FromSeconds(5));
            if (msg is null)
            {
                throw new EndOfStreamException("Connection reset propagated as EOF.");
            }
        });

        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);
    }

    [Fact]
    public async Task Sql04_SimultaneousPooledQueries_ExecuteConcurrentlyWithZeroCrossTalkOrLeaks()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        var limits = new LimitsConfig(MaxSessions: 32, MaxPending: 16, MaxPerIdentity: 32);
        await using var harness = new SqlTunnelLoopbackHarness(
            tdsServer.Endpoint.Port,
            routeId: "sql-pool",
            limits: limits);
        IPEndPoint tunnelEp = await harness.StartAsync();

        const int concurrentClients = 12;
        Task[] tasks = Enumerable.Range(0, concurrentClients).Select(async workerId =>
        {
            using var tcp = new TcpClient();
            tcp.NoDelay = true;
            await tcp.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
            await using NetworkStream stream = tcp.GetStream();

            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            await TdsProtocol.WriteMessageAsync(
                stream,
                TdsPacketType.Login7,
                TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", $"Db{workerId}"));
            _ = await TdsProtocol.ReadMessageAsync(stream);

            for (int q = 0; q < 5; q++)
            {
                string marker = $"W{workerId}-Q{q}";
                await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload($"SELECT '{marker}'"));
                TdsMessage? reply = await TdsProtocol.ReadMessageAsync(stream);
                Assert.NotNull(reply);
                (IReadOnlyList<string> rows, _, _, _) = TdsProtocol.ParseTabularResult(reply.Payload);
                Assert.Equal($"ECHO:SELECT '{marker}'", Assert.Single(rows));
            }

            tcp.Client.Shutdown(SocketShutdown.Send);
        }).ToArray();

        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(15));
        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(concurrentClients, harness.TunnelConnectionsOpened);
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);
        output.WriteLine($"SQL-04 concurrent pool verified: {concurrentClients} sessions * 5 queries, 0 leaked leases.");
    }
}
