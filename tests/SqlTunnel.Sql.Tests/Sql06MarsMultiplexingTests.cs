namespace SqlTunnel.Sql.Tests;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using SqlTunnel.Sql.Tests.Harness;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "SQL-06")]
public sealed class Sql06MarsMultiplexingTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Sql06_T01_MarsSmpMultiplexing_InterleavesConcurrentReadersAndMatchesDirectBaseline()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-mars-a");
        IPEndPoint tunnelEp = await harness.StartAsync();

        // 1. Direct TCP baseline
        MarsRunResult direct = await ExecuteMarsWorkloadAsync(tdsServer.Endpoint);

        // 2. Single tunneled TCP connection through ClientForwardingEngine -> mTLS SslStream + STG1 -> GatewayForwardingEngine
        MarsRunResult tunneled = await ExecuteMarsWorkloadAsync(tunnelEp);

        Assert.Equal(1, harness.TunnelConnectionsOpened);
        Assert.Equal(direct.RowsBySession.Count, tunneled.RowsBySession.Count);

        foreach ((ushort sid, IReadOnlyList<string> expectedRows) in direct.RowsBySession)
        {
            Assert.True(tunneled.RowsBySession.TryGetValue(sid, out IReadOnlyList<string>? actualRows));
            Assert.Equal(200, actualRows.Count);
            Assert.Equal(expectedRows, actualRows);
        }

        // Verify real interleaving occurred across SMP sessions on the wire (no head-of-line serialization)
        Assert.True(
            tunneled.InterleaveTransitions >= 3,
            $"Expected interleaved SMP DATA frames across SIDs, observed only {tunneled.InterleaveTransitions} transitions.");

        await harness.WaitForAllSessionsSettledAsync();
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.Equal(0, harness.ClientSessions.ActiveCount);

        output.WriteLine(
            $"SQL-06 verified: 3 concurrent MARS SMP sessions over 1 tunnel connection, " +
            $"interleaveTransitions={tunneled.InterleaveTransitions}, 200 rows/session matched direct baseline.");
    }

    private static async Task<MarsRunResult> ExecuteMarsWorkloadAsync(IPEndPoint endpoint)
    {
        using var tcp = new TcpClient();
        tcp.NoDelay = true;
        await tcp.ConnectAsync(endpoint.Address, endpoint.Port);
        await using NetworkStream stream = tcp.GetStream();

        // 1. Prelogin with MARS enabled
        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, marsEnabled: true));
        TdsMessage? preReply = await TdsProtocol.ReadMessageAsync(stream);
        Assert.NotNull(preReply);
        TdsPreloginInfo preInfo = TdsProtocol.ParsePreloginPayload(preReply.Payload);
        Assert.True(preInfo.MarsEnabled);

        // 2. Login7
        await TdsProtocol.WriteMessageAsync(
            stream,
            TdsPacketType.Login7,
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "MarsDb"));
        TdsMessage? loginReply = await TdsProtocol.ReadMessageAsync(stream);
        Assert.NotNull(loginReply);
        (_, ushort loginDone, _, string? loginErr) = TdsProtocol.ParseTabularResult(loginReply.Payload);
        Assert.Null(loginErr);
        Assert.Equal(TdsProtocol.DoneFinal, loginDone);

        // 3. Open 3 MARS SMP sessions (SID 1, 2, 3) on the single TCP connection
        ushort[] sessionIds = [1, 2, 3];
        string[] tags = ["ALPHA", "BETA", "GAMMA"];

        foreach (ushort sid in sessionIds)
        {
            await TdsProtocol.WriteSmpFrameAsync(stream, new SmpFrame(SmpFlags.Syn, sid, 0, 4, []));
            SmpFrame? ack = await TdsProtocol.ReadSmpFrameAsync(stream);
            Assert.NotNull(ack);
            Assert.Equal(SmpFlags.Ack, ack.Flags);
            Assert.Equal(sid, ack.SessionId);
        }

        // 4. Send 3 concurrent MARS_STREAM queries and demultiplex interleaved SMP DATA responses
        var buffers = new ConcurrentDictionary<ushort, MemoryStream>();
        var completedSids = new ConcurrentDictionary<ushort, TaskCompletionSource<IReadOnlyList<string>>>();
        foreach (ushort sid in sessionIds)
        {
            buffers[sid] = new MemoryStream();
            completedSids[sid] = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        int interleaveTransitions = 0;
        ushort lastSid = 0;

        Task readerTask = Task.Run(async () =>
        {
            int finished = 0;
            while (finished < sessionIds.Length)
            {
                SmpFrame? frame = await TdsProtocol.ReadSmpFrameAsync(stream);
                if (frame is null)
                {
                    break;
                }

                if ((frame.Flags & SmpFlags.Data) == 0)
                {
                    continue;
                }

                if (lastSid != 0 && lastSid != frame.SessionId)
                {
                    interleaveTransitions++;
                }

                lastSid = frame.SessionId;
                MemoryStream ms = buffers[frame.SessionId];
                ms.Write(frame.Payload, 0, frame.Payload.Length);

                // Check if a complete TDS packet has been reassembled for this SID
                if (ms.Length >= TdsProtocol.HeaderLength)
                {
                    byte[] currentBytes = ms.GetBuffer();
                    int expectedTotal = (currentBytes[2] << 8) | currentBytes[3];
                    if (ms.Length >= expectedTotal)
                    {
                        using var pktStream = new MemoryStream(ms.ToArray());
                        TdsMessage? msg = await TdsProtocol.ReadMessageAsync(pktStream);
                        if (msg is not null)
                        {
                            (IReadOnlyList<string> rows, ushort doneStatus, ulong count, string? err) = TdsProtocol.ParseTabularResult(msg.Payload);
                            Assert.Null(err);
                            Assert.Equal(200UL, count);
                            Assert.NotEqual(0, doneStatus & TdsProtocol.DoneCount);
                            completedSids[frame.SessionId].TrySetResult(rows);
                            finished++;
                        }
                    }
                }
            }
        });

        using var writeLock = new SemaphoreSlim(1, 1);
        Task[] senders = sessionIds.Select((sid, idx) => Task.Run(async () =>
        {
            byte[] batch = TdsProtocol.BuildSqlBatchPayload($"MARS_STREAM {tags[idx]} 200 2");
            byte[] tdsPkt = TdsProtocol.EncodePacket(TdsPacketType.SqlBatch, TdsPacketStatus.EndOfMessage, batch, spid: sid);
            await writeLock.WaitAsync();
            try
            {
                await TdsProtocol.WriteSmpFrameAsync(stream, new SmpFrame(SmpFlags.Data, sid, 1, 4, tdsPkt));
            }
            finally
            {
                writeLock.Release();
            }
        })).ToArray();

        await Task.WhenAll(senders);
        await readerTask.WaitAsync(TimeSpan.FromSeconds(15));

        var results = new Dictionary<ushort, IReadOnlyList<string>>();
        foreach (ushort sid in sessionIds)
        {
            results[sid] = await completedSids[sid].Task.WaitAsync(TimeSpan.FromSeconds(2));
            await buffers[sid].DisposeAsync();
        }

        // 5. Close SMP sessions cleanly with FIN -> FIN|ACK
        foreach (ushort sid in sessionIds)
        {
            await TdsProtocol.WriteSmpFrameAsync(stream, new SmpFrame(SmpFlags.Fin, sid, 2, 4, []));
            SmpFrame? finAck = await TdsProtocol.ReadSmpFrameAsync(stream);
            Assert.NotNull(finAck);
            Assert.True((finAck.Flags & (SmpFlags.Fin | SmpFlags.Ack)) == (SmpFlags.Fin | SmpFlags.Ack));
        }

        tcp.Client.Shutdown(SocketShutdown.Send);
        return new MarsRunResult(results, interleaveTransitions);
    }

    private sealed record MarsRunResult(
        IReadOnlyDictionary<ushort, IReadOnlyList<string>> RowsBySession,
        int InterleaveTransitions);
}
