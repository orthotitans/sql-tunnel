namespace SqlTunnel.Sql.Tests;

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Sql.Tests.Harness;
using Xunit;
using Xunit.Abstractions;

[Trait("Requirement", "FWD-06")]
[Trait("Requirement", "SQL-04")]
public sealed class Fwd06HighVolumeStreamingTests(ITestOutputHelper output)
{
    public const string Full1GiBEnvVar = "SQLTUNNEL_FULL_1GIB";
    private const long DefaultLabStreamBytes = 128L * 1024 * 1024 + 1337;
    private const long Full1GiBStreamBytes = 1024L * 1024 * 1024;

    [Fact]
    public async Task Fwd06_Sql04_T01_HighVolumeStreaming_PreservesSha256IntegrityWithBoundedWorkingSet()
    {
        bool full1GiB = IsFull1GiBEnabled();
        long streamBytes = full1GiB ? Full1GiBStreamBytes : DefaultLabStreamBytes;
        StreamingQualificationResult result = await RunHighVolumeStreamingQualificationAsync(streamBytes);

        Assert.Equal(streamBytes, result.BytesUploaded);
        Assert.Equal(streamBytes, result.BytesDownloaded);
        Assert.Equal(result.UploadExpectedSha256, result.UploadServerSha256);
        Assert.Equal(result.DownloadExpectedSha256, result.DownloadClientSha256);
        Assert.True(result.NegotiatedTlsProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, result.NegotiatedAlpn);

        // Verify working set stays bounded << 250 MiB (zero unbounded buffering!)
        const long maxAllowedWorkingSetBytes = 250L * 1024 * 1024;
        Assert.True(
            result.PeakWorkingSetBytes < maxAllowedWorkingSetBytes,
            $"Peak process working set {result.PeakWorkingSetBytes / (1024.0 * 1024.0):F1} MiB exceeded 250 MiB limit.");

        output.WriteLine(
            $"FWD-06/SQL-04-T01 high-volume mTLS+STG1 streaming verified ({Full1GiBEnvVar}={full1GiB}): " +
            $"ExactBytesUp={result.BytesUploaded} B (SHA256={result.UploadServerSha256[..16]}...), " +
            $"ExactBytesDown={result.BytesDownloaded} B (SHA256={result.DownloadClientSha256[..16]}...), " +
            $"TLS={result.NegotiatedTlsProtocol}, ALPN={result.NegotiatedAlpn}, " +
            $"PeakWorkingSet={result.PeakWorkingSetBytes / (1024.0 * 1024.0):F1} MiB, " +
            $"ManagedHeapDelta={(result.ManagedMemoryAfterBytes - result.ManagedMemoryBeforeBytes) / (1024.0 * 1024.0):F2} MiB.");
    }

    [Fact]
    public async Task Fwd06_T01_InterruptedSqlTransaction_FailsWithTransportErrorAndNeverReplaysPayload()
    {
        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-no-replay");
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
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "LedgerDb"));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        // Begin uncommitted SQL transaction and insert marker before link loss
        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmBeginXact));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload("INSERT_MARKER TX-IN-FLIGHT-001"));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        // Simulate VPN disconnect mid-transaction!
        harness.AbortActiveTunnels();

        // Client attempting to commit MUST fail with transport error / EOF (never silently resumed or replayed!)
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.TransactionManager, TdsProtocol.BuildTransactionManagerPayload(TdsProtocol.TmCommitXact));
            TdsMessage? reply = await TdsProtocol.ReadMessageAsync(stream).WaitAsync(TimeSpan.FromSeconds(5));
            if (reply is null)
            {
                throw new EndOfStreamException("Tunnel transport closed on interrupted transaction.");
            }
        });

        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(5));

        // Prove gateway NEVER reconnected or replayed payload to SQL Server
        Assert.Equal(1, tdsServer.AcceptedConnectionCount);
        Assert.Equal(1, harness.TunnelConnectionsOpened);
        Assert.DoesNotContain("TX-IN-FLIGHT-001", tdsServer.CommittedMarkers);
        Assert.Contains("ABORTED:TX-IN-FLIGHT-001", tdsServer.RolledBackMarkers);
        Assert.Equal(0, harness.GatewaySessions.ActiveCount);

        // New SQL connection after transport recovery succeeds cleanly (FWD-07)
        using var tcpNew = new TcpClient();
        await tcpNew.ConnectAsync(tunnelEp.Address, tunnelEp.Port);
        await using NetworkStream streamNew = tcpNew.GetStream();
        await TdsProtocol.WriteMessageAsync(streamNew, TdsPacketType.Prelogin, TdsProtocol.BuildPreloginPayload(TdsEncryptionOption.EncryptNotSup, false));
        TdsMessage? preReply = await TdsProtocol.ReadMessageAsync(streamNew);
        Assert.NotNull(preReply);
        tcpNew.Client.Shutdown(SocketShutdown.Send);
        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, tdsServer.AcceptedConnectionCount);
    }

    /// <summary>
    /// Parameterized high-volume streaming qualification helper supporting 128 MiB CI runs and 1 GiB (1073741824 bytes) extended runs.
    /// </summary>
    public static async Task<StreamingQualificationResult> RunHighVolumeStreamingQualificationAsync(long totalBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(totalBytes, 0L);

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        long managedBefore = GC.GetTotalMemory(forceFullCollection: true);
        long peakWorkingSet = Process.GetCurrentProcess().WorkingSet64;

        await using var tdsServer = new LoopbackTdsServer(TdsServerTlsMode.None);
        tdsServer.Start();

        await using var harness = new SqlTunnelLoopbackHarness(tdsServer.Endpoint.Port, routeId: "sql-bulk-stream");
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
            TdsProtocol.BuildLogin7Payload("sql-a.internal.example", "sql_lab_user", "StrongLabP@ssw0rd!", "BulkDb"));
        _ = await TdsProtocol.ReadMessageAsync(stream);

        // 1. Stream totalBytes UP as TDS BulkLoadBcp (0x07) packets using a single reusable 32 KiB buffer
        const int chunkPayloadMax = 32 * 1024 - TdsProtocol.HeaderLength;
        byte[] packetBuffer = new byte[32 * 1024];
        using var uploadHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        long remaining = totalBytes;
        long offset = 0;
        byte packetId = 1;
        long chunkCounter = 0;

        while (remaining > 0)
        {
            int take = (int)Math.Min(chunkPayloadMax, remaining);
            Span<byte> payloadSpan = packetBuffer.AsSpan(TdsProtocol.HeaderLength, take);
            for (int i = 0; i < take; i++)
            {
                payloadSpan[i] = (byte)(((offset + i) * 17 + 5) & 0xFF);
            }

            uploadHasher.AppendData(payloadSpan);

            bool isLast = remaining - take == 0;
            packetBuffer[0] = (byte)TdsPacketType.BulkLoadBcp;
            packetBuffer[1] = isLast ? (byte)TdsPacketStatus.EndOfMessage : (byte)TdsPacketStatus.Normal;
            int totalPacketLen = TdsProtocol.HeaderLength + take;
            packetBuffer[2] = (byte)(totalPacketLen >> 8);
            packetBuffer[3] = (byte)(totalPacketLen & 0xFF);
            packetBuffer[4] = 0;
            packetBuffer[5] = 51;
            packetBuffer[6] = packetId++;
            packetBuffer[7] = 0;

            await stream.WriteAsync(packetBuffer.AsMemory(0, totalPacketLen));
            remaining -= take;
            offset += take;
            chunkCounter++;

            if ((chunkCounter & 0x3FF) == 0)
            {
                peakWorkingSet = Math.Max(peakWorkingSet, Process.GetCurrentProcess().WorkingSet64);
            }
        }

        await stream.FlushAsync();

        TdsMessage? bulkSummaryMsg = await TdsProtocol.ReadMessageAsync(stream);
        Assert.NotNull(bulkSummaryMsg);
        (IReadOnlyList<string> summaryRows, _, _, string? bulkErr) = TdsProtocol.ParseTabularResult(bulkSummaryMsg.Payload);
        Assert.Null(bulkErr);
        string[] summaryParts = Assert.Single(summaryRows).Split(':');
        long serverReceivedBytes = long.Parse(summaryParts[0], System.Globalization.CultureInfo.InvariantCulture);
        string serverUploadSha = summaryParts[1];
        string expectedUploadSha = Convert.ToHexString(uploadHasher.GetHashAndReset());

        // 2. Stream totalBytes DOWN as TDS TabularResult (0x04) packets and hash in streaming fashion
        await TdsProtocol.WriteMessageAsync(stream, TdsPacketType.SqlBatch, TdsProtocol.BuildSqlBatchPayload($"STREAM_DOWN {totalBytes}"));

        using var downloadHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var expectedDownHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] expectedChunk = new byte[chunkPayloadMax];
        long downloadedBytes = 0;
        long downChunkCounter = 0;

        while (true)
        {
            TdsPacket? pkt = await TdsProtocol.ReadPacketAsync(stream);
            Assert.NotNull(pkt);
            Assert.Equal(TdsPacketType.TabularResult, pkt.Type);

            downloadHasher.AppendData(pkt.Payload);
            for (int i = 0; i < pkt.Payload.Length; i++)
            {
                expectedChunk[i] = (byte)(((downloadedBytes + i) * 31 + 17) & 0xFF);
            }

            expectedDownHasher.AppendData(expectedChunk.AsSpan(0, pkt.Payload.Length));
            downloadedBytes += pkt.Payload.Length;
            downChunkCounter++;

            if ((downChunkCounter & 0x3FF) == 0)
            {
                peakWorkingSet = Math.Max(peakWorkingSet, Process.GetCurrentProcess().WorkingSet64);
            }

            if ((pkt.Status & TdsPacketStatus.EndOfMessage) != 0)
            {
                break;
            }
        }

        string actualDownSha = Convert.ToHexString(downloadHasher.GetHashAndReset());
        string expectedDownSha = Convert.ToHexString(expectedDownHasher.GetHashAndReset());

        tcp.Client.Shutdown(SocketShutdown.Send);
        await harness.WaitForAllSessionsSettledAsync(TimeSpan.FromSeconds(10));

        peakWorkingSet = Math.Max(peakWorkingSet, Process.GetCurrentProcess().WorkingSet64);
        long managedAfter = GC.GetTotalMemory(forceFullCollection: true);

        Assert.Equal(0, harness.GatewaySessions.ActiveCount);
        Assert.True(harness.GatewaySessions.TotalBytesUp >= totalBytes);
        Assert.True(harness.GatewaySessions.TotalBytesDown >= totalBytes);

        return new StreamingQualificationResult(
            serverReceivedBytes,
            downloadedBytes,
            expectedUploadSha,
            serverUploadSha,
            expectedDownSha,
            actualDownSha,
            peakWorkingSet,
            managedBefore,
            managedAfter,
            harness.LastNegotiatedTlsProtocol,
            harness.LastNegotiatedAlpn);
    }

    private static bool IsFull1GiBEnabled()
    {
        string? raw = Environment.GetEnvironmentVariable(Full1GiBEnvVar);
        return string.Equals(raw?.Trim(), "1", StringComparison.Ordinal) ||
               string.Equals(raw?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
    }

    public sealed record StreamingQualificationResult(
        long BytesUploaded,
        long BytesDownloaded,
        string UploadExpectedSha256,
        string UploadServerSha256,
        string DownloadExpectedSha256,
        string DownloadClientSha256,
        long PeakWorkingSetBytes,
        long ManagedMemoryBeforeBytes,
        long ManagedMemoryAfterBytes,
        SslProtocols? NegotiatedTlsProtocol,
        string? NegotiatedAlpn);
}
