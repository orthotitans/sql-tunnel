namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Protocol;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class ThroughputMemoryTests
{
    private const long TotalStreamBytes = 128L * 1024 * 1024;
    private const long CheckpointBytes = 32L * 1024 * 1024;
    private const double WorkingSetLimitMiB = 250.0;

    private readonly ITestOutputHelper _output;

    public ThroughputMemoryTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task Stream128MiBThroughArrayPoolRelay_MaintainsBoundedMemoryAndExactSha256()
    {
        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync();

        // Warm up one short connection so initial buffers/JIT settle before baseline measurement.
        using (Socket warmupSock = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()))
        await using (var warmupStream = new NetworkStream(warmupSock, ownsSocket: false))
        {
            byte[] warmBuf = new byte[1024];
            await warmupStream.WriteAsync(warmBuf);
            await PerformanceTunnelHarness.ReadExactAsync(warmupStream, warmBuf);
            await PerformanceTunnelHarness.CloseSocketGracefullyAsync(warmupSock, warmupStream);
        }

        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
        long allocBefore = GC.GetTotalAllocatedBytes(precise: false);
        long heapAt32MiB = heapBefore;
        long peakWorkingSetBytes = Process.GetCurrentProcess().WorkingSet64;

        using var sendHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var recvHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        byte[] sendChunk = new byte[Stg1Constants.RelayBufferSizeBytes];
        for (int i = 0; i < sendChunk.Length; i++)
        {
            sendChunk[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        long swStart = Stopwatch.GetTimestamp();

        using (Socket clientSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()))
        await using (var stream = new NetworkStream(clientSocket, ownsSocket: false))
        {
            Task writerTask = Task.Run(async () =>
            {
                long sent = 0;
                int blockIndex = 0;
                while (sent < TotalStreamBytes)
                {
                    int toSend = (int)Math.Min(sendChunk.Length, TotalStreamBytes - sent);
                    sendChunk[0] = (byte)(blockIndex & 0xFF);
                    sendChunk[1] = (byte)((blockIndex >> 8) & 0xFF);
                    sendHasher.AppendData(sendChunk.AsSpan(0, toSend));

                    await stream.WriteAsync(sendChunk.AsMemory(0, toSend)).ConfigureAwait(false);
                    sent += toSend;
                    blockIndex++;
                }

                clientSocket.Shutdown(SocketShutdown.Send);
            });

            byte[] recvBuf = new byte[Stg1Constants.RelayBufferSizeBytes];
            long received = 0;
            bool checkpointRecorded = false;
            while (received < TotalStreamBytes)
            {
                int read = await stream.ReadAsync(recvBuf);
                if (read == 0)
                {
                    break;
                }

                recvHasher.AppendData(recvBuf.AsSpan(0, read));
                received += read;

                if (!checkpointRecorded && received >= CheckpointBytes)
                {
                    checkpointRecorded = true;
                    heapAt32MiB = GC.GetTotalMemory(forceFullCollection: false);
                    long ws = Process.GetCurrentProcess().WorkingSet64;
                    if (ws > peakWorkingSetBytes)
                    {
                        peakWorkingSetBytes = ws;
                    }
                }
            }

            await writerTask;
            Assert.Equal(TotalStreamBytes, received);

            long wsAfterStream = Process.GetCurrentProcess().WorkingSet64;
            if (wsAfterStream > peakWorkingSetBytes)
            {
                peakWorkingSetBytes = wsAfterStream;
            }
        }

        TimeSpan elapsed = Stopwatch.GetElapsedTime(swStart);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        byte[] sentHash = sendHasher.GetHashAndReset();
        byte[] recvHash = recvHasher.GetHashAndReset();
        bool shaVerified = sentHash.AsSpan().SequenceEqual(recvHash);

        long allocAfter = GC.GetTotalAllocatedBytes(precise: false);
        long allocDelta = Math.Max(0, allocAfter - allocBefore);

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        long heapAfter128MiB = GC.GetTotalMemory(forceFullCollection: true);

        double totalMiB = TotalStreamBytes / (1024.0 * 1024.0);
        double totalMB = TotalStreamBytes / 1_000_000.0;
        double throughputMiBps = Math.Round(totalMiB / elapsed.TotalSeconds, 2);
        double throughputMBps = Math.Round(totalMB / elapsed.TotalSeconds, 2);
        double heapBeforeMiB = PerformanceMetricsRecorder.BytesToMiB(heapBefore);
        double heapAt32MiBMiB = PerformanceMetricsRecorder.BytesToMiB(heapAt32MiB);
        double heapAfterMiB = PerformanceMetricsRecorder.BytesToMiB(heapAfter128MiB);
        double heapGrowthMiB = Math.Round(heapAfterMiB - heapBeforeMiB, 3);
        double peakWsMiB = PerformanceMetricsRecorder.BytesToMiB(peakWorkingSetBytes);

        var metrics = new ThroughputMemoryMetrics(
            TotalBytesTransferred: TotalStreamBytes,
            ElapsedSeconds: Math.Round(elapsed.TotalSeconds, 3),
            ThroughputMiBps: throughputMiBps,
            ThroughputMBps: throughputMBps,
            GcAllocatedBytesDelta: allocDelta,
            GcAllocatedBytesPerMiB: Math.Round(allocDelta / totalMiB, 1),
            ManagedHeapBeforeMiB: heapBeforeMiB,
            ManagedHeapCheckpoint32MiBMiB: heapAt32MiBMiB,
            ManagedHeapAfter128MiBMiB: heapAfterMiB,
            ManagedHeapLinearGrowthMiB: heapGrowthMiB,
            PeakWorkingSetMiB: peakWsMiB,
            WorkingSetLimitMiB: WorkingSetLimitMiB,
            Sha256Verified: shaVerified);

        PerformanceMetricsRecorder.RecordThroughput(metrics, _output);

        _output.WriteLine(
            $"128 MiB relay: {throughputMBps:F2} MB/s ({throughputMiBps:F2} MiB/s) in {elapsed.TotalSeconds:F2}s, " +
            $"GC alloc delta={PerformanceMetricsRecorder.BytesToMiB(allocDelta):F3} MiB, " +
            $"heap before={heapBeforeMiB:F3} MiB, @32MiB={heapAt32MiBMiB:F3} MiB, after={heapAfterMiB:F3} MiB, " +
            $"peak WS={peakWsMiB:F3} MiB, SHA256={shaVerified}");

        Assert.True(shaVerified, "Echoed 128 MiB SHA-256 digest did not match sent stream.");
        Assert.Equal(0, harness.SessionRegistry.ActiveCount);
        Assert.True(peakWsMiB < WorkingSetLimitMiB, $"Peak working set {peakWsMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB limit.");
        Assert.True(heapGrowthMiB < 16.0, $"Retained managed heap grew by {heapGrowthMiB:F2} MiB across 128 MiB stream.");
    }
}
