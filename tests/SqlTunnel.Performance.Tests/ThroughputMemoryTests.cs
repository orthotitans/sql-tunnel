namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using SqlTunnel.Core.Protocol;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class ThroughputMemoryTests
{
    public const string Full1GiBEnvVar = "SQLTUNNEL_FULL_1GIB";
    private const long DefaultSingleStreamBytes = 32L * 1024 * 1024;
    private const long DefaultTenStreamTotalBytes = 30L * 1024 * 1024;
    private const long Full1GiBBytes = 1024L * 1024 * 1024;
    private const int BenchmarkRuns = 3;
    private const double WorkingSetLimitMiB = 250.0;
    private const double IdleWorkingSetLimitMiB = 100.0;
    private const double ColdStartP95LimitMs = 5000.0;
    // Single-host loopback regression floors (ADR-15: 2-host 1 GbE G4 gate remains >=90% comparable baseline).
    // Localhost unencrypted loopback spikes up to ~560 MiB/s (1-stream) and ~2,340 MiB/s (10-stream), so
    // ratio alone fluctuates around ~0.18-0.38 even when tunnel throughput hits 104-456 MiB/s; pair 0.15
    // loopback ratio floor with explicit 1-GiB absolute mTLS throughput floors above the 76.43 MiB/s baseline.
    private const double MinLoopbackTunneledToDirectRatio = 0.15;
    private const double MinFull1GiBSingleStreamMiBps = 80.0;
    private const double MinFull1GiBTenStreamMiBps = 220.0;

    private readonly ITestOutputHelper _output;

    public ThroughputMemoryTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task ThroughputComparison_DirectVsEncryptedMtls_1And10Streams_3Runs_MaintainsBoundedMemoryAndExactSha256()
    {
        bool full1GiB = IsFull1GiBEnabled();
        long singleStreamBytes = full1GiB ? Full1GiBBytes : DefaultSingleStreamBytes;
        long tenStreamTotalBytes = full1GiB ? Full1GiBBytes : DefaultTenStreamTotalBytes;

        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: 100,
            maxPending: 200,
            maxPerIdentity: 50);

        // Warm both direct and encrypted mTLS tunneled paths (1-stream and 10-stream) so JIT,
        // SChannel session caches, ThreadPool workers, and ArrayPools settle before timing.
        await RunMultiStreamEchoAsync(harness.EchoEndpoint, streamCount: 1, bytesPerStream: 64 * 1024);
        await RunMultiStreamEchoAsync(harness.GetMappingEndpoint(), streamCount: 1, bytesPerStream: 64 * 1024);
        await RunMultiStreamEchoAsync(harness.EchoEndpoint, streamCount: 10, bytesPerStream: 64 * 1024);
        await RunMultiStreamEchoAsync(harness.GetMappingEndpoint(), streamCount: 10, bytesPerStream: 64 * 1024);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        ThroughputComparisonModeMetrics oneStreamMetrics = await RunComparisonModeAsync(
            harness,
            simultaneousStreams: 1,
            totalBytesPerRun: singleStreamBytes,
            runs: BenchmarkRuns);

        ThroughputComparisonModeMetrics tenStreamMetrics = await RunComparisonModeAsync(
            harness,
            simultaneousStreams: 10,
            totalBytesPerRun: tenStreamTotalBytes,
            runs: BenchmarkRuns);

        Assert.True(harness.LastNegotiatedTlsProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, harness.LastNegotiatedAlpn);
        Assert.True(harness.MtlsHandshakesCompleted >= 33, $"Expected >= 33 mTLS handshakes, got {harness.MtlsHandshakesCompleted}.");

        var metrics = new ThroughputMemoryMetrics(
            Full1GiBMode: full1GiB,
            TlsProtocol: harness.LastNegotiatedTlsProtocol.ToString()!,
            NegotiatedAlpn: harness.LastNegotiatedAlpn!,
            WorkingSetLimitMiB: WorkingSetLimitMiB,
            SingleStream: oneStreamMetrics,
            TenStreams: tenStreamMetrics);

        PerformanceMetricsRecorder.RecordThroughput(metrics, _output);

        _output.WriteLine(
            $"1-Stream ({singleStreamBytes / (1024.0 * 1024.0):F1} MiB x {BenchmarkRuns}): " +
            $"Direct median={oneStreamMetrics.DirectMedianMiBps:F2} MiB/s, " +
            $"mTLS Tunneled median={oneStreamMetrics.TunneledMtlsMedianMiBps:F2} MiB/s, " +
            $"Ratio={oneStreamMetrics.TunneledToDirectRatio:P2}, " +
            $"PeakWS={oneStreamMetrics.PeakWorkingSetMiB:F2} MiB, HeapGrowth={oneStreamMetrics.ManagedHeapGrowthMiB:F3} MiB");

        _output.WriteLine(
            $"10-Streams ({tenStreamTotalBytes / (1024.0 * 1024.0):F1} MiB x {BenchmarkRuns}): " +
            $"Direct median={tenStreamMetrics.DirectMedianMiBps:F2} MiB/s, " +
            $"mTLS Tunneled median={tenStreamMetrics.TunneledMtlsMedianMiBps:F2} MiB/s, " +
            $"Ratio={tenStreamMetrics.TunneledToDirectRatio:P2}, " +
            $"PeakWS={tenStreamMetrics.PeakWorkingSetMiB:F2} MiB, HeapGrowth={tenStreamMetrics.ManagedHeapGrowthMiB:F3} MiB");

        Assert.True(oneStreamMetrics.Sha256Verified);
        Assert.True(tenStreamMetrics.Sha256Verified);
        Assert.True(
            oneStreamMetrics.TunneledToDirectRatio >= MinLoopbackTunneledToDirectRatio,
            $"1-stream ratio {oneStreamMetrics.TunneledToDirectRatio:F4} regressed below {MinLoopbackTunneledToDirectRatio:F2}.");
        Assert.True(
            tenStreamMetrics.TunneledToDirectRatio >= MinLoopbackTunneledToDirectRatio,
            $"10-stream ratio {tenStreamMetrics.TunneledToDirectRatio:F4} regressed below {MinLoopbackTunneledToDirectRatio:F2}.");
        if (full1GiB)
        {
            Assert.True(
                oneStreamMetrics.TunneledMtlsMedianMiBps >= MinFull1GiBSingleStreamMiBps,
                $"1-stream 1-GiB mTLS median {oneStreamMetrics.TunneledMtlsMedianMiBps:F2} MiB/s regressed below {MinFull1GiBSingleStreamMiBps:F1} MiB/s.");
            Assert.True(
                tenStreamMetrics.TunneledMtlsMedianMiBps >= MinFull1GiBTenStreamMiBps,
                $"10-stream 1-GiB mTLS median {tenStreamMetrics.TunneledMtlsMedianMiBps:F2} MiB/s regressed below {MinFull1GiBTenStreamMiBps:F1} MiB/s.");
        }
        Assert.Equal(0, harness.SessionRegistry.ActiveCount);
        Assert.Equal(0, harness.ActiveTrackedGatewayTaskCount);
        Assert.Equal(0, harness.ActiveTrackedEchoTaskCount);
        Assert.True(oneStreamMetrics.PeakWorkingSetMiB < WorkingSetLimitMiB, $"1-stream peak WS {oneStreamMetrics.PeakWorkingSetMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB.");
        Assert.True(tenStreamMetrics.PeakWorkingSetMiB < WorkingSetLimitMiB, $"10-stream peak WS {tenStreamMetrics.PeakWorkingSetMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB.");
        Assert.True(oneStreamMetrics.ManagedHeapGrowthMiB < 16.0, $"1-stream retained heap grew by {oneStreamMetrics.ManagedHeapGrowthMiB:F3} MiB.");
        Assert.True(tenStreamMetrics.ManagedHeapGrowthMiB < 16.0, $"10-stream retained heap grew by {tenStreamMetrics.ManagedHeapGrowthMiB:F3} MiB.");
    }

    [Fact]
    [BenchmarkOrder(0)]
    public async Task ColdStart_TenStartsP95BelowFiveSeconds_AndIdleWorkingSetBelow100MiB()
    {
        const int coldStarts = 10;
        var startupMs = new List<double>(coldStarts);
        double idleWorkingSetMiB = 0;
        double idleManagedHeapMiB = 0;

        using var sharedPki = new SqlTunnel.TestFixtures.FakePkiFixture();

        for (int i = 0; i < coldStarts; i++)
        {
            long start = Stopwatch.GetTimestamp();
            await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
                maxSessions: 100,
                maxPending: 200,
                maxPerIdentity: 20,
                sharedPki: sharedPki);

            // Readiness probe: complete 1 verified mTLS round-trip exchange through the newly bound listener.
            await RunMultiStreamEchoAsync(harness.GetMappingEndpoint(), streamCount: 1, bytesPerStream: 64);
            TimeSpan elapsed = Stopwatch.GetElapsedTime(start);
            startupMs.Add(Math.Round(elapsed.TotalMilliseconds, 2));

            await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

            if (i == coldStarts - 1)
            {
                await Task.Delay(150);
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

                using Process current = Process.GetCurrentProcess();
                current.Refresh();
                idleWorkingSetMiB = PerformanceMetricsRecorder.BytesToMiB(current.WorkingSet64);
                long heapBytes = GC.GetTotalMemory(forceFullCollection: true);
                if (heapBytes <= 0)
                {
                    heapBytes = GC.GetGCMemoryInfo().HeapSizeBytes;
                }

                idleManagedHeapMiB = PerformanceMetricsRecorder.BytesToMiB(Math.Max(0, heapBytes));
            }
        }

        startupMs.Sort();
        double p50Ms = Math.Round(PerformanceMetricsRecorder.ComputePercentile(startupMs, 50.0), 2);
        double p95Ms = Math.Round(PerformanceMetricsRecorder.ComputePercentile(startupMs, 95.0), 2);
        double maxMs = Math.Round(startupMs[^1], 2);

        var metrics = new StartupIdleMetrics(
            ColdStartSamples: coldStarts,
            ColdStartP50Ms: p50Ms,
            ColdStartP95Ms: p95Ms,
            ColdStartMaxMs: maxMs,
            ColdStartLimitMs: ColdStartP95LimitMs,
            IdleWorkingSetMiB: idleWorkingSetMiB,
            IdleWorkingSetLimitMiB: IdleWorkingSetLimitMiB,
            IdleManagedHeapMiB: idleManagedHeapMiB);

        PerformanceMetricsRecorder.RecordStartupIdle(metrics, _output);

        _output.WriteLine(
            $"Cold starts ({coldStarts}x): p50={p50Ms:F2} ms, p95={p95Ms:F2} ms, max={maxMs:F2} ms | " +
            $"Idle WS={idleWorkingSetMiB:F3} MiB, Idle Managed Heap={idleManagedHeapMiB:F3} MiB");

        Assert.True(p95Ms < ColdStartP95LimitMs, $"Cold-start p95 {p95Ms:F2} ms exceeded {ColdStartP95LimitMs} ms.");
        Assert.True(idleWorkingSetMiB < IdleWorkingSetLimitMiB, $"Idle working set {idleWorkingSetMiB:F3} MiB exceeded {IdleWorkingSetLimitMiB} MiB.");
    }

    private static async Task<ThroughputComparisonModeMetrics> RunComparisonModeAsync(
        PerformanceTunnelHarness harness,
        int simultaneousStreams,
        long totalBytesPerRun,
        int runs)
    {
        long bytesPerStream = totalBytesPerRun / simultaneousStreams;
        long actualTotalBytesPerRun = bytesPerStream * simultaneousStreams;

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
        long allocBefore = GC.GetTotalAllocatedBytes(precise: false);
        long peakWorkingSetBytes = Process.GetCurrentProcess().WorkingSet64;

        var directRates = new List<double>(runs);
        var tunneledRates = new List<double>(runs);
        bool allShaVerified = true;

        for (int run = 0; run < runs; run++)
        {
            long directStart = Stopwatch.GetTimestamp();
            bool directOk = await RunMultiStreamEchoAsync(harness.EchoEndpoint, simultaneousStreams, bytesPerStream).ConfigureAwait(false);
            TimeSpan directElapsed = Stopwatch.GetElapsedTime(directStart);
            allShaVerified &= directOk;

            double directMiBps = Math.Round((actualTotalBytesPerRun / (1024.0 * 1024.0)) / directElapsed.TotalSeconds, 2);
            directRates.Add(directMiBps);

            long tunneledStart = Stopwatch.GetTimestamp();
            bool tunneledOk = await RunMultiStreamEchoAsync(harness.GetMappingEndpoint(), simultaneousStreams, bytesPerStream).ConfigureAwait(false);
            TimeSpan tunneledElapsed = Stopwatch.GetElapsedTime(tunneledStart);
            allShaVerified &= tunneledOk;

            await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            double tunneledMiBps = Math.Round((actualTotalBytesPerRun / (1024.0 * 1024.0)) / tunneledElapsed.TotalSeconds, 2);
            tunneledRates.Add(tunneledMiBps);

            long ws = Process.GetCurrentProcess().WorkingSet64;
            if (ws > peakWorkingSetBytes)
            {
                peakWorkingSetBytes = ws;
            }
        }

        long allocAfter = GC.GetTotalAllocatedBytes(precise: false);
        long allocDelta = Math.Max(0, allocAfter - allocBefore);

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        long heapAfter = GC.GetTotalMemory(forceFullCollection: true);

        double directMedian = Math.Round(PerformanceMetricsRecorder.ComputeMedian(directRates), 2);
        double tunneledMedian = Math.Round(PerformanceMetricsRecorder.ComputeMedian(tunneledRates), 2);
        double ratio = directMedian > 0.0 ? Math.Round(tunneledMedian / directMedian, 4) : 0.0;

        double heapBeforeMiB = PerformanceMetricsRecorder.BytesToMiB(heapBefore);
        double heapAfterMiB = PerformanceMetricsRecorder.BytesToMiB(heapAfter);
        double heapGrowthMiB = Math.Round(heapAfterMiB - heapBeforeMiB, 3);
        double peakWsMiB = PerformanceMetricsRecorder.BytesToMiB(peakWorkingSetBytes);

        return new ThroughputComparisonModeMetrics(
            SimultaneousStreams: simultaneousStreams,
            RunsPerMode: runs,
            TotalBytesPerRun: actualTotalBytesPerRun,
            DirectRunMiBps: directRates,
            TunneledMtlsRunMiBps: tunneledRates,
            DirectMedianMiBps: directMedian,
            TunneledMtlsMedianMiBps: tunneledMedian,
            TunneledToDirectRatio: ratio,
            GcAllocatedBytesDelta: allocDelta,
            ManagedHeapBeforeMiB: heapBeforeMiB,
            ManagedHeapAfterMiB: heapAfterMiB,
            ManagedHeapGrowthMiB: heapGrowthMiB,
            PeakWorkingSetMiB: peakWsMiB,
            Sha256Verified: allShaVerified);
    }

    private static async Task<bool> RunMultiStreamEchoAsync(IPEndPoint endpoint, int streamCount, long bytesPerStream)
    {
        Task<bool>[] tasks = new Task<bool>[streamCount];
        for (int s = 0; s < streamCount; s++)
        {
            int streamId = s;
            tasks[s] = RunSingleStreamEchoAsync(endpoint, streamId, bytesPerStream);
        }

        bool[] results = await Task.WhenAll(tasks).ConfigureAwait(false);
        foreach (bool ok in results)
        {
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private static async Task<bool> RunSingleStreamEchoAsync(IPEndPoint endpoint, int streamId, long totalBytes)
    {
        using var sendHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var recvHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        byte[] sendChunk = new byte[Stg1Constants.RelayBufferSizeBytes];
        for (int i = 0; i < sendChunk.Length; i++)
        {
            sendChunk[i] = (byte)(((i * 31) + streamId + 17) & 0xFF);
        }

        using Socket clientSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(endpoint).ConfigureAwait(false);
        await using var stream = new NetworkStream(clientSocket, ownsSocket: false);

        Task writerTask = Task.Run(async () =>
        {
            long sent = 0;
            int blockIndex = 0;
            while (sent < totalBytes)
            {
                int toSend = (int)Math.Min(sendChunk.Length, totalBytes - sent);
                sendChunk[0] = (byte)(blockIndex & 0xFF);
                sendChunk[1] = (byte)((blockIndex >> 8) & 0xFF);
                sendHasher.AppendData(sendChunk.AsSpan(0, toSend));

                await stream.WriteAsync(sendChunk.AsMemory(0, toSend)).ConfigureAwait(false);
                sent += toSend;
                blockIndex++;
            }

            await stream.FlushAsync().ConfigureAwait(false);
        });

        byte[] recvBuf = new byte[Stg1Constants.RelayBufferSizeBytes];
        long received = 0;
        while (received < totalBytes)
        {
            int read = await stream.ReadAsync(recvBuf).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            recvHasher.AppendData(recvBuf.AsSpan(0, read));
            received += read;
        }

        await writerTask.ConfigureAwait(false);
        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(clientSocket, stream).ConfigureAwait(false);
        if (received != totalBytes)
        {
            return false;
        }

        byte[] sentHash = sendHasher.GetHashAndReset();
        byte[] recvHash = recvHasher.GetHashAndReset();
        return sentHash.AsSpan().SequenceEqual(recvHash);
    }

    private static bool IsFull1GiBEnabled()
    {
        string? raw = Environment.GetEnvironmentVariable(Full1GiBEnvVar);
        return string.Equals(raw?.Trim(), "1", StringComparison.Ordinal) ||
               string.Equals(raw?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
    }
}
