namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net.Sockets;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Relay;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class ChurnLeakTests
{
    private const int WarmupCycles = 18;
    private const int TotalChurnCycles = 360;
    private const int ConcurrentWorkers = 6;
    private const int PayloadBytesPerCycle = 16 * 1024;

    private readonly ITestOutputHelper _output;

    public ChurnLeakTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task ConnectionChurn_360RapidCycles_ZeroFailedLeases_AndStableHeap()
    {
        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: 100,
            maxPending: 200,
            maxPerIdentity: 100,
            identityCount: 1);

        // Warm up concurrently across all workers so JIT and ThreadPool settle before baseline capture.
        int warmupPerWorker = WarmupCycles / ConcurrentWorkers;
        Task[] warmupWorkers = new Task[ConcurrentWorkers];
        for (int w = 0; w < ConcurrentWorkers; w++)
        {
            int workerId = w;
            warmupWorkers[w] = Task.Run(async () =>
            {
                for (int c = 0; c < warmupPerWorker; c++)
                {
                    await RunSingleCycleAsync(harness, (workerId * warmupPerWorker) + c).ConfigureAwait(false);
                }
            });
        }

        await Task.WhenAll(warmupWorkers);

        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
        int handlesBefore = Process.GetCurrentProcess().HandleCount;

        int completedCycles = 0;
        int failedLeases = 0;
        var failureSamples = new System.Collections.Concurrent.ConcurrentQueue<string>();
        int cyclesPerWorker = TotalChurnCycles / ConcurrentWorkers;

        Task[] workers = new Task[ConcurrentWorkers];
        for (int w = 0; w < ConcurrentWorkers; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                for (int c = 0; c < cyclesPerWorker; c++)
                {
                    int cycleIndex = (workerId * cyclesPerWorker) + c;
                    try
                    {
                        await RunSingleCycleAsync(harness, cycleIndex).ConfigureAwait(false);
                        Interlocked.Increment(ref completedCycles);
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref failedLeases);
                        if (failureSamples.Count < 10)
                        {
                            failureSamples.Enqueue($"cycle={cycleIndex}: {ex.GetType().Name}: {ex.Message}");
                        }
                    }
                }
            });
        }

        await Task.WhenAll(workers);
        foreach (string sample in failureSamples)
        {
            _output.WriteLine($"[CHURN_FAILURE] {sample}");
        }
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(10));

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        long heapAfter = GC.GetTotalMemory(forceFullCollection: true);
        int handlesAfter = Process.GetCurrentProcess().HandleCount;

        long activeAfterSettle = harness.SessionRegistry.ActiveCount;
        double heapBeforeMiB = PerformanceMetricsRecorder.BytesToMiB(heapBefore);
        double heapAfterMiB = PerformanceMetricsRecorder.BytesToMiB(heapAfter);
        double heapGrowthMiB = Math.Round(heapAfterMiB - heapBeforeMiB, 3);
        int handleDelta = handlesAfter - handlesBefore;

        bool nonReplayVerified = await VerifyNonReplayOnInterruptionAsync(harness);

        var metrics = new ChurnLeakMetrics(
            TotalCycles: TotalChurnCycles,
            ConcurrentWorkers: ConcurrentWorkers,
            PayloadBytesPerCycle: PayloadBytesPerCycle,
            CompletedCycles: completedCycles,
            FailedLeases: failedLeases,
            ActiveSessionsAfterSettle: activeAfterSettle,
            ManagedHeapBeforeMiB: heapBeforeMiB,
            ManagedHeapAfterMiB: heapAfterMiB,
            ManagedHeapGrowthMiB: heapGrowthMiB,
            HandleCountBefore: handlesBefore,
            HandleCountAfter: handlesAfter,
            HandleCountDelta: handleDelta,
            NonReplayInterruptionVerified: nonReplayVerified);

        PerformanceMetricsRecorder.RecordChurn(metrics, _output);

        _output.WriteLine(
            $"Churn {completedCycles}/{TotalChurnCycles}: failedLeases={failedLeases}, activeAfter={activeAfterSettle}, " +
            $"heapBefore={heapBeforeMiB:F3} MiB, heapAfter={heapAfterMiB:F3} MiB (delta={heapGrowthMiB:F3} MiB), " +
            $"handles={handlesBefore}->{handlesAfter} (delta={handleDelta}), nonReplay={nonReplayVerified}");

        Assert.Equal(0, failedLeases);
        Assert.Equal(TotalChurnCycles, completedCycles);
        Assert.Equal(0, activeAfterSettle);
        Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
        Assert.True(nonReplayVerified, "Interrupted session must surface transport failure without replay (FWD-06).");
        Assert.True(heapGrowthMiB < 16.0, $"Managed heap grew by {heapGrowthMiB:F2} MiB after {TotalChurnCycles} churn cycles.");
        Assert.True(handleDelta <= 64, $"Process handle count grew by {handleDelta} after {TotalChurnCycles} churn cycles.");
    }

    private static async Task RunSingleCycleAsync(PerformanceTunnelHarness harness, int cycleIndex)
    {
        using Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()).ConfigureAwait(false);
        await using var stream = new NetworkStream(socket, ownsSocket: false);

        byte[] payload = new byte[PayloadBytesPerCycle];
        BitConverter.TryWriteBytes(payload, cycleIndex);
        payload[^1] = (byte)(cycleIndex & 0xFF);

        await stream.WriteAsync(payload).ConfigureAwait(false);
        socket.Shutdown(SocketShutdown.Send);

        byte[] echoed = new byte[PayloadBytesPerCycle];
        await PerformanceTunnelHarness.ReadExactAsync(stream, echoed).ConfigureAwait(false);
        Assert.Equal(payload, echoed);

        byte[] eofProbe = new byte[16];
        int trailing = await stream.ReadAsync(eofProbe).ConfigureAwait(false);
        Assert.Equal(0, trailing);
    }

    private static async Task<bool> VerifyNonReplayOnInterruptionAsync(PerformanceTunnelHarness harness)
    {
        // FWD-06: verify interrupted session delivers failure/EOF and never replays unacknowledged bytes on reconnect.
        (LoopbackAuthenticatedDuplex clientDuplex, LoopbackAuthenticatedDuplex gatewayDuplex) =
            await LoopbackAuthenticatedDuplex.CreateConnectedPairAsync(
                "id-1",
                PerformanceTunnelHarness.CreateDeterministicFingerprint(1)).ConfigureAwait(false);

        await using (clientDuplex)
        await using (gatewayDuplex)
        {
            Task gwTask = harness.GatewayEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None);

            byte[] stg1Req = Stg1WireCodec.EncodeRequest(PerformanceTunnelHarness.DefaultRouteId, Guid.NewGuid());
            await clientDuplex.Stream.WriteAsync(stg1Req).ConfigureAwait(false);
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(
                clientDuplex.Stream,
                CancellationToken.None).ConfigureAwait(false);
            if (!ok || !Stg1Constants.IsAck(status, reason))
            {
                return false;
            }

            byte[] firstChunk = "TX_COMMIT_CHUNK_1"u8.ToArray();
            await clientDuplex.Stream.WriteAsync(firstChunk).ConfigureAwait(false);
            byte[] echoFirst = new byte[firstChunk.Length];
            await PerformanceTunnelHarness.ReadExactAsync(clientDuplex.Stream, echoFirst).ConfigureAwait(false);
            if (!firstChunk.AsSpan().SequenceEqual(echoFirst))
            {
                return false;
            }

            // Revoke all active sessions on the gateway mid-stream to simulate abrupt transport/session interruption.
            await harness.SessionRegistry.RevokeByFingerprintAsync(
                PerformanceTunnelHarness.CreateDeterministicFingerprint(1),
                CancellationToken.None).ConfigureAwait(false);
            await gwTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            bool observedFailureOrEof = false;
            try
            {
                byte[] unackedWrite = "TX_UNACKED_NEVER_REPLAY"u8.ToArray();
                await clientDuplex.Stream.WriteAsync(unackedWrite).ConfigureAwait(false);
                byte[] readBuf = new byte[64];
                int r = await clientDuplex.Stream.ReadAsync(readBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
                observedFailureOrEof = r == 0;
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
                observedFailureOrEof = true;
            }

            await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            return observedFailureOrEof && harness.SessionRegistry.ActiveCount == 0;
        }
    }
}
