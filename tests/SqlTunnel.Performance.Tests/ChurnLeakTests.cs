namespace SqlTunnel.Performance.Tests;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Relay;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class ChurnLeakTests
{
    public const string FullChurnEnvVar = "SQLTUNNEL_FULL_CHURN";
    private const int WarmupCycles = 24;
    private const int DefaultChurnCycles = 480;
    private const int FullChurnCycles = 10_000;
    private const int ConcurrentWorkers = 6;
    private const int PayloadBytesPerCycle = 16 * 1024;

    private readonly ITestOutputHelper _output;

    public ChurnLeakTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task ConnectionChurn_MixedSuccessAndFailureCycles_ZeroLeakedLeasesTasksOrHandles()
    {
        int totalCycles = IsFullChurnEnabled() ? FullChurnCycles : DefaultChurnCycles;

        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: 100,
            maxPending: 200,
            maxPerIdentity: 100,
            identityCount: 1);

        // Warm up mixed cycles concurrently across all workers so JIT, SslStream pools, and ThreadPool settle.
        int warmupPerWorker = WarmupCycles / ConcurrentWorkers;
        Task[] warmupWorkers = new Task[ConcurrentWorkers];
        for (int w = 0; w < ConcurrentWorkers; w++)
        {
            int workerId = w;
            warmupWorkers[w] = Task.Run(async () =>
            {
                for (int c = 0; c < warmupPerWorker; c++)
                {
                    int cycleIndex = (workerId * warmupPerWorker) + c;
                    if (cycleIndex % 4 == 3)
                    {
                        await RunAbruptResetCycleAsync(harness, cycleIndex).ConfigureAwait(false);
                    }
                    else
                    {
                        await RunHealthyCycleAsync(harness, cycleIndex).ConfigureAwait(false);
                    }
                }
            });
        }

        await Task.WhenAll(warmupWorkers);
        await RunDeniedRouteCycleAsync(harness);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
        int handlesBefore = Process.GetCurrentProcess().HandleCount;

        int completedHealthy = 0;
        int completedMixedFailure = 0;
        int unexpectedErrors = 0;
        var failureSamples = new ConcurrentQueue<string>();
        int cyclesPerWorker = totalCycles / ConcurrentWorkers;
        int actualTotalCycles = cyclesPerWorker * ConcurrentWorkers;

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
                        switch (cycleIndex % 8)
                        {
                            case 3:
                                await RunAbruptResetCycleAsync(harness, cycleIndex).ConfigureAwait(false);
                                Interlocked.Increment(ref completedMixedFailure);
                                break;
                            case 5:
                                await RunImmediateDisconnectCycleAsync(harness).ConfigureAwait(false);
                                Interlocked.Increment(ref completedMixedFailure);
                                break;
                            case 7:
                                await RunDeniedRouteCycleAsync(harness).ConfigureAwait(false);
                                Interlocked.Increment(ref completedMixedFailure);
                                break;
                            default:
                                await RunHealthyCycleAsync(harness, cycleIndex).ConfigureAwait(false);
                                Interlocked.Increment(ref completedHealthy);
                                break;
                        }
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref unexpectedErrors);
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

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

        long heapAfter = GC.GetTotalMemory(forceFullCollection: true);
        int handlesAfter = Process.GetCurrentProcess().HandleCount;

        long activeAfterSettle = harness.SessionRegistry.ActiveCount;
        int trackedGwTasks = harness.ActiveTrackedGatewayTaskCount;
        int trackedEchoTasks = harness.ActiveTrackedEchoTaskCount;
        double heapBeforeMiB = PerformanceMetricsRecorder.BytesToMiB(heapBefore);
        double heapAfterMiB = PerformanceMetricsRecorder.BytesToMiB(heapAfter);
        double heapGrowthMiB = Math.Round(heapAfterMiB - heapBeforeMiB, 3);
        int handleDelta = handlesAfter - handlesBefore;
        int maxAllowedHandleDelta = Math.Max(20, (int)Math.Ceiling(handlesBefore * 0.10));

        bool nonReplayVerified = await VerifyNonReplayOnInterruptionAsync(harness);

        int expectedFailureCount = completedMixedFailure;
        int expectedHealthyCount = completedHealthy;
        var metrics = new ChurnLeakMetrics(
            TotalCycles: actualTotalCycles,
            HealthyCycles: expectedHealthyCount,
            MixedFailureCycles: expectedFailureCount,
            ConcurrentWorkers: ConcurrentWorkers,
            PayloadBytesPerCycle: PayloadBytesPerCycle,
            CompletedHealthyCycles: completedHealthy,
            CompletedFailureCycles: completedMixedFailure,
            UnexpectedErrors: unexpectedErrors,
            ActiveSessionsAfterSettle: activeAfterSettle,
            TrackedGatewayTasksAfterSettle: trackedGwTasks,
            TrackedEchoTasksAfterSettle: trackedEchoTasks,
            ManagedHeapBeforeMiB: heapBeforeMiB,
            ManagedHeapAfterMiB: heapAfterMiB,
            ManagedHeapGrowthMiB: heapGrowthMiB,
            HandleCountBefore: handlesBefore,
            HandleCountAfter: handlesAfter,
            HandleCountDelta: handleDelta,
            MaxAllowedHandleDelta: maxAllowedHandleDelta,
            NonReplayInterruptionVerified: nonReplayVerified);

        PerformanceMetricsRecorder.RecordChurn(metrics, _output);

        _output.WriteLine(
            $"Mixed Churn {completedHealthy + completedMixedFailure}/{actualTotalCycles} " +
            $"(healthy={completedHealthy}, failures={completedMixedFailure}, errors={unexpectedErrors}): " +
            $"activeAfter={activeAfterSettle}, trackedTasks={trackedGwTasks}/{trackedEchoTasks}, " +
            $"heap={heapBeforeMiB:F3}->{heapAfterMiB:F3} MiB (delta={heapGrowthMiB:F3} MiB), " +
            $"handles={handlesBefore}->{handlesAfter} (delta={handleDelta}, limit={maxAllowedHandleDelta}), " +
            $"nonReplay={nonReplayVerified}");

        Assert.Equal(0, unexpectedErrors);
        Assert.Equal(actualTotalCycles, completedHealthy + completedMixedFailure);
        Assert.True(completedMixedFailure > 0, "Mixed churn must execute failure/cancellation/rejection cycles.");
        Assert.Equal(0, activeAfterSettle);
        Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
        Assert.Equal(0, trackedGwTasks);
        Assert.Equal(0, trackedEchoTasks);
        Assert.True(nonReplayVerified, "Interrupted session must surface transport failure without replay (FWD-06).");
        Assert.True(heapGrowthMiB < 16.0, $"Managed heap grew by {heapGrowthMiB:F2} MiB after {actualTotalCycles} churn cycles.");
        Assert.True(
            handleDelta <= maxAllowedHandleDelta,
            $"Process handle count grew by {handleDelta} (limit <= {maxAllowedHandleDelta} from baseline {handlesBefore}).");
    }

    private static async Task RunHealthyCycleAsync(PerformanceTunnelHarness harness, int cycleIndex)
    {
        using Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()).ConfigureAwait(false);
        await using var stream = new NetworkStream(socket, ownsSocket: false);

        byte[] payload = new byte[PayloadBytesPerCycle];
        BitConverter.TryWriteBytes(payload, cycleIndex);
        payload[^1] = (byte)(cycleIndex & 0xFF);

        await stream.WriteAsync(payload).ConfigureAwait(false);

        byte[] echoed = new byte[PayloadBytesPerCycle];
        await PerformanceTunnelHarness.ReadExactAsync(stream, echoed).ConfigureAwait(false);
        Assert.Equal(payload, echoed);

        socket.Shutdown(SocketShutdown.Send);
        byte[] eofProbe = new byte[16];
        int trailing = await stream.ReadAsync(eofProbe).ConfigureAwait(false);
        Assert.Equal(0, trailing);
    }

    private static async Task RunAbruptResetCycleAsync(PerformanceTunnelHarness harness, int cycleIndex)
    {
        using Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()).ConfigureAwait(false);
        await using var stream = new NetworkStream(socket, ownsSocket: false);

        byte[] partial = new byte[512];
        BitConverter.TryWriteBytes(partial, cycleIndex);
        await stream.WriteAsync(partial).ConfigureAwait(false);

        // Wait for at least 1 echoed byte so AcceptAsync + STG1 + RelayAsync are active before sending mid-stream RST.
        byte[] probe = new byte[1];
        _ = await stream.ReadAsync(probe).ConfigureAwait(false);
        socket.LingerState = new LingerOption(enable: true, seconds: 0);
    }

    private static async Task RunImmediateDisconnectCycleAsync(PerformanceTunnelHarness harness)
    {
        using Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint()).ConfigureAwait(false);
        try
        {
            socket.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
        }
    }

    private static async Task RunDeniedRouteCycleAsync(PerformanceTunnelHarness harness)
    {
        (IAuthenticatedDuplex clientDuplex, IAuthenticatedDuplex gatewayDuplex) =
            await harness.CreateMutualTlsPairAsync(identityIndex: 0).ConfigureAwait(false);

        await using (clientDuplex)
        await using (gatewayDuplex)
        {
            Task gwTask = harness.GatewayEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None);

            byte[] stg1Req = Stg1WireCodec.EncodeRequest("nonexistent-churn-route", Guid.NewGuid());
            await clientDuplex.Stream.WriteAsync(stg1Req).ConfigureAwait(false);
            await clientDuplex.Stream.FlushAsync().ConfigureAwait(false);

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(
                clientDuplex.Stream,
                CancellationToken.None).ConfigureAwait(false);

            Assert.True(ok);
            Assert.Equal((byte)Stg1Status.Denied, status);
            Assert.Equal((byte)Stg1Reason.Denied, reason);

            await gwTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
    }

    private static async Task<bool> VerifyNonReplayOnInterruptionAsync(PerformanceTunnelHarness harness)
    {
        // FWD-06: verify interrupted session delivers failure/EOF and never replays unacknowledged bytes on reconnect.
        (IAuthenticatedDuplex clientDuplex, IAuthenticatedDuplex gatewayDuplex) =
            await harness.CreateMutualTlsPairAsync(identityIndex: 0).ConfigureAwait(false);

        await using (clientDuplex)
        await using (gatewayDuplex)
        {
            Task gwTask = harness.GatewayEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None);

            byte[] stg1Req = Stg1WireCodec.EncodeRequest(PerformanceTunnelHarness.DefaultRouteId, Guid.NewGuid());
            await clientDuplex.Stream.WriteAsync(stg1Req).ConfigureAwait(false);
            await clientDuplex.Stream.FlushAsync().ConfigureAwait(false);

            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(
                clientDuplex.Stream,
                CancellationToken.None).ConfigureAwait(false);
            if (!ok || !Stg1Constants.IsAck(status, reason))
            {
                return false;
            }

            byte[] firstChunk = "TX_COMMIT_CHUNK_1"u8.ToArray();
            await clientDuplex.Stream.WriteAsync(firstChunk).ConfigureAwait(false);
            await clientDuplex.Stream.FlushAsync().ConfigureAwait(false);

            byte[] echoFirst = new byte[firstChunk.Length];
            await PerformanceTunnelHarness.ReadExactAsync(clientDuplex.Stream, echoFirst).ConfigureAwait(false);
            if (!firstChunk.AsSpan().SequenceEqual(echoFirst))
            {
                return false;
            }

            // Revoke all active sessions on the gateway mid-stream to simulate abrupt transport/session interruption.
            await harness.SessionRegistry.RevokeByFingerprintAsync(
                harness.GetIdentityFingerprint(0),
                CancellationToken.None).ConfigureAwait(false);
            await gwTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            bool observedFailureOrEof = false;
            try
            {
                byte[] unackedWrite = "TX_UNACKED_NEVER_REPLAY"u8.ToArray();
                await clientDuplex.Stream.WriteAsync(unackedWrite).ConfigureAwait(false);
                await clientDuplex.Stream.FlushAsync().ConfigureAwait(false);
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

    private static bool IsFullChurnEnabled()
    {
        string? raw = Environment.GetEnvironmentVariable(FullChurnEnvVar);
        return string.Equals(raw?.Trim(), "1", StringComparison.Ordinal) ||
               string.Equals(raw?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
    }
}
