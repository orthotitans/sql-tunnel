namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Policy;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class EnduranceSoakTests
{
    public const string SoakHoursEnvVar = "SQLTUNNEL_SOAK_HOURS";
    private const double DefaultLabSoakSeconds = 5.0;
    private const int ConcurrentSoakWorkers = 20;
    private const int TransferChunkBytes = 64 * 1024;
    private const int MaxTelemetrySamples = 120;
    private const double WorkingSetLimitMiB = 250.0;

    private readonly ITestOutputHelper _output;

    public EnduranceSoakTests(ITestOutputHelper output)
    {
        _output = output;
    }

    /// <summary>
    /// Parameterized endurance soak runner for REL-07.
    /// Defaults to a 5-second multi-session lab soak with 20 concurrent workers, periodic probes, and config reads;
    /// set <c>SQLTUNNEL_SOAK_HOURS=72</c> in CI/staging for the full 72-hour gate.
    /// </summary>
    [Fact]
    public async Task EnduranceSoak_ParameterizedDuration_MaintainsBoundedMemoryAndZeroErrors()
    {
        (double configuredHours, TimeSpan duration) = ResolveSoakDuration();

        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: 100,
            maxPending: 200,
            maxPerIdentity: 25,
            identityCount: 2);

        long totalTransfers = 0;
        long totalBytes = 0;
        long probesCompleted = 0;
        long configReadsCompleted = 0;
        int errorCount = 0;

        // Warm up equivalent 20-worker concurrent workload + probe + config read so ArrayPool/MemoryPool/SslStream buckets settle before baseline heap capture.
        using (var warmupCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500)))
        {
            Task[] warmupTasks = new Task[ConcurrentSoakWorkers];
            for (int w = 0; w < ConcurrentSoakWorkers; w++)
            {
                int workerId = w;
                warmupTasks[w] = Task.Run(async () =>
                {
                    byte[] sendBuf = new byte[TransferChunkBytes];
                    byte[] recvBuf = new byte[TransferChunkBytes];
                    int iter = 0;
                    while (!warmupCts.IsCancellationRequested)
                    {
                        try
                        {
                            using Socket sock = await PerformanceTunnelHarness.ConnectNoDelayAsync(
                                harness.GetMappingEndpoint(workerId % 2),
                                warmupCts.Token).ConfigureAwait(false);
                            await using var stream = new NetworkStream(sock, ownsSocket: false);

                            for (int burst = 0; burst < 8 && !warmupCts.IsCancellationRequested; burst++)
                            {
                                FillPatternPayload(sendBuf, workerId, iter++);
                                await stream.WriteAsync(sendBuf, warmupCts.Token).ConfigureAwait(false);
                                await PerformanceTunnelHarness.ReadExactAsync(stream, recvBuf, warmupCts.Token).ConfigureAwait(false);
                            }

                            await PerformanceTunnelHarness.CloseSocketGracefullyAsync(sock, stream, CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (warmupCts.IsCancellationRequested)
                        {
                            break;
                        }
                    }
                });
            }

            await Task.WhenAll(warmupTasks);
        }

        await RunPeriodicProbeAndConfigReadAsync(harness, CancellationToken.None);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

        double baselineHeapMiB = PerformanceMetricsRecorder.BytesToMiB(GC.GetTotalMemory(forceFullCollection: true));
        double peakWsMiB = PerformanceMetricsRecorder.BytesToMiB(Process.GetCurrentProcess().WorkingSet64);

        var sampleRing = new BoundedSampleRingBuffer(MaxTelemetrySamples);
        using var soakCts = new CancellationTokenSource(duration);
        long swStart = Stopwatch.GetTimestamp();

        Task telemetryAndProbeTask = Task.Run(async () =>
        {
            while (!soakCts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(250, soakCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                try
                {
                    await RunPeriodicProbeAndConfigReadAsync(harness, soakCts.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref probesCompleted);
                    Interlocked.Increment(ref configReadsCompleted);
                }
                catch (OperationCanceledException) when (soakCts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref errorCount);
                    _output.WriteLine($"[SOAK_PROBE_ERROR] {ex.GetType().Name}: {ex.Message}");
                }

                double wsMiB = PerformanceMetricsRecorder.BytesToMiB(Process.GetCurrentProcess().WorkingSet64);
                if (wsMiB > peakWsMiB)
                {
                    peakWsMiB = wsMiB;
                }

                sampleRing.Add(new SoakTelemetrySample(
                    ElapsedSeconds: Math.Round(Stopwatch.GetElapsedTime(swStart).TotalSeconds, 2),
                    ActiveSessions: harness.SessionRegistry.ActiveCount,
                    TotalBytesTransferred: Interlocked.Read(ref totalBytes),
                    ProbesCompleted: Interlocked.Read(ref probesCompleted),
                    ConfigReadsCompleted: Interlocked.Read(ref configReadsCompleted),
                    ManagedHeapMiB: PerformanceMetricsRecorder.BytesToMiB(GC.GetTotalMemory(forceFullCollection: false)),
                    WorkingSetMiB: wsMiB,
                    Errors: Volatile.Read(ref errorCount)));
            }
        });

        Task[] workers = new Task[ConcurrentSoakWorkers];
        for (int w = 0; w < ConcurrentSoakWorkers; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                byte[] sendBuf = new byte[TransferChunkBytes];
                byte[] recvBuf = new byte[TransferChunkBytes];
                int iteration = 0;
                while (!soakCts.IsCancellationRequested)
                {
                    try
                    {
                        using Socket sock = await PerformanceTunnelHarness.ConnectNoDelayAsync(
                            harness.GetMappingEndpoint(workerId % 2),
                            soakCts.Token).ConfigureAwait(false);
                        await using var stream = new NetworkStream(sock, ownsSocket: false);

                        for (int burst = 0; burst < 16 && !soakCts.IsCancellationRequested; burst++)
                        {
                            FillPatternPayload(sendBuf, workerId, iteration++);
                            await stream.WriteAsync(sendBuf, soakCts.Token).ConfigureAwait(false);

                            await PerformanceTunnelHarness.ReadExactAsync(stream, recvBuf, soakCts.Token).ConfigureAwait(false);
                            if (!sendBuf.AsSpan().SequenceEqual(recvBuf))
                            {
                                Interlocked.Increment(ref errorCount);
                            }

                            Interlocked.Increment(ref totalTransfers);
                            Interlocked.Add(ref totalBytes, TransferChunkBytes);

                            if ((burst & 7) == 7)
                            {
                                await Task.Delay(10, soakCts.Token).ConfigureAwait(false);
                            }
                        }

                        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(sock, stream, CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception) when (soakCts.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref errorCount);
                        _output.WriteLine($"[SOAK_ERROR] worker={workerId} iter={iteration}: {ex.GetType().Name}: {ex.Message}");
                    }
                }
            });
        }

        await Task.WhenAll(workers);
        await telemetryAndProbeTask;

        TimeSpan actualDuration = Stopwatch.GetElapsedTime(swStart);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(10));

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

        double finalHeapMiB = PerformanceMetricsRecorder.BytesToMiB(GC.GetTotalMemory(forceFullCollection: true));
        double maxAllowedFinalHeap = Math.Round(baselineHeapMiB * 1.20, 3);
        long activeAfterStop = harness.SessionRegistry.ActiveCount;
        IReadOnlyList<SoakTelemetrySample> ringSnapshot = sampleRing.ToArray();

        var metrics = new EnduranceSoakMetrics(
            ConfiguredSoakHours: configuredHours,
            ActualDurationSeconds: Math.Round(actualDuration.TotalSeconds, 3),
            ConcurrentSessions: ConcurrentSoakWorkers,
            TotalTransfersCompleted: totalTransfers,
            TotalBytesTransferred: totalBytes,
            ProbesCompleted: probesCompleted,
            ConfigReadsCompleted: configReadsCompleted,
            ErrorCount: errorCount,
            BaselineHeapMiB: baselineHeapMiB,
            FinalHeapMiB: finalHeapMiB,
            MaxAllowedFinalHeapMiB: maxAllowedFinalHeap,
            PeakWorkingSetMiB: peakWsMiB,
            ActiveSessionsAfterStop: activeAfterStop,
            SampleRingCapacity: MaxTelemetrySamples,
            Samples: ringSnapshot);

        PerformanceMetricsRecorder.RecordSoak(metrics, _output);

        _output.WriteLine(
            $"Soak ({actualDuration.TotalSeconds:F2}s, env={configuredHours:F2}h, workers={ConcurrentSoakWorkers}): " +
            $"transfers={totalTransfers}, bytes={PerformanceMetricsRecorder.BytesToMiB(totalBytes):F2} MiB, " +
            $"probes={probesCompleted}, configReads={configReadsCompleted}, errors={errorCount}, " +
            $"heap={baselineHeapMiB:F3}->{finalHeapMiB:F3} MiB (limit {maxAllowedFinalHeap:F3} MiB), " +
            $"peakWS={peakWsMiB:F3} MiB, activeAfter={activeAfterStop}, " +
            $"trackedTasks={harness.ActiveTrackedGatewayTaskCount}/{harness.ActiveTrackedEchoTaskCount}");

        Assert.Equal(0, errorCount);
        Assert.True(totalTransfers > 0, "Soak runner should complete at least one verified transfer.");
        Assert.True(probesCompleted > 0, "Soak runner should execute periodic probes.");
        Assert.True(configReadsCompleted > 0, "Soak runner should execute periodic config reads.");
        Assert.Equal(0, activeAfterStop);
        Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
        Assert.Equal(0, harness.ActiveTrackedGatewayTaskCount);
        Assert.Equal(0, harness.ActiveTrackedEchoTaskCount);
        Assert.True(peakWsMiB < WorkingSetLimitMiB, $"Peak working set {peakWsMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB limit.");

        Assert.True(
            finalHeapMiB <= maxAllowedFinalHeap,
            $"Final heap {finalHeapMiB:F3} MiB exceeded strict 20% growth threshold {maxAllowedFinalHeap:F3} MiB (baseline {baselineHeapMiB:F3} MiB).");
    }

    private static (double ConfiguredHours, TimeSpan Duration) ResolveSoakDuration()
    {
        string? raw = Environment.GetEnvironmentVariable(SoakHoursEnvVar);
        if (!string.IsNullOrWhiteSpace(raw) &&
            double.TryParse(raw.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double hours) &&
            hours > 0.0)
        {
            return (hours, TimeSpan.FromHours(hours));
        }

        return (0.0, TimeSpan.FromSeconds(DefaultLabSoakSeconds));
    }

    private static async Task RunPeriodicProbeAndConfigReadAsync(
        PerformanceTunnelHarness harness,
        CancellationToken cancellationToken)
    {
        PolicySnapshot? snapshot = harness.PolicyEngine.GetSnapshot();
        TunnelConfig? currentConfig = harness.PolicyEngine.CurrentConfig;
        IReadOnlyList<RouteRuntimeStatus> routes = harness.RouteRegistry.GetAllRoutes();
        if (snapshot is null || currentConfig is null || routes.Count == 0 || harness.ClientConfig.Mappings.Count == 0)
        {
            throw new InvalidOperationException("Config or route snapshot missing during periodic config read.");
        }

        using Socket probeSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.EchoEndpoint, cancellationToken).ConfigureAwait(false);
        await using var probeStream = new NetworkStream(probeSocket, ownsSocket: false);
        byte[] probe = [0x50, 0x52, 0x4F, 0x42];
        await probeStream.WriteAsync(probe, cancellationToken).ConfigureAwait(false);
        byte[] reply = new byte[4];
        await PerformanceTunnelHarness.ReadExactAsync(probeStream, reply, cancellationToken).ConfigureAwait(false);
        if (!probe.AsSpan().SequenceEqual(reply))
        {
            throw new InvalidDataException("Periodic probe echo mismatch.");
        }

        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(probeSocket, probeStream, CancellationToken.None).ConfigureAwait(false);
        harness.RouteRegistry.UpdateReachability(
            PerformanceTunnelHarness.DefaultRouteId,
            ReachabilityState.Reachable,
            ReachabilitySource.Probe,
            DateTimeOffset.UtcNow);
    }

    private static void FillPatternPayload(byte[] payload, int workerId, int iteration)
    {
        BitConverter.TryWriteBytes(payload.AsSpan(0, 4), workerId);
        BitConverter.TryWriteBytes(payload.AsSpan(4, 4), iteration);
        payload[^1] = (byte)((workerId + iteration) & 0xFF);
    }

    /// <summary>
    /// Fixed-capacity O(1) circular ring buffer for soak telemetry so 72-hour runs allocate zero unbounded sample lists.
    /// </summary>
    private sealed class BoundedSampleRingBuffer
    {
        private readonly SoakTelemetrySample[] _buffer;
        private int _nextIndex;
        private int _count;

        public BoundedSampleRingBuffer(int capacity)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
            _buffer = new SoakTelemetrySample[capacity];
        }

        public void Add(SoakTelemetrySample sample)
        {
            _buffer[_nextIndex] = sample;
            _nextIndex = (_nextIndex + 1) % _buffer.Length;
            if (_count < _buffer.Length)
            {
                _count++;
            }
        }

        public SoakTelemetrySample[] ToArray()
        {
            var result = new SoakTelemetrySample[_count];
            int start = _count < _buffer.Length ? 0 : _nextIndex;
            for (int i = 0; i < _count; i++)
            {
                result[i] = _buffer[(start + i) % _buffer.Length];
            }

            return result;
        }
    }
}
