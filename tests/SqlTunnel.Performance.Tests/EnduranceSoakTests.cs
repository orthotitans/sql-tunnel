namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class EnduranceSoakTests
{
    public const string SoakHoursEnvVar = "SQLTUNNEL_SOAK_HOURS";
    private const double DefaultLabSoakSeconds = 5.0;
    private const int ConcurrentSoakWorkers = 10;
    private const int TransferChunkBytes = 64 * 1024;
    private const double WorkingSetLimitMiB = 250.0;

    private readonly ITestOutputHelper _output;

    public EnduranceSoakTests(ITestOutputHelper output)
    {
        _output = output;
    }

    /// <summary>
    /// Parameterized endurance soak runner for REL-07.
    /// Defaults to a 5-second multi-session lab soak; set <c>SQLTUNNEL_SOAK_HOURS=72</c> in CI/staging for the full 72-hour gate.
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

        using var soakCts = new CancellationTokenSource(duration);
        long totalTransfers = 0;
        long totalBytes = 0;
        int errorCount = 0;

        // Warm up once before capturing baseline steady-state heap.
        await RunSingleTransferAsync(harness, workerId: 0, iteration: 0, CancellationToken.None);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        double baselineHeapMiB = PerformanceMetricsRecorder.BytesToMiB(GC.GetTotalMemory(forceFullCollection: true));
        double peakWsMiB = PerformanceMetricsRecorder.BytesToMiB(Process.GetCurrentProcess().WorkingSet64);

        var samples = new List<SoakTelemetrySample>();
        long swStart = Stopwatch.GetTimestamp();

        Task telemetryTask = Task.Run(async () =>
        {
            while (!soakCts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(500, soakCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                double wsMiB = PerformanceMetricsRecorder.BytesToMiB(Process.GetCurrentProcess().WorkingSet64);
                if (wsMiB > peakWsMiB)
                {
                    peakWsMiB = wsMiB;
                }

                samples.Add(new SoakTelemetrySample(
                    ElapsedSeconds: Math.Round(Stopwatch.GetElapsedTime(swStart).TotalSeconds, 2),
                    ActiveSessions: harness.SessionRegistry.ActiveCount,
                    TotalBytesTransferred: Interlocked.Read(ref totalBytes),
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

                        for (int burst = 0; burst < 64 && !soakCts.IsCancellationRequested; burst++)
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
        await telemetryTask;

        TimeSpan actualDuration = Stopwatch.GetElapsedTime(swStart);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(10));

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        double finalHeapMiB = PerformanceMetricsRecorder.BytesToMiB(GC.GetTotalMemory(forceFullCollection: true));
        long activeAfterStop = harness.SessionRegistry.ActiveCount;

        var metrics = new EnduranceSoakMetrics(
            ConfiguredSoakHours: configuredHours,
            ActualDurationSeconds: Math.Round(actualDuration.TotalSeconds, 3),
            ConcurrentSessions: ConcurrentSoakWorkers,
            TotalTransfersCompleted: totalTransfers,
            TotalBytesTransferred: totalBytes,
            ErrorCount: errorCount,
            BaselineHeapMiB: baselineHeapMiB,
            FinalHeapMiB: finalHeapMiB,
            PeakWorkingSetMiB: peakWsMiB,
            ActiveSessionsAfterStop: activeAfterStop,
            Samples: samples);

        PerformanceMetricsRecorder.RecordSoak(metrics, _output);

        _output.WriteLine(
            $"Soak ({actualDuration.TotalSeconds:F2}s, env={configuredHours:F2}h): transfers={totalTransfers}, " +
            $"bytes={PerformanceMetricsRecorder.BytesToMiB(totalBytes):F2} MiB, errors={errorCount}, " +
            $"heap={baselineHeapMiB:F3}->{finalHeapMiB:F3} MiB, peakWS={peakWsMiB:F3} MiB, activeAfter={activeAfterStop}");

        Assert.Equal(0, errorCount);
        Assert.True(totalTransfers > 0, "Soak runner should complete at least one verified transfer.");
        Assert.Equal(0, activeAfterStop);
        Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
        Assert.True(peakWsMiB < WorkingSetLimitMiB, $"Peak working set {peakWsMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB limit.");

        double maxAllowedFinalHeap = Math.Max(baselineHeapMiB * 1.20, baselineHeapMiB + 8.0);
        Assert.True(
            finalHeapMiB <= maxAllowedFinalHeap,
            $"Final heap {finalHeapMiB:F3} MiB exceeded bounded growth threshold {maxAllowedFinalHeap:F3} MiB (baseline {baselineHeapMiB:F3} MiB).");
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

    private static async Task RunSingleTransferAsync(
        PerformanceTunnelHarness harness,
        int workerId,
        int iteration,
        CancellationToken cancellationToken)
    {
        using Socket sock = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint(), cancellationToken).ConfigureAwait(false);
        await using var stream = new NetworkStream(sock, ownsSocket: false);

        byte[] payload = new byte[TransferChunkBytes];
        FillPatternPayload(payload, workerId, iteration);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        byte[] echoed = new byte[TransferChunkBytes];
        await PerformanceTunnelHarness.ReadExactAsync(stream, echoed, cancellationToken).ConfigureAwait(false);
        Assert.Equal(payload, echoed);
        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(sock, stream, cancellationToken).ConfigureAwait(false);
    }

    private static void FillPatternPayload(byte[] payload, int workerId, int iteration)
    {
        BitConverter.TryWriteBytes(payload.AsSpan(0, 4), workerId);
        BitConverter.TryWriteBytes(payload.AsSpan(4, 4), iteration);
        payload[^1] = (byte)((workerId + iteration) & 0xFF);
    }
}
