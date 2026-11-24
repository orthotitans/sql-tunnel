namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class LatencyBenchmarkTests
{
    private const int WarmupExchanges = 60;
    private const int MeasuredExchanges = 600;
    private const int PayloadBytes = 64;
    private const double MaxP95DeltaMs = 5.0;

    private readonly ITestOutputHelper _output;

    public LatencyBenchmarkTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task TunneledRoundTripLatency_P95DeltaBelowFiveMilliseconds()
    {
        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync();

        using Socket directSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.EchoEndpoint);
        await using var directStream = new NetworkStream(directSocket, ownsSocket: false);

        using Socket tunneledSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint());
        await using var tunneledStream = new NetworkStream(tunneledSocket, ownsSocket: false);

        byte[] request = RandomNumberGenerator.GetBytes(PayloadBytes);
        byte[] response = new byte[PayloadBytes];

        // Warm both connections so JIT, socket buffers, and STG1 setup are excluded from steady-state RTT.
        await MeasureRoundTripsAsync(directStream, request, response, WarmupExchanges);
        await MeasureRoundTripsAsync(tunneledStream, request, response, WarmupExchanges);

        var directSamples = new List<double>(MeasuredExchanges);
        var tunneledSamples = new List<double>(MeasuredExchanges);

        // Interleave direct and tunneled batches (3 x 200 exchanges = 600 each) to cancel transient OS jitter.
        for (int round = 0; round < 3; round++)
        {
            await MeasureRoundTripsAsync(directStream, request, response, MeasuredExchanges / 3, directSamples);
            await MeasureRoundTripsAsync(tunneledStream, request, response, MeasuredExchanges / 3, tunneledSamples);
        }

        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(tunneledSocket, tunneledStream);
        await PerformanceTunnelHarness.CloseSocketGracefullyAsync(directSocket, directStream);
        await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(5));

        LatencyDistributionMs directDist = ComputeDistribution(directSamples);
        LatencyDistributionMs tunneledDist = ComputeDistribution(tunneledSamples);

        double p50DeltaMs = Math.Round(tunneledDist.P50 - directDist.P50, 4);
        double p95DeltaMs = Math.Round(tunneledDist.P95 - directDist.P95, 4);
        double p99DeltaMs = Math.Round(tunneledDist.P99 - directDist.P99, 4);
        bool passed = p95DeltaMs < MaxP95DeltaMs;

        var metrics = new LatencyBenchmarkMetrics(
            WarmupExchanges,
            MeasuredExchanges,
            PayloadBytes,
            directDist,
            tunneledDist,
            p50DeltaMs,
            p95DeltaMs,
            p99DeltaMs,
            MaxP95DeltaMs,
            passed);

        PerformanceMetricsRecorder.RecordLatency(metrics, _output);

        _output.WriteLine(
            $"Direct RTT (ms): p50={directDist.P50:F4}, p95={directDist.P95:F4}, p99={directDist.P99:F4} | " +
            $"Tunneled RTT (ms): p50={tunneledDist.P50:F4}, p95={tunneledDist.P95:F4}, p99={tunneledDist.P99:F4} | " +
            $"Delta (ms): p50={p50DeltaMs:F4}, p95={p95DeltaMs:F4}, p99={p99DeltaMs:F4}");

        Assert.Equal(0, harness.SessionRegistry.ActiveCount);
        Assert.True(
            passed,
            $"Tunneled p95 RTT delta {p95DeltaMs:F4} ms exceeded {MaxP95DeltaMs:F2} ms budget " +
            $"(direct p95={directDist.P95:F4} ms, tunneled p95={tunneledDist.P95:F4} ms).");
    }

    private static async Task MeasureRoundTripsAsync(
        NetworkStream stream,
        byte[] request,
        byte[] response,
        int iterations,
        List<double>? samples = null)
    {
        for (int i = 0; i < iterations; i++)
        {
            request[0] = (byte)(i & 0xFF);
            request[1] = (byte)((i >> 8) & 0xFF);

            long start = Stopwatch.GetTimestamp();
            await stream.WriteAsync(request).ConfigureAwait(false);
            await PerformanceTunnelHarness.ReadExactAsync(stream, response).ConfigureAwait(false);
            TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

            Assert.Equal(request, response);
            samples?.Add(elapsed.TotalMilliseconds);
        }
    }

    private static LatencyDistributionMs ComputeDistribution(List<double> samples)
    {
        samples.Sort();
        double sum = 0.0;
        foreach (double value in samples)
        {
            sum += value;
        }

        return new LatencyDistributionMs(
            P50: Math.Round(PerformanceMetricsRecorder.ComputePercentile(samples, 50.0), 4),
            P95: Math.Round(PerformanceMetricsRecorder.ComputePercentile(samples, 95.0), 4),
            P99: Math.Round(PerformanceMetricsRecorder.ComputePercentile(samples, 99.0), 4),
            Min: Math.Round(samples[0], 4),
            Max: Math.Round(samples[^1], 4),
            Mean: Math.Round(sum / samples.Count, 4));
    }
}
