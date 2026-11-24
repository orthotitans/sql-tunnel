namespace SqlTunnel.Performance.Tests;

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xunit.Abstractions;

internal static class PerformanceMetricsRecorder
{
    private static readonly Lock Sync = new();
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static LatencyBenchmarkMetrics? s_latency;
    private static ThroughputMemoryMetrics? s_throughput;
    private static CapacityMetrics? s_capacity;
    private static ChurnLeakMetrics? s_churn;
    private static EnduranceSoakMetrics? s_soak;

    public static void RecordLatency(LatencyBenchmarkMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_latency = metrics;
            EmitAndPersist("latency", metrics, output);
        }
    }

    public static void RecordThroughput(ThroughputMemoryMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_throughput = metrics;
            EmitAndPersist("throughputMemory", metrics, output);
        }
    }

    public static void RecordCapacity(CapacityMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_capacity = metrics;
            EmitAndPersist("capacity100Sessions", metrics, output);
        }
    }

    public static void RecordChurn(ChurnLeakMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_churn = metrics;
            EmitAndPersist("churnLeak", metrics, output);
        }
    }

    public static void RecordSoak(EnduranceSoakMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_soak = metrics;
            EmitAndPersist("enduranceSoak", metrics, output);
        }
    }

    public static double ComputePercentile(IReadOnlyList<double> sortedValues, double percentile)
    {
        if (sortedValues.Count == 0)
        {
            return 0.0;
        }

        if (sortedValues.Count == 1)
        {
            return sortedValues[0];
        }

        double rank = (percentile / 100.0) * (sortedValues.Count - 1);
        int low = (int)Math.Floor(rank);
        int high = (int)Math.Ceiling(rank);
        if (low == high)
        {
            return sortedValues[low];
        }

        double fraction = rank - low;
        return sortedValues[low] + ((sortedValues[high] - sortedValues[low]) * fraction);
    }

    public static double BytesToMiB(long bytes) =>
        Math.Round(bytes / (1024.0 * 1024.0), 3);

    private static void EmitAndPersist<T>(string sectionName, T sectionMetrics, ITestOutputHelper output)
    {
        string sectionJson = JsonSerializer.Serialize(sectionMetrics, JsonOptions);
        output.WriteLine($"[PERF_JSON:{sectionName}] {sectionJson}");

        var report = new PerformanceSummaryReport(
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            Requirements: ["REL-07", "FWD-06"],
            Environment: new BenchmarkEnvironmentInfo(
                OsDescription: RuntimeInformation.OSDescription,
                FrameworkDescription: RuntimeInformation.FrameworkDescription,
                ProcessArchitecture: RuntimeInformation.ProcessArchitecture.ToString(),
                ProcessorCount: Environment.ProcessorCount,
                SoakHoursEnv: Environment.GetEnvironmentVariable("SQLTUNNEL_SOAK_HOURS")),
            Latency: s_latency,
            ThroughputMemory: s_throughput,
            Capacity100Sessions: s_capacity,
            ChurnLeak: s_churn,
            EnduranceSoak: s_soak);

        TryWriteArtifact(report, output);
    }

    private static void TryWriteArtifact(PerformanceSummaryReport report, ITestOutputHelper output)
    {
        string? repoRoot = FindRepoRoot();
        string targetDir = repoRoot is not null
            ? Path.Combine(repoRoot, "artifacts")
            : Path.Combine(AppContext.BaseDirectory, "artifacts");

        try
        {
            Directory.CreateDirectory(targetDir);
            string outputPath = Path.Combine(targetDir, "perf-results.json");
            string fullJson = JsonSerializer.Serialize(report, JsonOptions);
            File.WriteAllText(outputPath, fullJson);
            output.WriteLine(string.Format(CultureInfo.InvariantCulture, "[PERF_ARTIFACT] Written to {0}", outputPath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"[PERF_ARTIFACT] Skipped writing artifacts/perf-results.json: {ex.Message}");
        }
    }

    private static string? FindRepoRoot()
    {
        DirectoryInfo? current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "SqlTunnel.sln")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        return null;
    }
}

internal sealed record PerformanceSummaryReport(
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<string> Requirements,
    BenchmarkEnvironmentInfo Environment,
    LatencyBenchmarkMetrics? Latency,
    ThroughputMemoryMetrics? ThroughputMemory,
    CapacityMetrics? Capacity100Sessions,
    ChurnLeakMetrics? ChurnLeak,
    EnduranceSoakMetrics? EnduranceSoak);

internal sealed record BenchmarkEnvironmentInfo(
    string OsDescription,
    string FrameworkDescription,
    string ProcessArchitecture,
    int ProcessorCount,
    string? SoakHoursEnv);

internal sealed record LatencyDistributionMs(
    double P50,
    double P95,
    double P99,
    double Min,
    double Max,
    double Mean);

internal sealed record LatencyBenchmarkMetrics(
    int WarmupExchanges,
    int MeasuredExchanges,
    int PayloadBytes,
    LatencyDistributionMs DirectLoopbackMs,
    LatencyDistributionMs TunneledMs,
    double P50DeltaMs,
    double P95DeltaMs,
    double P99DeltaMs,
    double ThresholdP95DeltaMs,
    bool Passed);

internal sealed record ThroughputMemoryMetrics(
    long TotalBytesTransferred,
    double ElapsedSeconds,
    double ThroughputMiBps,
    double ThroughputMBps,
    long GcAllocatedBytesDelta,
    double GcAllocatedBytesPerMiB,
    double ManagedHeapBeforeMiB,
    double ManagedHeapCheckpoint32MiBMiB,
    double ManagedHeapAfter128MiBMiB,
    double ManagedHeapLinearGrowthMiB,
    double PeakWorkingSetMiB,
    double WorkingSetLimitMiB,
    bool Sha256Verified);

internal sealed record CapacityMetrics(
    int ConfiguredMaxSessions,
    int IdentitiesCount,
    int ActiveSessionsAtPeak,
    int VerifiedPayloadsExchanged,
    byte Rejected101stStatus,
    byte Rejected101stReason,
    bool Client101stRejected,
    double PeakWorkingSetMiB,
    double WorkingSetLimitMiB,
    long ActiveSessionsAfterClose);

internal sealed record ChurnLeakMetrics(
    int TotalCycles,
    int ConcurrentWorkers,
    int PayloadBytesPerCycle,
    int CompletedCycles,
    int FailedLeases,
    long ActiveSessionsAfterSettle,
    double ManagedHeapBeforeMiB,
    double ManagedHeapAfterMiB,
    double ManagedHeapGrowthMiB,
    int HandleCountBefore,
    int HandleCountAfter,
    int HandleCountDelta,
    bool NonReplayInterruptionVerified);

internal sealed record SoakTelemetrySample(
    double ElapsedSeconds,
    long ActiveSessions,
    long TotalBytesTransferred,
    double ManagedHeapMiB,
    double WorkingSetMiB,
    int Errors);

internal sealed record EnduranceSoakMetrics(
    double ConfiguredSoakHours,
    double ActualDurationSeconds,
    int ConcurrentSessions,
    long TotalTransfersCompleted,
    long TotalBytesTransferred,
    int ErrorCount,
    double BaselineHeapMiB,
    double FinalHeapMiB,
    double PeakWorkingSetMiB,
    long ActiveSessionsAfterStop,
    IReadOnlyList<SoakTelemetrySample> Samples);
