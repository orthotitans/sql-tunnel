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
    private static StartupIdleMetrics? s_startupIdle;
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

    public static void RecordStartupIdle(StartupIdleMetrics metrics, ITestOutputHelper output)
    {
        lock (Sync)
        {
            s_startupIdle = metrics;
            EmitAndPersist("startupAndIdle", metrics, output);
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

    public static double ComputeMedian(IReadOnlyList<double> values)
    {
        if (values.Count == 0)
        {
            return 0.0;
        }

        double[] sorted = [.. values];
        Array.Sort(sorted);
        return ComputePercentile(sorted, 50.0);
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
                SoakHoursEnv: Environment.GetEnvironmentVariable("SQLTUNNEL_SOAK_HOURS"),
                Full1GiBEnv: Environment.GetEnvironmentVariable("SQLTUNNEL_FULL_1GIB")),
            Latency: s_latency,
            ThroughputMemory: s_throughput,
            StartupAndIdle: s_startupIdle,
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
    StartupIdleMetrics? StartupAndIdle,
    CapacityMetrics? Capacity100Sessions,
    ChurnLeakMetrics? ChurnLeak,
    EnduranceSoakMetrics? EnduranceSoak);

internal sealed record BenchmarkEnvironmentInfo(
    string OsDescription,
    string FrameworkDescription,
    string ProcessArchitecture,
    int ProcessorCount,
    string? SoakHoursEnv,
    string? Full1GiBEnv);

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

internal sealed record ThroughputComparisonModeMetrics(
    int SimultaneousStreams,
    int RunsPerMode,
    long TotalBytesPerRun,
    IReadOnlyList<double> DirectRunMiBps,
    IReadOnlyList<double> TunneledMtlsRunMiBps,
    double DirectMedianMiBps,
    double TunneledMtlsMedianMiBps,
    double TunneledToDirectRatio,
    double GcAllocatedBytesDelta,
    double ManagedHeapBeforeMiB,
    double ManagedHeapAfterMiB,
    double ManagedHeapGrowthMiB,
    double PeakWorkingSetMiB,
    bool Sha256Verified);

internal sealed record ThroughputMemoryMetrics(
    bool Full1GiBMode,
    string TlsProtocol,
    string NegotiatedAlpn,
    double WorkingSetLimitMiB,
    ThroughputComparisonModeMetrics SingleStream,
    ThroughputComparisonModeMetrics TenStreams);

internal sealed record StartupIdleMetrics(
    int ColdStartSamples,
    double ColdStartP50Ms,
    double ColdStartP95Ms,
    double ColdStartMaxMs,
    double ColdStartLimitMs,
    double IdleWorkingSetMiB,
    double IdleWorkingSetLimitMiB,
    double IdleManagedHeapMiB);

internal sealed record CapacityMetrics(
    int ConfiguredMaxSessions,
    int ConfiguredRoutesCount,
    int IdentitiesCount,
    int ActiveSessionsAtPeak,
    int VerifiedPayloadsExchanged,
    int PendingExcessAttemptsTested,
    int PendingExcessRejectedCount,
    byte Rejected101stStatus,
    byte Rejected101stReason,
    bool Client101stRejected,
    double PeakWorkingSetMiB,
    double WorkingSetLimitMiB,
    long ActiveSessionsAfterClose);

internal sealed record ChurnLeakMetrics(
    int TotalCycles,
    int HealthyCycles,
    int MixedFailureCycles,
    int ConcurrentWorkers,
    int PayloadBytesPerCycle,
    int CompletedHealthyCycles,
    int CompletedFailureCycles,
    int UnexpectedErrors,
    long ActiveSessionsAfterSettle,
    int TrackedGatewayTasksAfterSettle,
    int TrackedEchoTasksAfterSettle,
    double ManagedHeapBeforeMiB,
    double ManagedHeapAfterMiB,
    double ManagedHeapGrowthMiB,
    int HandleCountBefore,
    int HandleCountAfter,
    int HandleCountDelta,
    int MaxAllowedHandleDelta,
    bool NonReplayInterruptionVerified);

internal sealed record SoakTelemetrySample(
    double ElapsedSeconds,
    long ActiveSessions,
    long TotalBytesTransferred,
    long ProbesCompleted,
    long ConfigReadsCompleted,
    double ManagedHeapMiB,
    double WorkingSetMiB,
    int Errors);

internal sealed record EnduranceSoakMetrics(
    double ConfiguredSoakHours,
    double ActualDurationSeconds,
    int ConcurrentSessions,
    long TotalTransfersCompleted,
    long TotalBytesTransferred,
    long ProbesCompleted,
    long ConfigReadsCompleted,
    int ErrorCount,
    double BaselineHeapMiB,
    double FinalHeapMiB,
    double MaxAllowedFinalHeapMiB,
    double PeakWorkingSetMiB,
    long ActiveSessionsAfterStop,
    int SampleRingCapacity,
    IReadOnlyList<SoakTelemetrySample> Samples);
