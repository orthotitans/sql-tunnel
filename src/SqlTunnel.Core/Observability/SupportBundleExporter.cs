namespace SqlTunnel.Core.Observability;

using System.Buffers;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

/// <summary>
/// Exports bounded, redacted support bundles as ZIP archives with SHA-256 integrity manifests (OBS-05).
/// </summary>
public sealed class SupportBundleExporter
{
    public const long DefaultMaxBytes = 10L * 1024 * 1024;
    public const int MaxBundleLogs = 10_000;

    private static readonly JsonSerializerOptions JsonIndented = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private static readonly JsonSerializerOptions JsonlCompact = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        WriteIndented = false
    };

    private sealed record BundleManifestEntry(
        [property: JsonPropertyName("path")] string Path,
        [property: JsonPropertyName("sizeBytes")] long SizeBytes,
        [property: JsonPropertyName("sha256")] string Sha256);

    private sealed record BundleManifest(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("generatedAtUtc")] DateTimeOffset GeneratedAtUtc,
        [property: JsonPropertyName("role")] TunnelRole Role,
        [property: JsonPropertyName("instanceId")] string InstanceId,
        [property: JsonPropertyName("version")] string Version,
        [property: JsonPropertyName("maxBytes")] long MaxBytes,
        [property: JsonPropertyName("includedLogCount")] int IncludedLogCount,
        [property: JsonPropertyName("truncatedLogs")] bool TruncatedLogs,
        [property: JsonPropertyName("files")] IReadOnlyList<BundleManifestEntry> Files);

    private sealed record RuntimeInfoSnapshot(
        [property: JsonPropertyName("generatedAtUtc")] DateTimeOffset GeneratedAtUtc,
        [property: JsonPropertyName("osDescription")] string OsDescription,
        [property: JsonPropertyName("osArchitecture")] string OsArchitecture,
        [property: JsonPropertyName("frameworkDescription")] string FrameworkDescription,
        [property: JsonPropertyName("processArchitecture")] string ProcessArchitecture,
        [property: JsonPropertyName("processorCount")] int ProcessorCount,
        [property: JsonPropertyName("is64BitProcess")] bool Is64BitProcess);

    private sealed record RouteDiagnosticsBundle(
        [property: JsonPropertyName("routes")] IReadOnlyList<RouteRuntimeStatus> Routes,
        [property: JsonPropertyName("diagnostics")] IReadOnlyList<DiagnosticResult> Diagnostics);

    private sealed record BundleLogLineDto(
        [property: JsonPropertyName("timestamp")] DateTimeOffset Timestamp,
        [property: JsonPropertyName("eventId")] string EventId,
        [property: JsonPropertyName("level")] LogSeverity Level,
        [property: JsonPropertyName("message")] string Message,
        [property: JsonPropertyName("routeId")] string? RouteId,
        [property: JsonPropertyName("correlationId")] Guid? CorrelationId,
        [property: JsonPropertyName("errorCode")] ErrorCode? ErrorCode);

    private readonly IClock _clock;
    private readonly ILogEventStore _logStore;
    private readonly TunnelMetricsRegistry? _metricsRegistry;
    private readonly ICertificateInventory? _certificateInventory;
    private readonly IRouteRegistry? _routeRegistry;
    private readonly Func<IReadOnlyList<DiagnosticResult>>? _diagnosticsProvider;

    public SupportBundleExporter(
        IClock clock,
        ILogEventStore logStore,
        TunnelMetricsRegistry? metricsRegistry = null,
        ICertificateInventory? certificateInventory = null,
        IRouteRegistry? routeRegistry = null,
        Func<IReadOnlyList<DiagnosticResult>>? diagnosticsProvider = null)
    {
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(logStore);

        _clock = clock;
        _logStore = logStore;
        _metricsRegistry = metricsRegistry;
        _certificateInventory = certificateInventory;
        _routeRegistry = routeRegistry;
        _diagnosticsProvider = diagnosticsProvider;
    }

    public async Task<byte[]> ExportAsync(
        StatusSnapshot status,
        ConfigSummarySnapshot summary,
        long maxBytes = DefaultMaxBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(summary);
        cancellationToken.ThrowIfCancellationRequested();

        if (!status.Features.SupportBundle)
        {
            throw new ObservabilityRequestException(
                ErrorCode.FeatureDisabled,
                "Support bundle export requires the 'supportBundle' feature flag to be enabled.");
        }

        if (maxBytes <= 0)
        {
            throw new ObservabilityRequestException(
                ErrorCode.InvalidRequest,
                "Support bundle maxBytes must be positive.");
        }

        long effectiveMaxBytes = Math.Min(maxBytes, DefaultMaxBytes);
        DateTimeOffset generatedAtUtc = _clock.UtcNow.ToUniversalTime();

        ConfigSummarySnapshot sanitizedSummary = SanitizeConfigSummary(summary);
        IReadOnlyList<CertificateMetadata> certificates = await CollectSanitizedCertificatesAsync(cancellationToken)
            .ConfigureAwait(false);
        RouteDiagnosticsBundle routeDiagnostics = CollectSanitizedRouteDiagnostics(sanitizedSummary);
        TunnelMetricsSnapshot? metricsSnapshot = _metricsRegistry?.GetSnapshot();
        var runtimeInfo = new RuntimeInfoSnapshot(
            generatedAtUtc,
            RuntimeInformation.OSDescription,
            RuntimeInformation.OSArchitecture.ToString(),
            RuntimeInformation.FrameworkDescription,
            RuntimeInformation.ProcessArchitecture.ToString(),
            Environment.ProcessorCount,
            Environment.Is64BitProcess);

        IReadOnlyList<LogEventRecord> recentLogs = CollectRecentLogs(cancellationToken);

        var staticEntries = new (string Path, byte[] Bytes, string Sha256)[]
        {
            BuildStaticEntry("certificates.json", JsonSerializer.SerializeToUtf8Bytes(certificates, JsonIndented)),
            BuildStaticEntry("config-summary.json", JsonSerializer.SerializeToUtf8Bytes(sanitizedSummary, JsonIndented)),
            BuildStaticEntry("metrics.json", JsonSerializer.SerializeToUtf8Bytes(metricsSnapshot, JsonIndented)),
            BuildStaticEntry("routes-diagnostics.json", JsonSerializer.SerializeToUtf8Bytes(routeDiagnostics, JsonIndented)),
            BuildStaticEntry("runtime.json", JsonSerializer.SerializeToUtf8Bytes(runtimeInfo, JsonIndented)),
            BuildStaticEntry("status.json", JsonSerializer.SerializeToUtf8Bytes(status, JsonIndented))
        };

        (ArrayBufferWriter<byte> logBuffer, int[] lineEndOffsets) = SerializeLogBuffer(recentLogs);

        int countToInclude = lineEndOffsets.Length;
        byte[]? candidateZip = TryBuildArchive(
            staticEntries,
            logBuffer,
            lineEndOffsets,
            countToInclude,
            truncatedLogs: false,
            status,
            generatedAtUtc,
            effectiveMaxBytes);

        if (candidateZip is not null)
        {
            return candidateZip;
        }

        // Binary search the largest prefix of newest logs that fits within effectiveMaxBytes.
        int low = 0;
        int high = lineEndOffsets.Length;
        byte[]? bestZip = null;

        while (low <= high)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int mid = low + ((high - low) / 2);
            byte[]? attempt = TryBuildArchive(
                staticEntries,
                logBuffer,
                lineEndOffsets,
                mid,
                truncatedLogs: mid < lineEndOffsets.Length,
                status,
                generatedAtUtc,
                effectiveMaxBytes);

            if (attempt is not null)
            {
                bestZip = attempt;
                low = mid + 1;
            }
            else
            {
                high = mid - 1;
            }
        }

        if (bestZip is null)
        {
            throw new ObservabilityRequestException(
                ErrorCode.InvalidRequest,
                $"Support bundle metadata exceeds maximum allowed size of {effectiveMaxBytes} bytes.");
        }

        return bestZip;
    }

    private async Task<IReadOnlyList<CertificateMetadata>> CollectSanitizedCertificatesAsync(CancellationToken cancellationToken)
    {
        if (_certificateInventory is null)
        {
            return [];
        }

        var collected = new List<CertificateMetadata>();
        string? cursor = null;

        do
        {
            PagedResult<CertificateMetadata> page = await _certificateInventory
                .ListCertificatesAsync(includeEligibleLocal: true, limit: 200, cursor: cursor, cancellationToken)
                .ConfigureAwait(false);

            foreach (CertificateMetadata cert in page.Items)
            {
                collected.Add(cert with
                {
                    Subject = LogRedactor.Redact(cert.Subject, 512),
                    Eku = cert.Eku?.Select(static e => LogRedactor.Redact(e, 128)).ToArray(),
                    San = cert.San?.Select(static s => LogRedactor.Redact(s, 512)).ToArray()
                });
            }

            cursor = page.NextCursor;
        }
        while (!string.IsNullOrEmpty(cursor) && collected.Count < 1000);

        return collected;
    }

    private RouteDiagnosticsBundle CollectSanitizedRouteDiagnostics(ConfigSummarySnapshot sanitizedSummary)
    {
        IReadOnlyList<RouteRuntimeStatus> routes = _routeRegistry is not null
            ? _routeRegistry.GetAllRoutes().Select(SanitizeRouteStatus).ToArray()
            : sanitizedSummary.Routes;

        IReadOnlyList<DiagnosticResult> diagnostics = _diagnosticsProvider is not null
            ? _diagnosticsProvider().Select(SanitizeDiagnostic).ToArray()
            : [];

        return new RouteDiagnosticsBundle(routes, diagnostics);
    }

    private IReadOnlyList<LogEventRecord> CollectRecentLogs(CancellationToken cancellationToken)
    {
        if (_logStore is StructuredLogEventStore concreteStore)
        {
            return concreteStore.GetRecentOrderedSnapshot(MaxBundleLogs);
        }

        var collected = new List<LogEventRecord>();
        var filter = new LogQueryFilter();
        string? cursor = null;

        do
        {
            cancellationToken.ThrowIfCancellationRequested();
            PagedResult<LogEventRecord> page = _logStore.Query(
                filter,
                StructuredLogEventStoreOptions.MaxPageSize,
                cursor);

            foreach (LogEventRecord item in page.Items)
            {
                collected.Add(LogRedactor.RedactRecord(item, _clock.UtcNow, item.SequenceNumber));
                if (collected.Count >= MaxBundleLogs)
                {
                    return collected;
                }
            }

            cursor = page.NextCursor;
        }
        while (!string.IsNullOrEmpty(cursor));

        return collected;
    }

    private static (ArrayBufferWriter<byte> Buffer, int[] LineEndOffsets) SerializeLogBuffer(IReadOnlyList<LogEventRecord> logs)
    {
        if (logs.Count == 0)
        {
            return (new ArrayBufferWriter<byte>(0), []);
        }

        var buffer = new ArrayBufferWriter<byte>(Math.Min(logs.Count * 256, 4 * 1024 * 1024));
        int[] lineEndOffsets = new int[logs.Count];

        using var jsonWriter = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false, SkipValidation = true });
        for (int i = 0; i < logs.Count; i++)
        {
            LogEventRecord log = logs[i];
            var dto = new BundleLogLineDto(
                log.Timestamp.ToUniversalTime(),
                log.EventId,
                log.Level,
                log.Message,
                log.RouteId,
                log.CorrelationId,
                log.ErrorCode);

            JsonSerializer.Serialize(jsonWriter, dto, JsonlCompact);
            jsonWriter.Flush();
            jsonWriter.Reset();

            Span<byte> newline = buffer.GetSpan(1);
            newline[0] = (byte)'\n';
            buffer.Advance(1);

            lineEndOffsets[i] = buffer.WrittenCount;
        }

        return (buffer, lineEndOffsets);
    }

    private static (string Path, byte[] Bytes, string Sha256) BuildStaticEntry(string path, byte[] bytes) =>
        (path, bytes, Convert.ToHexStringLower(SHA256.HashData(bytes)));

    private static byte[]? TryBuildArchive(
        (string Path, byte[] Bytes, string Sha256)[] staticEntries,
        ArrayBufferWriter<byte> logBuffer,
        int[] lineEndOffsets,
        int logCount,
        bool truncatedLogs,
        StatusSnapshot status,
        DateTimeOffset generatedAtUtc,
        long maxBytes)
    {
        ReadOnlyMemory<byte> logsPayload = logCount > 0
            ? logBuffer.WrittenMemory[..lineEndOffsets[logCount - 1]]
            : ReadOnlyMemory<byte>.Empty;

        string logsSha256 = Convert.ToHexStringLower(SHA256.HashData(logsPayload.Span));
        var manifestEntries = new List<BundleManifestEntry>(staticEntries.Length + 1);
        for (int i = 0; i < 2; i++)
        {
            manifestEntries.Add(new BundleManifestEntry(staticEntries[i].Path, staticEntries[i].Bytes.Length, staticEntries[i].Sha256));
        }

        // Ordinal sort places "logs/recent.jsonl" after "config-summary.json" and before "metrics.json".
        manifestEntries.Add(new BundleManifestEntry("logs/recent.jsonl", logsPayload.Length, logsSha256));
        for (int i = 2; i < staticEntries.Length; i++)
        {
            manifestEntries.Add(new BundleManifestEntry(staticEntries[i].Path, staticEntries[i].Bytes.Length, staticEntries[i].Sha256));
        }

        var manifest = new BundleManifest(
            SchemaVersion: 1,
            GeneratedAtUtc: generatedAtUtc,
            Role: status.Role,
            InstanceId: status.InstanceId,
            Version: status.Version,
            MaxBytes: maxBytes,
            IncludedLogCount: logCount,
            TruncatedLogs: truncatedLogs,
            Files: manifestEntries);

        byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonIndented);

        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (int i = 0; i < 2; i++)
            {
                WriteZipEntry(archive, staticEntries[i].Path, staticEntries[i].Bytes, generatedAtUtc);
            }

            WriteZipEntry(archive, "logs/recent.jsonl", logsPayload.Span, generatedAtUtc);
            WriteZipEntry(archive, "manifest.json", manifestBytes, generatedAtUtc);

            for (int i = 2; i < staticEntries.Length; i++)
            {
                WriteZipEntry(archive, staticEntries[i].Path, staticEntries[i].Bytes, generatedAtUtc);
            }
        }

        if (ms.Length > maxBytes)
        {
            return null;
        }

        return ms.ToArray();
    }

    private static void WriteZipEntry(
        ZipArchive archive,
        string path,
        ReadOnlySpan<byte> payload,
        DateTimeOffset timestampUtc)
    {
        ZipArchiveEntry entry = archive.CreateEntry(path, CompressionLevel.Optimal);
        entry.LastWriteTime = timestampUtc;
        using Stream entryStream = entry.Open();
        entryStream.Write(payload);
    }

    private static ConfigSummarySnapshot SanitizeConfigSummary(ConfigSummarySnapshot summary)
    {
        RouteRuntimeStatus[] routes = summary.Routes.Select(SanitizeRouteStatus).ToArray();
        return summary with { Routes = routes };
    }

    private static RouteRuntimeStatus SanitizeRouteStatus(RouteRuntimeStatus route) =>
        route with
        {
            Label = LogRedactor.Redact(route.Label, 120),
            LocalEndpoint = route.LocalEndpoint is null ? null : LogRedactor.Redact(route.LocalEndpoint, 256),
            SqlExpectedServerName = route.SqlExpectedServerName is null
                ? null
                : LogRedactor.Redact(route.SqlExpectedServerName, 253)
        };

    private static DiagnosticResult SanitizeDiagnostic(DiagnosticResult diagnostic) =>
        diagnostic with
        {
            Stages = diagnostic.Stages
                .Select(static s => s with { Detail = LogRedactor.Redact(s.Detail, 512) })
                .ToArray()
        };
}
