namespace SqlTunnel.Core.Observability;

using System.Globalization;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

/// <summary>
/// Thread-safe, bounded diagnostic log store with structured JSONL file rotation/retention,
/// strict secret/SQL redaction, HMAC-SHA256 cursor pagination, and support bundle export.
/// </summary>
public sealed class StructuredLogEventStore : ILogEventStore, IDisposable
{
    private const string EndpointListLogs = "listLogs";
    private const string ActiveFileName = "diagnostics.jsonl";
    private const string ArchivePrefix = "diagnostics-";
    private const string FileExtension = ".jsonl";

    private static readonly JsonSerializerOptions JsonlOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        WriteIndented = false
    };

    private sealed record LogEventWireDto(
        [property: JsonPropertyName("timestamp")] DateTimeOffset Timestamp,
        [property: JsonPropertyName("eventId")] string EventId,
        [property: JsonPropertyName("level")] LogSeverity Level,
        [property: JsonPropertyName("message")] string Message,
        [property: JsonPropertyName("routeId")] string? RouteId,
        [property: JsonPropertyName("correlationId")] Guid? CorrelationId,
        [property: JsonPropertyName("errorCode")] ErrorCode? ErrorCode);

    private readonly object _sync = new();
    private readonly IClock _clock;
    private readonly StructuredLogEventStoreOptions _options;
    private readonly SignedLogCursorCodec _cursorCodec;
    private readonly LogEventRecord[] _ringBuffer;
    private readonly int _ringCapacity;
    private readonly SupportBundleExporter _supportBundleExporter;

    private LoggingConfig _loggingConfig;
    private int _minimumLevel;
    private int _ringHead;
    private int _ringCount;
    private long _nextSequence = 1;
    private long _archiveCounter;
    private long _currentFileBytes;
    private volatile bool _isHealthy = true;
    private bool _directoryReady;
    private string? _lastWriteError;
    private volatile bool _disposed;

    public StructuredLogEventStore(
        StructuredLogEventStoreOptions? options = null,
        IClock? clock = null,
        TunnelMetricsRegistry? metricsRegistry = null,
        ICertificateInventory? certificateInventory = null,
        IRouteRegistry? routeRegistry = null)
    {
        _options = options ?? new StructuredLogEventStoreOptions();
        _clock = clock ?? SystemClock.Instance;
        _loggingConfig = _options.LoggingConfig;
        _minimumLevel = (int)_options.MinimumLevel;
        _ringCapacity = Math.Clamp(_options.MaxInMemoryEvents, 1, StructuredLogEventStoreOptions.DefaultMaxInMemoryEvents);
        _ringBuffer = new LogEventRecord[_ringCapacity];
        _cursorCodec = new SignedLogCursorCodec(_options.CursorSigningKey);

        _supportBundleExporter = new SupportBundleExporter(
            _clock,
            this,
            metricsRegistry,
            certificateInventory,
            routeRegistry);

        if (!string.IsNullOrWhiteSpace(_options.LogDirectory))
        {
            InitializeFileStorage();
        }
    }

    public bool IsHealthy => _isHealthy;

    public string? LastWriteError
    {
        get
        {
            lock (_sync)
            {
                return _lastWriteError;
            }
        }
    }

    public int InMemoryCount
    {
        get
        {
            lock (_sync)
            {
                return _ringCount;
            }
        }
    }

    public void UpdateLoggingConfig(LoggingConfig config, LogSeverity? minimumLevel = null)
    {
        ArgumentNullException.ThrowIfNull(config);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loggingConfig = config;
            if (minimumLevel.HasValue)
            {
                Volatile.Write(ref _minimumLevel, (int)minimumLevel.Value);
            }

            if (!string.IsNullOrWhiteSpace(_options.LogDirectory))
            {
                TryPruneFilesLocked();
            }
        }
    }

    public void Record(LogEventRecord logEvent)
    {
        ArgumentNullException.ThrowIfNull(logEvent);

        if (_disposed || (int)logEvent.Level < Volatile.Read(ref _minimumLevel))
        {
            return;
        }

        // Redact and serialize outside _sync to avoid lock contention on hot paths.
        LogEventRecord sanitized = LogRedactor.RedactRecord(logEvent, _clock.UtcNow, sequenceNumber: 0);
        byte[]? lineBytes = !string.IsNullOrWhiteSpace(_options.LogDirectory)
            ? SerializeLogLine(sanitized)
            : null;

        lock (_sync)
        {
            if (_disposed || (int)sanitized.Level < _minimumLevel)
            {
                return;
            }

            long seq = _nextSequence++;
            LogEventRecord finalRecord = sanitized with { SequenceNumber = seq };
            AppendToRingBufferLocked(finalRecord);

            if (lineBytes is not null)
            {
                WriteJsonlLineSafeLocked(lineBytes);
            }
        }
    }

    public int PruneFiles()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (string.IsNullOrWhiteSpace(_options.LogDirectory))
            {
                return 0;
            }

            return TryPruneFilesLocked();
        }
    }

    public PagedResult<LogEventRecord> Query(LogQueryFilter filter, int limit = 50, string? cursor = null)
    {
        ArgumentNullException.ThrowIfNull(filter);
        return Query(ExtendedLogQueryFilter.From(filter), limit, cursor, actorSid: null);
    }

    public PagedResult<LogEventRecord> Query(
        ExtendedLogQueryFilter filter,
        int limit = StructuredLogEventStoreOptions.DefaultPageSize,
        string? cursor = null,
        string? actorSid = null)
    {
        ArgumentNullException.ThrowIfNull(filter);

        if (limit < 1 || limit > StructuredLogEventStoreOptions.MaxPageSize)
        {
            throw new ObservabilityRequestException(
                ErrorCode.InvalidRequest,
                $"Page limit must be between 1 and {StructuredLogEventStoreOptions.MaxPageSize}.");
        }

        if (filter.SinceUtc.HasValue && filter.UntilUtc.HasValue)
        {
            DateTimeOffset since = filter.SinceUtc.Value.ToUniversalTime();
            DateTimeOffset until = filter.UntilUtc.Value.ToUniversalTime();
            if (since > until)
            {
                throw new ObservabilityRequestException(
                    ErrorCode.InvalidRequest,
                    "Filter start time cannot be greater than end time.");
            }

            int maxDays = Math.Min(
                StructuredLogEventStoreOptions.MaxQueryWindowDays,
                Math.Max(1, _loggingConfig.DiagnosticRetentionDays));
            if (until - since > TimeSpan.FromDays(maxDays))
            {
                throw new ObservabilityRequestException(
                    ErrorCode.InvalidRequest,
                    $"Query time window cannot exceed {maxDays} days.");
            }
        }

        string normalizedActor = actorSid ?? string.Empty;
        int maxSnapshot = Math.Clamp(_options.MaxSnapshotRecords, 1, StructuredLogEventStoreOptions.DefaultMaxSnapshotRecords);

        LogEventRecord[] snapshot;
        long currentMaxSeq;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            snapshot = SnapshotRingBufferLocked();
            currentMaxSeq = _nextSequence - 1;
        }

        DateTimeOffset nowUtc = _clock.UtcNow.ToUniversalTime();
        LogCursorState? cursorState = cursor is not null
            ? _cursorCodec.DecodeAndValidate(cursor, EndpointListLogs, normalizedActor, filter, nowUtc, maxSnapshot)
            : null;

        long anchorSeq = cursorState?.SnapshotAnchorSequence ?? currentMaxSeq;
        int returnedSoFar = cursorState?.ReturnedCount ?? 0;

        int remainingCap = maxSnapshot - returnedSoFar;
        if (remainingCap <= 0)
        {
            return new PagedResult<LogEventRecord>([], null);
        }

        int pageSize = Math.Min(limit, remainingCap);

        var filtered = new List<LogEventRecord>(Math.Min(snapshot.Length, pageSize + 1));
        for (int i = 0; i < snapshot.Length; i++)
        {
            LogEventRecord item = snapshot[i];
            if (item.SequenceNumber > anchorSeq)
            {
                continue;
            }

            if (!MatchesFilter(item, filter))
            {
                continue;
            }

            filtered.Add(item);
        }

        filtered.Sort(static (a, b) =>
        {
            int tsCompare = b.Timestamp.UtcTicks.CompareTo(a.Timestamp.UtcTicks);
            return tsCompare != 0 ? tsCompare : b.SequenceNumber.CompareTo(a.SequenceNumber);
        });

        var pageItems = new List<LogEventRecord>(pageSize);
        bool hasMore = false;

        foreach (LogEventRecord item in filtered)
        {
            if (cursorState is not null)
            {
                long itemTs = item.Timestamp.UtcTicks;
                if (itemTs > cursorState.LastTimestampUtcTicks ||
                    (itemTs == cursorState.LastTimestampUtcTicks && item.SequenceNumber >= cursorState.LastSequenceNumber))
                {
                    continue;
                }
            }

            if (pageItems.Count < pageSize)
            {
                pageItems.Add(item);
            }
            else
            {
                hasMore = true;
                break;
            }
        }

        string? nextCursor = null;
        int newReturnedCount = returnedSoFar + pageItems.Count;
        if (hasMore && pageItems.Count > 0 && newReturnedCount < maxSnapshot)
        {
            LogEventRecord last = pageItems[^1];
            var nextState = new LogCursorState(
                anchorSeq,
                last.Timestamp.UtcTicks,
                last.SequenceNumber,
                newReturnedCount,
                nowUtc + _options.CursorTtl);

            nextCursor = _cursorCodec.Encode(nextState, EndpointListLogs, normalizedActor, filter);
        }

        return new PagedResult<LogEventRecord>(pageItems, nextCursor);
    }

    public Task<byte[]> ExportSupportBundleAsync(
        StatusSnapshot status,
        ConfigSummarySnapshot summary,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _supportBundleExporter.ExportAsync(status, summary, maxBytes, cancellationToken);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _disposed = true;
        }
    }

    private void InitializeFileStorage()
    {
        lock (_sync)
        {
            try
            {
                string directory = _options.LogDirectory!;
                Directory.CreateDirectory(directory);
                _directoryReady = true;

                TryPruneFilesLocked();
                LoadExistingLogsIntoRingBufferLocked(directory);
                string activePath = Path.Combine(directory, ActiveFileName);
                _currentFileBytes = File.Exists(activePath) ? new FileInfo(activePath).Length : 0;
                _isHealthy = true;
                _lastWriteError = null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                _directoryReady = false;
                _isHealthy = false;
                _lastWriteError = LogRedactor.Redact(ex.Message);
            }
        }
    }

    private void LoadExistingLogsIntoRingBufferLocked(string directory)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        string activePath = Path.Combine(directory, ActiveFileName);
        var files = Directory.GetFiles(directory, ArchivePrefix + "*" + FileExtension)
            .OrderBy(static f => f, StringComparer.Ordinal)
            .ToList();

        if (File.Exists(activePath))
        {
            files.Add(activePath);
        }

        foreach (string file in files)
        {
            foreach (string line in File.ReadLines(file, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    LogEventWireDto? dto = JsonSerializer.Deserialize<LogEventWireDto>(line, JsonlOptions);
                    if (dto is null)
                    {
                        continue;
                    }

                    var raw = new LogEventRecord(
                        dto.Timestamp,
                        dto.EventId,
                        dto.Level,
                        dto.Message,
                        dto.RouteId,
                        dto.CorrelationId,
                        dto.ErrorCode);

                    AppendToRingBufferLocked(LogRedactor.RedactRecord(raw, _clock.UtcNow, _nextSequence++));
                }
                catch (JsonException)
                {
                    // Skip malformed or partial trailing lines safely.
                }
            }
        }
    }

    private static byte[] SerializeLogLine(LogEventRecord record)
    {
        var dto = new LogEventWireDto(
            record.Timestamp,
            record.EventId,
            record.Level,
            record.Message,
            record.RouteId,
            record.CorrelationId,
            record.ErrorCode);

        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(dto, JsonlOptions);
        byte[] lineBytes = new byte[jsonBytes.Length + 1];
        Buffer.BlockCopy(jsonBytes, 0, lineBytes, 0, jsonBytes.Length);
        lineBytes[^1] = (byte)'\n';
        return lineBytes;
    }

    private void WriteJsonlLineSafeLocked(byte[] lineBytes)
    {
        try
        {
            string directory = _options.LogDirectory!;
            if (!_directoryReady)
            {
                Directory.CreateDirectory(directory);
                _directoryReady = true;
            }

            string activePath = Path.Combine(directory, ActiveFileName);

            long maxFileBytes = GetMaxFileBytes();
            if (_currentFileBytes > 0 && _currentFileBytes + lineBytes.Length > maxFileBytes)
            {
                RotateActiveFileLocked(directory);
            }

            using (var stream = new FileStream(
                activePath,
                FileMode.Append,
                FileAccess.Write,
                FileShare.ReadWrite,
                bufferSize: 4096,
                FileOptions.None))
            {
                stream.Write(lineBytes, 0, lineBytes.Length);
                stream.Flush();
                _currentFileBytes = stream.Length;
            }

            _isHealthy = true;
            _lastWriteError = null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            _directoryReady = false;
            _isHealthy = false;
            _lastWriteError = LogRedactor.Redact(ex.Message);
        }
    }

    private void RotateActiveFileLocked(string directory)
    {
        string activePath = Path.Combine(directory, ActiveFileName);
        if (File.Exists(activePath))
        {
            string stamp = _clock.UtcNow.ToUniversalTime().ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture);
            string archivePath;
            do
            {
                long counter = ++_archiveCounter;
                archivePath = Path.Combine(directory, $"{ArchivePrefix}{stamp}-{counter:D6}{FileExtension}");
            }
            while (File.Exists(archivePath));

            File.Move(activePath, archivePath);
        }

        _currentFileBytes = 0;
        TryPruneFilesLocked();
    }

    private int TryPruneFilesLocked()
    {
        string? directory = _options.LogDirectory;
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return 0;
        }

        try
        {
            int deleted = 0;
            DateTimeOffset nowUtc = _clock.UtcNow.ToUniversalTime();
            TimeSpan retention = TimeSpan.FromDays(Math.Max(1, _loggingConfig.DiagnosticRetentionDays));
            int maxFiles = Math.Max(1, _loggingConfig.DiagnosticFileCount);

            string activePath = Path.Combine(directory, ActiveFileName);
            List<(string Path, DateTimeOffset TimestampUtc)> archives = [];

            foreach (string path in Directory.GetFiles(directory, ArchivePrefix + "*" + FileExtension))
            {
                if (string.Equals(path, activePath, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                DateTimeOffset fileTimestamp = ResolveArchiveTimestampUtc(path);
                if (nowUtc - fileTimestamp > retention)
                {
                    File.Delete(path);
                    deleted++;
                }
                else
                {
                    archives.Add((path, fileTimestamp));
                }
            }

            // Reserve 1 slot for active diagnostics.jsonl so total files stay <= maxFiles.
            int maxArchives = Math.Max(0, maxFiles - 1);
            if (archives.Count > maxArchives)
            {
                archives.Sort(static (a, b) =>
                {
                    int tsCompare = a.TimestampUtc.CompareTo(b.TimestampUtc);
                    return tsCompare != 0 ? tsCompare : string.CompareOrdinal(a.Path, b.Path);
                });

                int excess = archives.Count - maxArchives;
                for (int i = 0; i < excess; i++)
                {
                    File.Delete(archives[i].Path);
                    deleted++;
                }
            }

            return deleted;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            _isHealthy = false;
            _lastWriteError = LogRedactor.Redact(ex.Message);
            return 0;
        }
    }

    private static DateTimeOffset ResolveArchiveTimestampUtc(string path)
    {
        string fileName = Path.GetFileNameWithoutExtension(path);
        if (fileName.StartsWith(ArchivePrefix, StringComparison.Ordinal))
        {
            ReadOnlySpan<char> rest = fileName.AsSpan(ArchivePrefix.Length);
            int dashIdx = rest.IndexOf('-');
            if (dashIdx > 0)
            {
                ReadOnlySpan<char> stampSpan = rest[..dashIdx];
                if (DateTimeOffset.TryParseExact(
                    stampSpan,
                    "yyyyMMddTHHmmssfffZ",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out DateTimeOffset parsed))
                {
                    return parsed;
                }
            }
        }

        return new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
    }

    private long GetMaxFileBytes()
    {
        if (_options.MaxFileBytesOverride is > 0)
        {
            return _options.MaxFileBytesOverride.Value;
        }

        return Math.Max(1, _loggingConfig.DiagnosticFileMiB) * 1024L * 1024L;
    }

    private void AppendToRingBufferLocked(LogEventRecord record)
    {
        if (_ringCount < _ringCapacity)
        {
            int idx = (_ringHead + _ringCount) % _ringCapacity;
            _ringBuffer[idx] = record;
            _ringCount++;
        }
        else
        {
            _ringBuffer[_ringHead] = record;
            _ringHead = (_ringHead + 1) % _ringCapacity;
        }
    }

    private LogEventRecord[] SnapshotRingBufferLocked()
    {
        if (_ringCount == 0)
        {
            return [];
        }

        var result = new LogEventRecord[_ringCount];
        for (int i = 0; i < _ringCount; i++)
        {
            result[i] = _ringBuffer[(_ringHead + i) % _ringCapacity];
        }

        return result;
    }

    private static bool MatchesFilter(LogEventRecord item, ExtendedLogQueryFilter filter)
    {
        if (filter.Level.HasValue && item.Level != filter.Level.Value)
        {
            return false;
        }

        if (filter.MinimumLevel.HasValue && item.Level < filter.MinimumLevel.Value)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(filter.Category) && !MatchesCategory(item.EventId, filter.Category))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(filter.RouteId) &&
            !string.Equals(item.RouteId, filter.RouteId, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (filter.CorrelationId.HasValue && item.CorrelationId != filter.CorrelationId.Value)
        {
            return false;
        }

        if (filter.SinceUtc.HasValue && item.Timestamp < filter.SinceUtc.Value.ToUniversalTime())
        {
            return false;
        }

        if (filter.UntilUtc.HasValue && item.Timestamp > filter.UntilUtc.Value.ToUniversalTime())
        {
            return false;
        }

        return true;
    }

    private static bool MatchesCategory(string eventId, string category)
    {
        string trimmed = category.Trim();
        if (eventId.Equals(trimmed, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!eventId.StartsWith(trimmed, StringComparison.OrdinalIgnoreCase) || eventId.Length <= trimmed.Length)
        {
            return false;
        }

        char separator = eventId[trimmed.Length];
        return separator is '.' or ':' or '-' or '_';
    }
}
