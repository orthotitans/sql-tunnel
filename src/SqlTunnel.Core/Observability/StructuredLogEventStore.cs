namespace SqlTunnel.Core.Observability;

using System.Collections.Concurrent;
using System.Globalization;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

/// <summary>
/// Thread-safe, bounded diagnostic log store with structured JSONL file rotation/retention,
/// strict secret/SQL redaction, HMAC-SHA256 cursor pagination, and support bundle export.
/// </summary>
public sealed class StructuredLogEventStore : ILogEventStore, IDisposable, IAsyncDisposable
{
    private const string EndpointListLogs = "listLogs";
    private const string ActiveFileName = "diagnostics.jsonl";
    private const string ArchivePrefix = "diagnostics-";
    private const string FileExtension = ".jsonl";
    private const int ActiveStreamBufferBytes = 64 * 1024;
    private const int MaxQueuedDiskEvents = 32_768;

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
    private readonly object _diskIoGate = new();
    private readonly object _errorSync = new();
    private readonly IClock _clock;
    private readonly StructuredLogEventStoreOptions _options;
    private readonly SignedLogCursorCodec _cursorCodec;
    private readonly LogEventRecord[] _ringBuffer;
    private readonly int _ringCapacity;
    private readonly SupportBundleExporter _supportBundleExporter;
    private readonly bool _hasLogDirectory;

    private readonly ConcurrentQueue<byte[]>? _diskQueue;
    private readonly ConcurrentQueue<TaskCompletionSource>? _pendingFlushes;
    private readonly Channel<byte>? _wakeupChannel;
    private readonly Task? _writerTask;

    private FileStream? _activeStream;
    private LoggingConfig _loggingConfig;
    private int _minimumLevel;
    private int _ringHead;
    private int _ringCount;
    private long _nextSequence = 1;
    private long _lastTimestampUtcTicks = long.MinValue;
    private long _lastSequenceNumber;
    private bool _isTimestampMonotonic = true;
    private long _archiveCounter;
    private long _currentFileBytes;
    private int _queuedDiskEvents;
    private long _droppedDiskEvents;
    private volatile bool _isHealthy = true;
    private bool _directoryReady;
    private string? _lastWriteError;
    private volatile bool _disposed;
    private int _disposeSignaled;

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
        _hasLogDirectory = !string.IsNullOrWhiteSpace(_options.LogDirectory);

        _supportBundleExporter = new SupportBundleExporter(
            _clock,
            this,
            metricsRegistry,
            certificateInventory,
            routeRegistry);

        if (_hasLogDirectory)
        {
            InitializeFileStorage();
            _diskQueue = new ConcurrentQueue<byte[]>();
            _pendingFlushes = new ConcurrentQueue<TaskCompletionSource>();
            _wakeupChannel = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false
            });
            _writerTask = Task.Run(RunDiskWriterLoopAsync);
        }
    }

    public bool IsHealthy => _isHealthy;

    public long DroppedDiskEventCount => Interlocked.Read(ref _droppedDiskEvents);

    public string? LastWriteError
    {
        get
        {
            lock (_errorSync)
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
        }

        if (_hasLogDirectory)
        {
            lock (_diskIoGate)
            {
                if (!_disposed)
                {
                    TryPruneFilesUnderDiskGate();
                }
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

        // Redact and serialize outside _sync to keep lock holds allocation-free and I/O-free.
        LogEventRecord sanitized = LogRedactor.RedactRecord(logEvent, _clock.UtcNow, sequenceNumber: 0);
        byte[]? lineBytes = _hasLogDirectory ? SerializeLogLine(sanitized) : null;

        lock (_sync)
        {
            if (_disposed || (int)sanitized.Level < _minimumLevel)
            {
                return;
            }

            long seq = _nextSequence++;
            LogEventRecord finalRecord = sanitized with { SequenceNumber = seq };
            AppendToRingBufferLocked(finalRecord);
        }

        if (lineBytes is not null && _diskQueue is not null && _wakeupChannel is not null)
        {
            if (Interlocked.Increment(ref _queuedDiskEvents) <= MaxQueuedDiskEvents)
            {
                _diskQueue.Enqueue(lineBytes);
                _wakeupChannel.Writer.TryWrite(1);
            }
            else
            {
                Interlocked.Decrement(ref _queuedDiskEvents);
                Interlocked.Increment(ref _droppedDiskEvents);
            }
        }
    }

    public async Task FlushAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_hasLogDirectory || _pendingFlushes is null || _wakeupChannel is null || _writerTask is null)
        {
            return;
        }

        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingFlushes.Enqueue(tcs);
        _wakeupChannel.Writer.TryWrite(1);

        if (_disposed || _writerTask.IsCompleted)
        {
            await _writerTask.ConfigureAwait(false);
            tcs.TrySetResult();
            return;
        }

        Task completed = await Task.WhenAny(tcs.Task, _writerTask).WaitAsync(cancellationToken).ConfigureAwait(false);
        if (ReferenceEquals(completed, _writerTask))
        {
            await _writerTask.ConfigureAwait(false);
        }
    }

    public int PruneFiles()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_hasLogDirectory)
        {
            return 0;
        }

        lock (_diskIoGate)
        {
            return TryPruneFilesUnderDiskGate();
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

            LoggingConfig cfg = GetLoggingConfigSnapshot();
            int maxDays = Math.Min(
                StructuredLogEventStoreOptions.MaxQueryWindowDays,
                Math.Max(1, cfg.DiagnosticRetentionDays));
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
        bool isMonotonic;
        long currentMaxSeq;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            snapshot = SnapshotRingBufferLocked();
            isMonotonic = _isTimestampMonotonic;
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
        var pageItems = new List<LogEventRecord>(pageSize);
        bool hasMore = false;

        if (isMonotonic)
        {
            for (int i = snapshot.Length - 1; i >= 0; i--)
            {
                LogEventRecord item = snapshot[i];
                if (item.SequenceNumber > anchorSeq || !MatchesFilter(item, filter))
                {
                    continue;
                }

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
        }
        else
        {
            var filtered = new List<LogEventRecord>(Math.Min(snapshot.Length, pageSize + 1));
            for (int i = 0; i < snapshot.Length; i++)
            {
                LogEventRecord item = snapshot[i];
                if (item.SequenceNumber > anchorSeq || !MatchesFilter(item, filter))
                {
                    continue;
                }

                filtered.Add(item);
            }

            filtered.Sort(CompareDescending);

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

    internal IReadOnlyList<LogEventRecord> GetRecentOrderedSnapshot(int maxCount)
    {
        if (maxCount <= 0)
        {
            return [];
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_ringCount == 0)
            {
                return [];
            }

            if (_isTimestampMonotonic)
            {
                int count = Math.Min(_ringCount, maxCount);
                var result = new LogEventRecord[count];
                for (int i = 0; i < count; i++)
                {
                    int idx = (_ringHead + _ringCount - 1 - i) % _ringCapacity;
                    result[i] = _ringBuffer[idx];
                }

                return result;
            }

            LogEventRecord[] all = SnapshotRingBufferLocked();
            Array.Sort(all, CompareDescending);
            if (all.Length <= maxCount)
            {
                return all;
            }

            return all[..maxCount];
        }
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
        SignalDispose();
        if (_writerTask is not null)
        {
            try
            {
                _writerTask.Wait(TimeSpan.FromSeconds(5));
            }
            catch (AggregateException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        SignalDispose();
        if (_writerTask is not null)
        {
            try
            {
                await _writerTask.ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    private void SignalDispose()
    {
        if (Interlocked.Exchange(ref _disposeSignaled, 1) != 0)
        {
            return;
        }

        lock (_sync)
        {
            _disposed = true;
        }

        _wakeupChannel?.Writer.TryComplete();
    }

    private void InitializeFileStorage()
    {
        lock (_diskIoGate)
        {
            try
            {
                string directory = _options.LogDirectory!;
                Directory.CreateDirectory(directory);
                _directoryReady = true;

                TryPruneFilesUnderDiskGate();
                lock (_sync)
                {
                    LoadExistingLogsIntoRingBufferLocked(directory);
                }

                string activePath = Path.Combine(directory, ActiveFileName);
                using (FileStream initStream = OpenActiveStream(activePath))
                {
                    _currentFileBytes = initStream.Length;
                }

                MarkDiskHealthy();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                CloseActiveStream();
                _directoryReady = false;
                MarkDiskUnhealthy(ex);
            }
        }
    }

    private async Task RunDiskWriterLoopAsync()
    {
        try
        {
            while (await _wakeupChannel!.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_wakeupChannel.Reader.TryRead(out _))
                {
                }

                DrainDiskQueueBatch();
            }
        }
        catch (ChannelClosedException)
        {
        }
        finally
        {
            DrainDiskQueueBatch();
            lock (_diskIoGate)
            {
                try
                {
                    _activeStream?.Flush();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    MarkDiskUnhealthy(ex);
                }
                finally
                {
                    CloseActiveStream();
                }
            }
        }
    }

    private void DrainDiskQueueBatch()
    {
        if (_diskQueue is null || _pendingFlushes is null)
        {
            return;
        }

        // Snapshot flush fences before draining _diskQueue so any Record() called before FlushAsync()
        // is guaranteed to be drained and flushed before those fences complete.
        int flushCount = _pendingFlushes.Count;
        List<TaskCompletionSource>? flushesToComplete = flushCount > 0 ? new List<TaskCompletionSource>(flushCount) : null;
        while (flushesToComplete is not null && flushesToComplete.Count < flushCount && _pendingFlushes.TryDequeue(out TaskCompletionSource? tcs))
        {
            flushesToComplete.Add(tcs);
        }

        if (_diskQueue.IsEmpty && (flushesToComplete is null || flushesToComplete.Count == 0))
        {
            return;
        }

        lock (_diskIoGate)
        {
            try
            {
                string directory = _options.LogDirectory!;
                while (_diskQueue.TryDequeue(out byte[]? lineBytes))
                {
                    Interlocked.Decrement(ref _queuedDiskEvents);
                    WriteJsonlLineUnderDiskGate(directory, lineBytes);
                }

                if (_activeStream is not null)
                {
                    try
                    {
                        _activeStream.Flush();
                        MarkDiskHealthy();
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                    {
                        _directoryReady = false;
                        MarkDiskUnhealthy(ex);
                    }
                }
            }
            finally
            {
                // Release the write handle after each drained batch so external File.ReadAllText callers do not hit sharing violations.
                CloseActiveStream();
            }
        }

        if (flushesToComplete is not null)
        {
            foreach (TaskCompletionSource tcs in flushesToComplete)
            {
                tcs.TrySetResult();
            }
        }
    }

    private void WriteJsonlLineUnderDiskGate(string directory, byte[] lineBytes)
    {
        try
        {
            if (!_directoryReady)
            {
                Directory.CreateDirectory(directory);
                _directoryReady = true;
            }

            long maxFileBytes = GetMaxFileBytes();
            if (_currentFileBytes > 0 && _currentFileBytes + lineBytes.Length > maxFileBytes)
            {
                RotateActiveFileUnderDiskGate(directory);
            }

            if (_activeStream is null)
            {
                string activePath = Path.Combine(directory, ActiveFileName);
                _activeStream = OpenActiveStream(activePath);
                _currentFileBytes = _activeStream.Length;
            }

            _activeStream.Write(lineBytes, 0, lineBytes.Length);
            _currentFileBytes += lineBytes.Length;
            MarkDiskHealthy();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            CloseActiveStream();
            _directoryReady = false;
            MarkDiskUnhealthy(ex);
        }
    }

    private static FileStream OpenActiveStream(string activePath) =>
        new(
            activePath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite,
            ActiveStreamBufferBytes,
            FileOptions.None);

    private void CloseActiveStream()
    {
        if (_activeStream is null)
        {
            return;
        }

        try
        {
            _activeStream.Dispose();
        }
        catch (IOException)
        {
        }
        finally
        {
            _activeStream = null;
        }
    }

    private void RotateActiveFileUnderDiskGate(string directory)
    {
        CloseActiveStream();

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
        TryPruneFilesUnderDiskGate();
    }

    private int TryPruneFilesUnderDiskGate()
    {
        string? directory = _options.LogDirectory;
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return 0;
        }

        try
        {
            int deleted = 0;
            LoggingConfig cfg = GetLoggingConfigSnapshot();
            DateTimeOffset nowUtc = _clock.UtcNow.ToUniversalTime();
            TimeSpan retention = TimeSpan.FromDays(Math.Max(1, cfg.DiagnosticRetentionDays));
            int maxFiles = Math.Max(1, cfg.DiagnosticFileCount);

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
            MarkDiskUnhealthy(ex);
            return 0;
        }
    }

    private void MarkDiskHealthy()
    {
        _isHealthy = true;
        lock (_errorSync)
        {
            _lastWriteError = null;
        }
    }

    private void MarkDiskUnhealthy(Exception ex)
    {
        _isHealthy = false;
        string redacted = LogRedactor.Redact(ex.Message);
        lock (_errorSync)
        {
            _lastWriteError = redacted;
        }
    }

    private LoggingConfig GetLoggingConfigSnapshot()
    {
        lock (_sync)
        {
            return _loggingConfig;
        }
    }

    private static int CompareDescending(LogEventRecord a, LogEventRecord b)
    {
        int tsCompare = b.Timestamp.UtcTicks.CompareTo(a.Timestamp.UtcTicks);
        return tsCompare != 0 ? tsCompare : b.SequenceNumber.CompareTo(a.SequenceNumber);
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

        LoggingConfig cfg = GetLoggingConfigSnapshot();
        return Math.Max(1, cfg.DiagnosticFileMiB) * 1024L * 1024L;
    }

    private void AppendToRingBufferLocked(LogEventRecord record)
    {
        long tsTicks = record.Timestamp.UtcTicks;
        if (_ringCount > 0 &&
            (tsTicks < _lastTimestampUtcTicks ||
             (tsTicks == _lastTimestampUtcTicks && record.SequenceNumber <= _lastSequenceNumber)))
        {
            _isTimestampMonotonic = false;
        }

        _lastTimestampUtcTicks = tsTicks;
        _lastSequenceNumber = record.SequenceNumber;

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
