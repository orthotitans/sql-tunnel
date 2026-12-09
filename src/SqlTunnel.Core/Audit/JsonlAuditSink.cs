namespace SqlTunnel.Core.Audit;

using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Security;

public sealed class JsonlAuditSink : IAuditSink, IDisposable
{
    public const int MaxExportBundleBytes = 10 * 1024 * 1024;
    public const long DefaultMaxFileBytes = 10L * 1024 * 1024;
    public static readonly string GenesisHashSha256 = new('0', 64);

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly string _auditDirectory;
    private readonly LoggingConfig _loggingConfig;
    private readonly IClock _clock;
    private readonly long _maxFileBytes;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private string? _activeFilePath;
    private string? _activeDateKey;
    private long _activeSequence;
    private string _activePreviousHash = GenesisHashSha256;
    private bool _isHealthy = true;
    private bool _disposed;

    public JsonlAuditSink(
        string auditDirectory,
        LoggingConfig? loggingConfig = null,
        IClock? clock = null,
        long maxFileBytes = DefaultMaxFileBytes)
    {
        if (string.IsNullOrWhiteSpace(auditDirectory))
        {
            throw new ArgumentException("Audit directory path is required.", nameof(auditDirectory));
        }

        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxFileBytes, 0);

        _auditDirectory = Path.GetFullPath(auditDirectory);
        _loggingConfig = loggingConfig ?? new LoggingConfig();
        _clock = clock ?? SystemClock.Instance;
        _maxFileBytes = maxFileBytes;

        try
        {
            Directory.CreateDirectory(_auditDirectory);
            _isHealthy = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            _isHealthy = false;
        }
    }

    public bool IsHealthy => Volatile.Read(ref _isHealthy);

    public async Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteInternalAsync(auditEvent, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken) =>
        ExportAuditBundleAsync(maxBytes, actorSid: null, correlationId: null, fromUtc: null, toUtc: null, cancellationToken);

    public async Task<byte[]> ExportAuditBundleAsync(
        long maxBytes,
        string? actorSid = null,
        Guid? correlationId = null,
        DateTimeOffset? fromUtc = null,
        DateTimeOffset? toUtc = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxBytes, 0);

        long effectiveMaxBytes = Math.Min(maxBytes, MaxExportBundleBytes);

        List<string> auditFiles;
        string? activeSnapshotPath;
        long activeSnapshotLength;
        DateTimeOffset generatedAtUtc;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Record the export action itself before snapshotting so the export event is included and audited,
            // then immediately release _gate so concurrent WriteAsync calls are never blocked by multi-file ZIP I/O.
            var exportAudit = new AuditEvent(
                EventId: Guid.NewGuid(),
                CorrelationId: correlationId ?? Guid.NewGuid(),
                TimestampUtc: _clock.UtcNow,
                ActorSid: string.IsNullOrWhiteSpace(actorSid) ? "system" : actorSid,
                Action: AuditActions.AuditExported,
                Target: "audit-bundle",
                Outcome: "completed",
                Detail: $"maxBytes={effectiveMaxBytes}");

            await WriteInternalAsync(exportAudit, cancellationToken).ConfigureAwait(false);

            auditFiles = GetAuditFilesOrderedNewestFirst();
            activeSnapshotPath = _activeFilePath;
            activeSnapshotLength = activeSnapshotPath is not null && File.Exists(activeSnapshotPath)
                ? new FileInfo(activeSnapshotPath).Length
                : 0;
            generatedAtUtc = _clock.UtcNow;
        }
        finally
        {
            _gate.Release();
        }

        DateTimeOffset? normalizedFromUtc = fromUtc?.ToUniversalTime();
        DateTimeOffset? normalizedToUtc = toUtc?.ToUniversalTime();
        bool hasTimeFilter = normalizedFromUtc.HasValue || normalizedToUtc.HasValue;

        List<ExportSliceSpec> candidates = [];
        foreach (string filePath in auditFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryGetReadableLength(filePath, activeSnapshotPath, activeSnapshotLength, out long endOffset) ||
                endOffset <= 0)
            {
                continue;
            }

            if (hasTimeFilter)
            {
                bool hasMatches = await FileHasTimeFilterMatchesAsync(
                    filePath,
                    endOffset,
                    normalizedFromUtc,
                    normalizedToUtc,
                    cancellationToken).ConfigureAwait(false);
                if (!hasMatches)
                {
                    continue;
                }
            }

            candidates.Add(new ExportSliceSpec(
                filePath,
                Path.GetFileName(filePath),
                StartOffset: 0,
                EndOffset: endOffset,
                normalizedFromUtc,
                normalizedToUtc));
        }

        // Select newest files first up to budget, streaming directly into bounded ZIP memory without loading whole files into RAM.
        List<ExportSliceSpec> selected = [];
        bool truncated = false;
        byte[]? cachedFinalZip = null;

        for (int i = 0; i < candidates.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ExportSliceSpec candidate = candidates[i];
            List<ExportSliceSpec> trial = [.. selected, candidate];
            bool trialTruncated = truncated || i < candidates.Count - 1;

            byte[]? trialZip = await TryBuildZipBundleStreamingAsync(
                trial,
                trialTruncated,
                effectiveMaxBytes,
                generatedAtUtc,
                cancellationToken).ConfigureAwait(false);

            if (trialZip is not null)
            {
                selected.Add(candidate);
                cachedFinalZip = trialZip;
            }
            else
            {
                truncated = true;
                (ExportSliceSpec? trimmed, byte[]? trimmedZip) = await TryFitFileSuffixStreamingAsync(
                    selected,
                    candidate,
                    effectiveMaxBytes,
                    generatedAtUtc,
                    cancellationToken).ConfigureAwait(false);

                if (trimmed is not null && trimmedZip is not null)
                {
                    selected.Add(trimmed);
                    cachedFinalZip = trimmedZip;
                }

                break;
            }
        }

        if (selected.Count < candidates.Count && !truncated)
        {
            truncated = true;
            cachedFinalZip = null;
        }

        if (cachedFinalZip is not null && selected.Count <= 1)
        {
            return cachedFinalZip;
        }

        selected.Reverse();
        byte[]? finalZip = await TryBuildZipBundleStreamingAsync(
            selected,
            truncated,
            effectiveMaxBytes,
            generatedAtUtc,
            cancellationToken).ConfigureAwait(false);

        if (finalZip is null)
        {
            throw new InvalidOperationException(
                $"Requested export byte budget ({effectiveMaxBytes} bytes) is too small for the audit manifest.");
        }

        return finalZip;
    }

    public static AuditChainVerificationResult VerifyFileChain(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        string[] lines = File.ReadAllLines(filePath, Utf8NoBom);
        return VerifyLinesChain(lines);
    }

    public static AuditChainVerificationResult VerifyLinesChain(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);

        string expectedPreviousHash = GenesisHashSha256;
        long expectedSequence = 1;
        int lineNumber = 0;
        int validCount = 0;

        foreach (string line in lines)
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line))
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    "Unexpected blank line in audit journal.",
                    lineNumber);
            }

            AuditJournalEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize<AuditJournalEntry>(line, TunnelJsonOptions.Default);
            }
            catch (JsonException ex)
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    $"Invalid JSON in audit entry: {ex.Message}",
                    lineNumber);
            }

            if (entry is null)
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    "Null audit entry.",
                    lineNumber);
            }

            if (entry.Sequence != expectedSequence)
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    $"Sequence mismatch: expected {expectedSequence}, found {entry.Sequence}.",
                    lineNumber);
            }

            if (!string.Equals(entry.PreviousHashSha256, expectedPreviousHash, StringComparison.Ordinal))
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    "PreviousHashSha256 chain mismatch.",
                    lineNumber);
            }

            string computedHash = ComputeEntryHash(
                entry.Sequence,
                entry.EventId,
                entry.CorrelationId,
                entry.TimestampUtc,
                entry.ActorSid,
                entry.Action,
                entry.Target,
                entry.Outcome,
                entry.Revision,
                entry.ErrorCode,
                entry.Detail,
                entry.PreviousHashSha256);

            if (!string.Equals(entry.EntryHashSha256, computedHash, StringComparison.Ordinal))
            {
                return new AuditChainVerificationResult(
                    false,
                    validCount,
                    "EntryHashSha256 verification failed (tampered entry).",
                    lineNumber);
            }

            expectedPreviousHash = entry.EntryHashSha256;
            expectedSequence++;
            validCount++;
        }

        return new AuditChainVerificationResult(true, validCount);
    }

    public static string ComputeEntryHash(
        long sequence,
        Guid eventId,
        Guid correlationId,
        DateTimeOffset timestampUtc,
        string actorSid,
        string action,
        string target,
        string outcome,
        long? revision,
        ErrorCode? errorCode,
        string? detail,
        string previousHashSha256)
    {
        var payload = new AuditHashPayload(
            sequence,
            eventId,
            correlationId,
            timestampUtc.ToUniversalTime(),
            actorSid,
            action,
            target,
            outcome,
            revision,
            errorCode,
            detail,
            previousHashSha256);

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(payload, TunnelJsonOptions.Default);
        return Convert.ToHexString(SHA256.HashData(utf8));
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _gate.Dispose();
    }

    private async Task WriteInternalAsync(AuditEvent rawEvent, CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(_auditDirectory);

            AuditEvent sanitized = SecretRedactor.Redact(rawEvent);
            DateTimeOffset utcTimestamp = sanitized.TimestampUtc.ToUniversalTime();
            string dateKey = utcTimestamp.ToString("yyyyMMdd", CultureInfo.InvariantCulture);

            EnsureActiveFileForWrite(dateKey);

            long nextSequence = _activeSequence + 1;
            string entryHash = ComputeEntryHash(
                nextSequence,
                sanitized.EventId,
                sanitized.CorrelationId,
                utcTimestamp,
                sanitized.ActorSid,
                sanitized.Action,
                sanitized.Target,
                sanitized.Outcome,
                sanitized.Revision,
                sanitized.ErrorCode,
                sanitized.Detail,
                _activePreviousHash);

            var entry = new AuditJournalEntry(
                Sequence: nextSequence,
                EventId: sanitized.EventId,
                CorrelationId: sanitized.CorrelationId,
                TimestampUtc: utcTimestamp,
                ActorSid: sanitized.ActorSid,
                Action: sanitized.Action,
                Target: sanitized.Target,
                Outcome: sanitized.Outcome,
                Revision: sanitized.Revision,
                ErrorCode: sanitized.ErrorCode,
                Detail: sanitized.Detail,
                PreviousHashSha256: _activePreviousHash,
                EntryHashSha256: entryHash);

            string jsonLine = JsonSerializer.Serialize(entry, TunnelJsonOptions.Default) + "\n";
            byte[] lineBytes = Utf8NoBom.GetBytes(jsonLine);

            using (var stream = new FileStream(
                _activeFilePath!,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read,
                bufferSize: 4096,
                useAsync: true))
            {
                await stream.WriteAsync(lineBytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            _activeSequence = nextSequence;
            _activePreviousHash = entryHash;
            Volatile.Write(ref _isHealthy, true);

            EnforceRetentionAndCaps();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (AuditUnavailableException)
        {
            Volatile.Write(ref _isHealthy, false);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            Volatile.Write(ref _isHealthy, false);
            throw new AuditUnavailableException($"Failed to durably write audit record: {ex.Message}", ex);
        }
    }

    private void EnsureActiveFileForWrite(string dateKey)
    {
        if (_activeFilePath is not null &&
            string.Equals(_activeDateKey, dateKey, StringComparison.Ordinal) &&
            File.Exists(_activeFilePath))
        {
            var info = new FileInfo(_activeFilePath);
            if (info.Length < _maxFileBytes)
            {
                return;
            }
        }

        // Find highest index for this dateKey.
        string prefix = $"audit-{dateKey}-";
        string[] existing = Directory.GetFiles(_auditDirectory, $"{prefix}*.jsonl", SearchOption.TopDirectoryOnly)
            .OrderBy(static f => f, StringComparer.Ordinal)
            .ToArray();

        if (existing.Length > 0)
        {
            string latest = existing[^1];
            var latestInfo = new FileInfo(latest);

            // Verify integrity of latest file before appending or rotating so tampering cannot be hidden.
            AuditChainVerificationResult verification = VerifyFileChain(latest);
            if (!verification.IsValid)
            {
                throw new AuditUnavailableException(
                    $"Existing audit file '{Path.GetFileName(latest)}' failed hash chain verification at line {verification.FailedLineNumber}: {verification.FailureReason}");
            }

            if (latestInfo.Length < _maxFileBytes)
            {
                _activeFilePath = latest;
                _activeDateKey = dateKey;
                if (verification.ValidEntryCount > 0)
                {
                    string lastLine = File.ReadLines(latest, Utf8NoBom).Last();
                    AuditJournalEntry lastEntry = JsonSerializer.Deserialize<AuditJournalEntry>(lastLine, TunnelJsonOptions.Default)!;
                    _activeSequence = lastEntry.Sequence;
                    _activePreviousHash = lastEntry.EntryHashSha256;
                }
                else
                {
                    _activeSequence = 0;
                    _activePreviousHash = GenesisHashSha256;
                }

                return;
            }

            int nextIndex = ParseFileSequenceIndex(latest, prefix) + 1;
            _activeFilePath = Path.Combine(_auditDirectory, $"{prefix}{nextIndex:D4}.jsonl");
            _activeDateKey = dateKey;
            _activeSequence = 0;
            _activePreviousHash = GenesisHashSha256;
            return;
        }

        _activeFilePath = Path.Combine(_auditDirectory, $"{prefix}0001.jsonl");
        _activeDateKey = dateKey;
        _activeSequence = 0;
        _activePreviousHash = GenesisHashSha256;
    }

    private void EnforceRetentionAndCaps()
    {
        DateTimeOffset cutoffUtc = _clock.UtcNow.AddDays(-_loggingConfig.AuditRetentionDays);
        long maxTotalBytes = (long)_loggingConfig.AuditMaxMiB * 1024L * 1024L;

        List<FileInfo> files = Directory.GetFiles(_auditDirectory, "audit-*.jsonl", SearchOption.TopDirectoryOnly)
            .Select(static p => new FileInfo(p))
            .OrderBy(static f => f.Name, StringComparer.Ordinal)
            .ToList();

        foreach (FileInfo file in files.ToArray())
        {
            if (string.Equals(file.FullName, _activeFilePath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (TryParseFileDate(file.Name, out DateTimeOffset fileDateUtc) && fileDateUtc < cutoffUtc.Date)
            {
                file.Delete();
                files.Remove(file);
            }
        }

        long totalBytes = files.Sum(static f => f.Length);
        foreach (FileInfo file in files)
        {
            if (totalBytes <= maxTotalBytes)
            {
                break;
            }

            if (string.Equals(file.FullName, _activeFilePath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            long length = file.Length;
            file.Delete();
            totalBytes -= length;
        }
    }

    private List<string> GetAuditFilesOrderedNewestFirst()
    {
        if (!Directory.Exists(_auditDirectory))
        {
            return [];
        }

        return Directory.GetFiles(_auditDirectory, "audit-*.jsonl", SearchOption.TopDirectoryOnly)
            .OrderByDescending(static f => Path.GetFileName(f), StringComparer.Ordinal)
            .ToList();
    }

    private static bool TryGetReadableLength(
        string filePath,
        string? activeSnapshotPath,
        long activeSnapshotLength,
        out long endOffset)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists)
            {
                endOffset = 0;
                return false;
            }

            endOffset = activeSnapshotPath is not null &&
                        string.Equals(filePath, activeSnapshotPath, StringComparison.OrdinalIgnoreCase)
                ? Math.Min(info.Length, activeSnapshotLength)
                : info.Length;
            return endOffset > 0;
        }
        catch (IOException)
        {
            endOffset = 0;
            return false;
        }
    }

    private static FileStream OpenReadShared(string filePath) =>
        new(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 64 * 1024,
            useAsync: true);

    private static async Task<bool> FileHasTimeFilterMatchesAsync(
        string filePath,
        long endOffset,
        DateTimeOffset? fromUtc,
        DateTimeOffset? toUtc,
        CancellationToken cancellationToken)
    {
        try
        {
            await using FileStream fs = OpenReadShared(filePath);
            using var bounded = new BoundedReadStream(fs, endOffset);
            using var reader = new StreamReader(bounded, Utf8NoBom, detectEncodingFromByteOrderMarks: false, bufferSize: 64 * 1024, leaveOpen: true);

            while (await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
            {
                if (TryParseEntryInTimeRange(line, fromUtc, toUtc, out _))
                {
                    return true;
                }
            }
        }
        catch (FileNotFoundException)
        {
        }

        return false;
    }

    private static async Task<(ExportSliceSpec? Slice, byte[]? ZipBytes)> TryFitFileSuffixStreamingAsync(
        List<ExportSliceSpec> alreadySelected,
        ExportSliceSpec candidate,
        long maxBytes,
        DateTimeOffset generatedAtUtc,
        CancellationToken cancellationToken)
    {
        if (candidate.EndOffset <= 0)
        {
            return (null, null);
        }

        try
        {
            await using FileStream fs = OpenReadShared(candidate.FilePath);
            long effectiveEnd = Math.Min(fs.Length, candidate.EndOffset);
            if (effectiveEnd <= 0)
            {
                return (null, null);
            }

            long low = 0;
            long high = effectiveEnd - 1;
            ExportSliceSpec? bestSlice = null;
            byte[]? bestZip = null;

            // Fast narrowing jump for huge files so typical JSONL exports skip unnecessary early-file probes
            // without assuming any hard compression limit.
            long heuristicTail = effectiveEnd - (maxBytes * 8);
            if (heuristicTail > 0 && heuristicTail < effectiveEnd)
            {
                long alignedStart = await AlignToLineStartBackwardAsync(fs, heuristicTail, cancellationToken).ConfigureAwait(false);
                long lineEnd = await FindLineEndForwardAsync(fs, alignedStart, effectiveEnd, cancellationToken).ConfigureAwait(false);
                ExportSliceSpec jumpProbe = candidate with { StartOffset = alignedStart, EndOffset = effectiveEnd };
                byte[]? jumpZip = await TryBuildZipBundleStreamingAsync(
                    [.. alreadySelected, jumpProbe],
                    truncated: true,
                    maxBytes,
                    generatedAtUtc,
                    cancellationToken).ConfigureAwait(false);

                if (jumpZip is not null)
                {
                    bestSlice = jumpProbe;
                    bestZip = jumpZip;
                    high = alignedStart - 1;
                }
                else
                {
                    low = lineEnd;
                }
            }

            while (low <= high)
            {
                cancellationToken.ThrowIfCancellationRequested();
                long mid = low + ((high - low) / 2);

                // Invariant: [alignedStart, mid - 1] contains zero '\n', so alignedStart <= mid < lineEnd.
                long alignedStart = await AlignToLineStartBackwardAsync(fs, mid, cancellationToken).ConfigureAwait(false);
                long lineEnd = await FindLineEndForwardAsync(fs, alignedStart, effectiveEnd, cancellationToken).ConfigureAwait(false);

                ExportSliceSpec probeSlice = candidate with { StartOffset = alignedStart, EndOffset = effectiveEnd };
                List<ExportSliceSpec> trial = [.. alreadySelected, probeSlice];
                byte[]? trialZip = await TryBuildZipBundleStreamingAsync(
                    trial,
                    truncated: true,
                    maxBytes,
                    generatedAtUtc,
                    cancellationToken).ConfigureAwait(false);

                if (trialZip is not null)
                {
                    bestSlice = probeSlice;
                    bestZip = trialZip;
                    high = alignedStart - 1;
                }
                else
                {
                    low = lineEnd;
                }
            }

            return (bestSlice, bestZip);
        }
        catch (FileNotFoundException)
        {
            return (null, null);
        }
    }

    private static async Task<long> AlignToLineStartBackwardAsync(
        FileStream fs,
        long position,
        CancellationToken cancellationToken)
    {
        if (position <= 0)
        {
            return 0;
        }

        const int ChunkSize = 8192;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
        try
        {
            long cursor = position;
            while (cursor > 0)
            {
                int toRead = (int)Math.Min(ChunkSize, cursor);
                long start = cursor - toRead;
                fs.Position = start;

                int totalRead = 0;
                while (totalRead < toRead)
                {
                    int r = await fs.ReadAsync(buffer.AsMemory(totalRead, toRead - totalRead), cancellationToken).ConfigureAwait(false);
                    if (r == 0)
                    {
                        break;
                    }

                    totalRead += r;
                }

                int newlineIndex = buffer.AsSpan(0, totalRead).LastIndexOf((byte)'\n');
                if (newlineIndex >= 0)
                {
                    return start + newlineIndex + 1;
                }

                cursor = start;
            }

            return 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<long> FindLineEndForwardAsync(
        FileStream fs,
        long startOffset,
        long endLimit,
        CancellationToken cancellationToken)
    {
        const int ChunkSize = 8192;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
        try
        {
            fs.Position = startOffset;
            long cursor = startOffset;
            while (cursor < endLimit)
            {
                int toRead = (int)Math.Min(ChunkSize, endLimit - cursor);
                int r = await fs.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (r == 0)
                {
                    break;
                }

                int newlineIndex = buffer.AsSpan(0, r).IndexOf((byte)'\n');
                if (newlineIndex >= 0)
                {
                    return cursor + newlineIndex + 1;
                }

                cursor += r;
            }

            return endLimit;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<byte[]?> TryBuildZipBundleStreamingAsync(
        IReadOnlyList<ExportSliceSpec> slices,
        bool truncated,
        long maxBytes,
        DateTimeOffset generatedAtUtc,
        CancellationToken cancellationToken)
    {
        using var boundedOut = new BoundedZipMemoryStream(maxBytes);
        using (var archive = new ZipArchive(boundedOut, ZipArchiveMode.Create, leaveOpen: true))
        {
            List<AuditExportFileEntry> manifestFiles = new(slices.Count);

            foreach (ExportSliceSpec slice in slices)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string entryPath = $"audit/{slice.FileName}";
                ZipArchiveEntry zipEntry = archive.CreateEntry(entryPath, CompressionLevel.Optimal);

                AuditExportFileEntry? fileMeta;
                await using (Stream entryStream = zipEntry.Open())
                {
                    fileMeta = await StreamSliceIntoEntryAsync(
                        slice,
                        entryPath,
                        entryStream,
                        boundedOut,
                        cancellationToken).ConfigureAwait(false);
                }

                if (boundedOut.Exceeded)
                {
                    return null;
                }

                if (fileMeta is not null && fileMeta.EntryCount > 0)
                {
                    manifestFiles.Add(fileMeta);
                }
            }

            var manifest = new AuditExportManifest(
                FormatVersion: 1,
                GeneratedAtUtc: generatedAtUtc.ToUniversalTime(),
                Truncated: truncated,
                Files: manifestFiles);

            byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, TunnelJsonOptions.Indented);
            ZipArchiveEntry manifestEntry = archive.CreateEntry("manifest.json", CompressionLevel.Optimal);
            await using (Stream manifestStream = manifestEntry.Open())
            {
                await manifestStream.WriteAsync(manifestBytes, cancellationToken).ConfigureAwait(false);
            }
        }

        if (boundedOut.Exceeded || boundedOut.Length > maxBytes)
        {
            return null;
        }

        return boundedOut.ToArray();
    }

    private static async Task<AuditExportFileEntry?> StreamSliceIntoEntryAsync(
        ExportSliceSpec slice,
        string entryPath,
        Stream entryStream,
        BoundedZipMemoryStream boundedOut,
        CancellationToken cancellationToken)
    {
        try
        {
            await using FileStream fs = OpenReadShared(slice.FilePath);
            long effectiveEnd = Math.Min(fs.Length, slice.EndOffset);
            if (slice.StartOffset >= effectiveEnd)
            {
                return null;
            }

            fs.Position = slice.StartOffset;
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            if (!slice.FromUtc.HasValue && !slice.ToUtc.HasValue)
            {
                return await StreamRawSliceAsync(
                    fs,
                    slice.StartOffset,
                    effectiveEnd,
                    entryPath,
                    entryStream,
                    boundedOut,
                    hasher,
                    cancellationToken).ConfigureAwait(false);
            }

            return await StreamFilteredSliceAsync(
                fs,
                effectiveEnd - slice.StartOffset,
                slice.FromUtc,
                slice.ToUtc,
                entryPath,
                entryStream,
                boundedOut,
                hasher,
                cancellationToken).ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    private static async Task<AuditExportFileEntry?> StreamRawSliceAsync(
        FileStream fs,
        long startOffset,
        long endOffset,
        string entryPath,
        Stream entryStream,
        BoundedZipMemoryStream boundedOut,
        IncrementalHash hasher,
        CancellationToken cancellationToken)
    {
        const int BufferBytes = 64 * 1024;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferBytes);
        long sizeBytes = 0;
        int entryCount = 0;
        byte lastByte = 0;

        try
        {
            long remaining = endOffset - startOffset;
            while (remaining > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int toRead = (int)Math.Min(BufferBytes, remaining);
                int read = await fs.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                ReadOnlyMemory<byte> chunk = buffer.AsMemory(0, read);
                hasher.AppendData(chunk.Span);
                await entryStream.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                if (boundedOut.Exceeded)
                {
                    return null;
                }

                sizeBytes += read;
                entryCount += chunk.Span.Count((byte)'\n');
                lastByte = buffer[read - 1];
                remaining -= read;
            }

            if (sizeBytes > 0 && lastByte != (byte)'\n')
            {
                entryCount++;
            }

            string? firstHash = null;
            string? lastHash = null;
            if (sizeBytes > 0)
            {
                firstHash = await ReadEntryHashAtLineStartAsync(fs, startOffset, endOffset, cancellationToken).ConfigureAwait(false);
                long lastLineStart = await FindLastNonEmptyLineStartAsync(fs, startOffset, endOffset, cancellationToken).ConfigureAwait(false);
                lastHash = lastLineStart >= startOffset
                    ? await ReadEntryHashAtLineStartAsync(fs, lastLineStart, endOffset, cancellationToken).ConfigureAwait(false)
                    : firstHash;
            }

            return new AuditExportFileEntry(
                Path: entryPath,
                SizeBytes: sizeBytes,
                Sha256: Convert.ToHexString(hasher.GetHashAndReset()),
                EntryCount: entryCount,
                FirstEntryHashSha256: firstHash,
                LastEntryHashSha256: lastHash);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<AuditExportFileEntry?> StreamFilteredSliceAsync(
        FileStream fs,
        long remainingBytes,
        DateTimeOffset? fromUtc,
        DateTimeOffset? toUtc,
        string entryPath,
        Stream entryStream,
        BoundedZipMemoryStream boundedOut,
        IncrementalHash hasher,
        CancellationToken cancellationToken)
    {
        using var boundedRead = new BoundedReadStream(fs, remainingBytes);
        using var reader = new StreamReader(boundedRead, Utf8NoBom, detectEncodingFromByteOrderMarks: false, bufferSize: 64 * 1024, leaveOpen: true);

        byte[] lineScratch = ArrayPool<byte>.Shared.Rent(4096);
        long sizeBytes = 0;
        int entryCount = 0;
        string? firstHash = null;
        string? lastHash = null;

        try
        {
            while (await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
            {
                if (!TryParseEntryInTimeRange(line, fromUtc, toUtc, out AuditJournalEntry? entry) || entry is null)
                {
                    continue;
                }

                int needed = Utf8NoBom.GetByteCount(line) + 1;
                if (lineScratch.Length < needed)
                {
                    ArrayPool<byte>.Shared.Return(lineScratch);
                    lineScratch = ArrayPool<byte>.Shared.Rent(needed);
                }

                int written = Utf8NoBom.GetBytes(line, lineScratch);
                lineScratch[written] = (byte)'\n';
                ReadOnlyMemory<byte> lineMem = lineScratch.AsMemory(0, written + 1);

                hasher.AppendData(lineMem.Span);
                await entryStream.WriteAsync(lineMem, cancellationToken).ConfigureAwait(false);
                if (boundedOut.Exceeded)
                {
                    return null;
                }

                sizeBytes += lineMem.Length;
                entryCount++;
                firstHash ??= entry.EntryHashSha256;
                lastHash = entry.EntryHashSha256;
            }

            if (entryCount == 0)
            {
                return null;
            }

            return new AuditExportFileEntry(
                Path: entryPath,
                SizeBytes: sizeBytes,
                Sha256: Convert.ToHexString(hasher.GetHashAndReset()),
                EntryCount: entryCount,
                FirstEntryHashSha256: firstHash,
                LastEntryHashSha256: lastHash);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(lineScratch);
        }
    }

    private static bool TryParseEntryInTimeRange(
        string line,
        DateTimeOffset? fromUtc,
        DateTimeOffset? toUtc,
        out AuditJournalEntry? entry)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        try
        {
            entry = JsonSerializer.Deserialize<AuditJournalEntry>(line, TunnelJsonOptions.Default);
        }
        catch (JsonException)
        {
            return false;
        }

        if (entry is null)
        {
            return false;
        }

        DateTimeOffset ts = entry.TimestampUtc.ToUniversalTime();
        if (fromUtc.HasValue && ts < fromUtc.Value)
        {
            return false;
        }

        if (toUtc.HasValue && ts > toUtc.Value)
        {
            return false;
        }

        return true;
    }

    private static async Task<long> FindLastNonEmptyLineStartAsync(
        FileStream fs,
        long startOffset,
        long endOffset,
        CancellationToken cancellationToken)
    {
        long end = endOffset;
        while (end > startOffset)
        {
            fs.Position = end - 1;
            int b = fs.ReadByte();
            if (b is '\n' or '\r' or ' ' or '\t')
            {
                end--;
                continue;
            }

            long lineStart = await AlignToLineStartBackwardAsync(fs, end - 1, cancellationToken).ConfigureAwait(false);
            return Math.Max(startOffset, lineStart);
        }

        return -1;
    }

    private static async Task<string?> ReadEntryHashAtLineStartAsync(
        FileStream fs,
        long lineStart,
        long endOffset,
        CancellationToken cancellationToken)
    {
        if (lineStart >= endOffset)
        {
            return null;
        }

        long lineEnd = await FindLineEndForwardAsync(fs, lineStart, endOffset, cancellationToken).ConfigureAwait(false);
        int byteLen = (int)Math.Min(64 * 1024, lineEnd - lineStart);
        if (byteLen <= 0)
        {
            return null;
        }

        byte[] buf = ArrayPool<byte>.Shared.Rent(byteLen);
        try
        {
            fs.Position = lineStart;
            int total = 0;
            while (total < byteLen)
            {
                int r = await fs.ReadAsync(buf.AsMemory(total, byteLen - total), cancellationToken).ConfigureAwait(false);
                if (r == 0)
                {
                    break;
                }

                total += r;
            }

            ReadOnlySpan<byte> trimmed = buf.AsSpan(0, total).TrimEnd((byte)'\n').TrimEnd((byte)'\r');
            if (trimmed.IsEmpty)
            {
                return null;
            }

            try
            {
                return JsonSerializer.Deserialize<AuditJournalEntry>(trimmed, TunnelJsonOptions.Default)?.EntryHashSha256;
            }
            catch (JsonException)
            {
                return null;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static int ParseFileSequenceIndex(string filePath, string prefix)
    {
        string name = Path.GetFileNameWithoutExtension(filePath);
        if (name.StartsWith(prefix, StringComparison.Ordinal) &&
            int.TryParse(name[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int idx))
        {
            return idx;
        }

        return 0;
    }

    private static bool TryParseFileDate(string fileName, out DateTimeOffset dateUtc)
    {
        dateUtc = default;
        if (!fileName.StartsWith("audit-", StringComparison.Ordinal) || fileName.Length < 14)
        {
            return false;
        }

        string datePart = fileName.Substring(6, 8);
        if (DateTime.TryParseExact(
            datePart,
            "yyyyMMdd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTime parsed))
        {
            dateUtc = new DateTimeOffset(parsed, TimeSpan.Zero);
            return true;
        }

        return false;
    }

    private sealed record ExportSliceSpec(
        string FilePath,
        string FileName,
        long StartOffset,
        long EndOffset,
        DateTimeOffset? FromUtc,
        DateTimeOffset? ToUtc);

    private sealed class BoundedZipMemoryStream(long maxBytes) : Stream
    {
        private readonly MemoryStream _inner = new((int)Math.Min(maxBytes, 256 * 1024));
        private readonly long _maxBytes = maxBytes;

        public bool Exceeded { get; private set; }

        public override bool CanRead => false;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => true;
        public override long Length => _inner.Length;
        public override long Position
        {
            get => _inner.Position;
            set
            {
                if (!Exceeded)
                {
                    _inner.Position = value;
                }
            }
        }

        public byte[] ToArray() => _inner.ToArray();

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => Exceeded ? _inner.Position : _inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Exceeded)
            {
                return;
            }

            if (_inner.Length + buffer.Length > _maxBytes)
            {
                Exceeded = true;
                return;
            }

            _inner.Write(buffer);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class BoundedReadStream(Stream inner, long maxBytes) : Stream
    {
        private readonly Stream _inner = inner;
        private long _remaining = maxBytes;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0)
            {
                return 0;
            }

            int toRead = (int)Math.Min(count, _remaining);
            int read = _inner.Read(buffer, offset, toRead);
            _remaining -= read;
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_remaining <= 0)
            {
                return 0;
            }

            int toRead = (int)Math.Min(buffer.Length, _remaining);
            int read = await _inner.ReadAsync(buffer[..toRead], cancellationToken).ConfigureAwait(false);
            _remaining -= read;
            return read;
        }
    }

    private sealed record AuditHashPayload(
        [property: JsonPropertyName("sequence")] long Sequence,
        [property: JsonPropertyName("eventId")] Guid EventId,
        [property: JsonPropertyName("correlationId")] Guid CorrelationId,
        [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
        [property: JsonPropertyName("actorSid")] string ActorSid,
        [property: JsonPropertyName("action")] string Action,
        [property: JsonPropertyName("target")] string Target,
        [property: JsonPropertyName("outcome")] string Outcome,
        [property: JsonPropertyName("revision")] long? Revision,
        [property: JsonPropertyName("errorCode")] ErrorCode? ErrorCode,
        [property: JsonPropertyName("detail")] string? Detail,
        [property: JsonPropertyName("previousHashSha256")] string PreviousHashSha256);
}
