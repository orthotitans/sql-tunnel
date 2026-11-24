namespace SqlTunnel.Core.Audit;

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

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Record the export action itself before snapshotting so the export event is included and audited.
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

            List<string> auditFiles = GetAuditFilesOrderedNewestFirst();
            List<PreparedExportFile> candidates = [];
            bool truncated = false;

            foreach (string filePath in auditFiles)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string[] lines = await File.ReadAllLinesAsync(filePath, Utf8NoBom, cancellationToken).ConfigureAwait(false);
                List<string> filteredLines = FilterLinesByTimeRange(lines, fromUtc, toUtc, out int matchedEntries, out string? firstHash, out string? lastHash);
                if (filteredLines.Count == 0)
                {
                    continue;
                }

                string fileName = Path.GetFileName(filePath);
                byte[] contentBytes = Utf8NoBom.GetBytes(string.Join("\n", filteredLines) + "\n");
                candidates.Add(new PreparedExportFile(
                    fileName,
                    contentBytes,
                    filteredLines,
                    matchedEntries,
                    firstHash,
                    lastHash));
            }

            // Include newest files first up to budget, then emit them in chronological order inside the ZIP.
            List<PreparedExportFile> selected = [];
            foreach (PreparedExportFile file in candidates)
            {
                List<PreparedExportFile> trial = [.. selected, file];
                byte[] trialZip = BuildZipBundle(trial, truncated, _clock.UtcNow);
                if (trialZip.Length <= effectiveMaxBytes)
                {
                    selected.Add(file);
                }
                else
                {
                    truncated = true;
                    // Try trimming oldest lines from this file so the newest records still fit.
                    PreparedExportFile? trimmed = TryFitFileSuffix(selected, file, effectiveMaxBytes, _clock.UtcNow);
                    if (trimmed is not null)
                    {
                        selected.Add(trimmed);
                    }

                    break;
                }
            }

            if (selected.Count < candidates.Count && !truncated)
            {
                truncated = true;
            }

            selected.Reverse();
            byte[] finalZip = BuildZipBundle(selected, truncated, _clock.UtcNow);
            if (finalZip.Length > effectiveMaxBytes)
            {
                throw new InvalidOperationException(
                    $"Requested export byte budget ({effectiveMaxBytes} bytes) is too small for the audit manifest.");
            }

            return finalZip;
        }
        finally
        {
            _gate.Release();
        }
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

    private static List<string> FilterLinesByTimeRange(
        string[] lines,
        DateTimeOffset? fromUtc,
        DateTimeOffset? toUtc,
        out int entryCount,
        out string? firstHash,
        out string? lastHash)
    {
        List<string> result = [];
        entryCount = 0;
        firstHash = null;
        lastHash = null;

        foreach (string line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            AuditJournalEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize<AuditJournalEntry>(line, TunnelJsonOptions.Default);
            }
            catch (JsonException)
            {
                continue;
            }

            if (entry is null)
            {
                continue;
            }

            DateTimeOffset ts = entry.TimestampUtc.ToUniversalTime();
            if (fromUtc.HasValue && ts < fromUtc.Value.ToUniversalTime())
            {
                continue;
            }

            if (toUtc.HasValue && ts > toUtc.Value.ToUniversalTime())
            {
                continue;
            }

            result.Add(line);
            entryCount++;
            firstHash ??= entry.EntryHashSha256;
            lastHash = entry.EntryHashSha256;
        }

        return result;
    }

    private static PreparedExportFile? TryFitFileSuffix(
        List<PreparedExportFile> alreadySelected,
        PreparedExportFile candidate,
        long maxBytes,
        DateTimeOffset generatedAtUtc)
    {
        int totalLines = candidate.Lines.Count;
        if (totalLines <= 1)
        {
            return null;
        }

        int low = 1;
        int high = totalLines - 1;
        PreparedExportFile? best = null;

        while (low <= high)
        {
            int takeCount = low + ((high - low) / 2);
            List<string> suffixLines = candidate.Lines.Skip(totalLines - takeCount).ToList();
            byte[] suffixBytes = Utf8NoBom.GetBytes(string.Join("\n", suffixLines) + "\n");

            string? firstHash = null;
            string? lastHash = null;
            if (suffixLines.Count > 0)
            {
                firstHash = JsonSerializer.Deserialize<AuditJournalEntry>(suffixLines[0], TunnelJsonOptions.Default)?.EntryHashSha256;
                lastHash = JsonSerializer.Deserialize<AuditJournalEntry>(suffixLines[^1], TunnelJsonOptions.Default)?.EntryHashSha256;
            }

            var partial = new PreparedExportFile(
                candidate.FileName,
                suffixBytes,
                suffixLines,
                suffixLines.Count,
                firstHash,
                lastHash);

            List<PreparedExportFile> trial = [.. alreadySelected, partial];
            byte[] trialZip = BuildZipBundle(trial, truncated: true, generatedAtUtc);
            if (trialZip.Length <= maxBytes)
            {
                best = partial;
                low = takeCount + 1;
            }
            else
            {
                high = takeCount - 1;
            }
        }

        return best;
    }

    private static byte[] BuildZipBundle(
        IReadOnlyList<PreparedExportFile> files,
        bool truncated,
        DateTimeOffset generatedAtUtc)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            List<AuditExportFileEntry> manifestFiles = new(files.Count);

            foreach (PreparedExportFile file in files)
            {
                string entryPath = $"audit/{file.FileName}";
                ZipArchiveEntry zipEntry = archive.CreateEntry(entryPath, CompressionLevel.Optimal);
                using (Stream entryStream = zipEntry.Open())
                {
                    entryStream.Write(file.ContentBytes, 0, file.ContentBytes.Length);
                }

                manifestFiles.Add(new AuditExportFileEntry(
                    Path: entryPath,
                    SizeBytes: file.ContentBytes.LongLength,
                    Sha256: Convert.ToHexString(SHA256.HashData(file.ContentBytes)),
                    EntryCount: file.EntryCount,
                    FirstEntryHashSha256: file.FirstHashSha256,
                    LastEntryHashSha256: file.LastHashSha256));
            }

            var manifest = new AuditExportManifest(
                FormatVersion: 1,
                GeneratedAtUtc: generatedAtUtc.ToUniversalTime(),
                Truncated: truncated,
                Files: manifestFiles);

            byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, TunnelJsonOptions.Indented);
            ZipArchiveEntry manifestEntry = archive.CreateEntry("manifest.json", CompressionLevel.Optimal);
            using Stream manifestStream = manifestEntry.Open();
            manifestStream.Write(manifestBytes, 0, manifestBytes.Length);
        }

        return ms.ToArray();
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

    private sealed record PreparedExportFile(
        string FileName,
        byte[] ContentBytes,
        List<string> Lines,
        int EntryCount,
        string? FirstHashSha256,
        string? LastHashSha256);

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
