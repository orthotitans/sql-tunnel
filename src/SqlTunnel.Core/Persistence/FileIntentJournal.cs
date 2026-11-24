namespace SqlTunnel.Core.Persistence;

using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter<IntentJournalState>))]
public enum IntentJournalState
{
    [JsonStringEnumMemberName("Pending")]
    Pending,

    [JsonStringEnumMemberName("Committed")]
    Committed,

    [JsonStringEnumMemberName("RolledBack")]
    RolledBack
}

public enum JournalRecoveryAction
{
    None,
    CompletedCommit,
    RolledBack
}

public sealed record FileIntentJournalEntry(
    [property: JsonPropertyName("operationId")] Guid IntentId,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("previousRevision")] long PreviousRevision,
    [property: JsonPropertyName("targetRevision")] long TargetRevision,
    [property: JsonPropertyName("committedRevision")] long? CommittedRevision,
    [property: JsonPropertyName("actorSid")] string ActorSid,
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("updatedAtUtc")] DateTimeOffset UpdatedAtUtc,
    [property: JsonPropertyName("phase")] ConfigIntentPhase Phase,
    [property: JsonPropertyName("state")] IntentJournalState State,
    [property: JsonPropertyName("sha256")] string CandidateSha256,
    [property: JsonPropertyName("detail")] string? Detail = null)
{
    public ConfigIntentRecord ToContract() => new(
        IntentId,
        CorrelationId,
        PreviousRevision,
        CommittedRevision ?? TargetRevision,
        ActorSid,
        CreatedAtUtc,
        Phase,
        CandidateSha256);
}

public sealed record JournalRecoveryResult(
    bool Recovered,
    JournalRecoveryAction Action,
    FileIntentJournalEntry? Entry);

public sealed class FileIntentJournal : IIntentJournal, IDisposable
{
    private const int DefaultMaxEntries = 256;
    private const string DefaultFileName = "intent-journal.json";

    private static readonly JsonSerializerOptions JournalJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private readonly IClock _clock;
    private readonly int _maxEntries;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public FileIntentJournal(
        string journalPath,
        IClock? clock = null,
        int maxEntries = DefaultMaxEntries)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);

        string fullPath = Path.GetFullPath(journalPath);
        if (Directory.Exists(fullPath) ||
            string.IsNullOrEmpty(Path.GetExtension(fullPath)))
        {
            JournalFilePath = Path.Combine(fullPath, DefaultFileName);
        }
        else
        {
            JournalFilePath = fullPath;
        }

        _clock = clock ?? SystemClock.Instance;
        _maxEntries = maxEntries;
    }

    public string JournalFilePath { get; }

    public async Task WriteIntentAsync(ConfigIntentRecord intent, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(intent);
        cancellationToken.ThrowIfCancellationRequested();

        if (intent.IntentId == Guid.Empty)
        {
            throw new ArgumentException("IntentId must not be empty.", nameof(intent));
        }

        if (string.IsNullOrWhiteSpace(intent.CandidateSha256))
        {
            throw new ArgumentException("CandidateSha256 must not be empty.", nameof(intent));
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            FileIntentJournalEntry? existing = FindUnresolvedPending(entries);
            if (existing is not null && existing.IntentId != intent.IntentId)
            {
                throw new InvalidOperationException(
                    $"Cannot write new intent '{intent.IntentId}' while unresolved intent '{existing.IntentId}' is pending.");
            }

            DateTimeOffset now = _clock.UtcNow;
            DateTimeOffset created = intent.CreatedAtUtc == default ? now : intent.CreatedAtUtc.ToUniversalTime();
            var entry = new FileIntentJournalEntry(
                intent.IntentId,
                intent.CorrelationId,
                intent.PreviousRevision,
                intent.TargetRevision,
                CommittedRevision: null,
                intent.ActorSid,
                created,
                now,
                ConfigIntentPhase.PendingCandidate,
                IntentJournalState.Pending,
                intent.CandidateSha256.ToUpperInvariant());

            UpsertEntry(entries, entry);
            await PersistEntriesCoreAsync(entries, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task MarkCommittedAsync(Guid intentId, long committedRevision, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            int index = FindIndexById(entries, intentId);
            if (index < 0)
            {
                throw new KeyNotFoundException($"Intent journal entry '{intentId}' was not found.");
            }

            FileIntentJournalEntry current = entries[index];
            entries[index] = current with
            {
                TargetRevision = committedRevision,
                CommittedRevision = committedRevision,
                UpdatedAtUtc = _clock.UtcNow,
                Phase = ConfigIntentPhase.Committed,
                State = IntentJournalState.Committed
            };

            await PersistEntriesCoreAsync(entries, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task MarkCompletedAsync(Guid intentId, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            int index = FindIndexById(entries, intentId);
            if (index < 0)
            {
                throw new KeyNotFoundException($"Intent journal entry '{intentId}' was not found.");
            }

            FileIntentJournalEntry current = entries[index];
            entries[index] = current with
            {
                CommittedRevision = current.CommittedRevision ?? current.TargetRevision,
                UpdatedAtUtc = _clock.UtcNow,
                Phase = ConfigIntentPhase.Completed,
                State = IntentJournalState.Committed
            };

            await PersistEntriesCoreAsync(entries, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task MarkCompensatedAsync(Guid intentId, CancellationToken cancellationToken) =>
        MarkRolledBackAsync(intentId, "Compensated", cancellationToken);

    public async Task MarkRolledBackAsync(
        Guid intentId,
        string? detail,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            int index = FindIndexById(entries, intentId);
            if (index < 0)
            {
                throw new KeyNotFoundException($"Intent journal entry '{intentId}' was not found.");
            }

            FileIntentJournalEntry current = entries[index];
            entries[index] = current with
            {
                UpdatedAtUtc = _clock.UtcNow,
                Phase = ConfigIntentPhase.Compensated,
                State = IntentJournalState.RolledBack,
                Detail = detail
            };

            await PersistEntriesCoreAsync(entries, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<ConfigIntentRecord?> GetPendingIntentAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            return FindUnresolvedPending(entries)?.ToContract();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<FileIntentJournalEntry>> GetEntriesAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            return entries.AsReadOnly();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<FileIntentJournalEntry?> GetLatestEntryAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            return entries.Count > 0 ? entries[^1] : null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<JournalRecoveryResult> RecoverAsync(
        string targetConfigPath,
        string lkgConfigPath,
        CancellationToken cancellationToken,
        Func<ReadOnlyMemory<byte>, bool>? validateTarget = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetConfigPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(lkgConfigPath);
        cancellationToken.ThrowIfCancellationRequested();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            string? journalDir = Path.GetDirectoryName(JournalFilePath);
            if (!string.IsNullOrEmpty(journalDir))
            {
                PersistenceFileHelper.CleanupTempFiles(journalDir, Path.GetFileName(JournalFilePath));
            }

            List<FileIntentJournalEntry> entries = await ReadEntriesCoreAsync(cancellationToken);
            FileIntentJournalEntry? pending = FindUnresolvedPending(entries);
            if (pending is null)
            {
                return new JournalRecoveryResult(false, JournalRecoveryAction.None, null);
            }

            byte[]? targetBytes = await TryReadFileAsync(targetConfigPath, cancellationToken);
            bool targetMatches = false;
            if (targetBytes is not null)
            {
                string targetSha = PersistenceFileHelper.ComputeSha256Hex(targetBytes);
                if (string.Equals(targetSha, pending.CandidateSha256, StringComparison.OrdinalIgnoreCase))
                {
                    targetMatches = validateTarget is null || validateTarget(targetBytes);
                }
            }

            int index = FindIndexById(entries, pending.IntentId);
            if (targetMatches && targetBytes is not null)
            {
                byte[]? lkgBytes = await TryReadFileAsync(lkgConfigPath, cancellationToken);
                bool lkgMatches = lkgBytes is not null &&
                    string.Equals(
                        PersistenceFileHelper.ComputeSha256Hex(lkgBytes),
                        pending.CandidateSha256,
                        StringComparison.OrdinalIgnoreCase);

                if (!lkgMatches)
                {
                    await PersistenceFileHelper.WriteAtomicAsync(lkgConfigPath, targetBytes, cancellationToken);
                }

                FileIntentJournalEntry completed = pending with
                {
                    CommittedRevision = pending.CommittedRevision ?? pending.TargetRevision,
                    UpdatedAtUtc = _clock.UtcNow,
                    Phase = ConfigIntentPhase.Completed,
                    State = IntentJournalState.Committed,
                    Detail = "Recovered and finalized committed transition."
                };

                entries[index] = completed;
                await PersistEntriesCoreAsync(entries, cancellationToken);
                return new JournalRecoveryResult(true, JournalRecoveryAction.CompletedCommit, completed);
            }

            byte[]? fallbackLkg = await TryReadFileAsync(lkgConfigPath, cancellationToken);
            if (fallbackLkg is not null && (validateTarget is null || validateTarget(fallbackLkg)))
            {
                bool targetNeedsRestore = targetBytes is null ||
                    !string.Equals(
                        PersistenceFileHelper.ComputeSha256Hex(targetBytes),
                        PersistenceFileHelper.ComputeSha256Hex(fallbackLkg),
                        StringComparison.OrdinalIgnoreCase);

                if (targetNeedsRestore)
                {
                    await PersistenceFileHelper.WriteAtomicAsync(targetConfigPath, fallbackLkg, cancellationToken);
                }
            }

            FileIntentJournalEntry rolledBack = pending with
            {
                UpdatedAtUtc = _clock.UtcNow,
                Phase = ConfigIntentPhase.Compensated,
                State = IntentJournalState.RolledBack,
                Detail = "Rolled back incomplete transition during startup recovery."
            };

            entries[index] = rolledBack;
            await PersistEntriesCoreAsync(entries, cancellationToken);
            return new JournalRecoveryResult(true, JournalRecoveryAction.RolledBack, rolledBack);
        }
        finally
        {
            _gate.Release();
        }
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

    private static FileIntentJournalEntry? FindUnresolvedPending(List<FileIntentJournalEntry> entries)
    {
        for (int i = entries.Count - 1; i >= 0; i--)
        {
            FileIntentJournalEntry entry = entries[i];
            if (entry.Phase is ConfigIntentPhase.PendingCandidate or ConfigIntentPhase.Committed)
            {
                return entry;
            }
        }

        return null;
    }

    private static int FindIndexById(List<FileIntentJournalEntry> entries, Guid intentId)
    {
        for (int i = entries.Count - 1; i >= 0; i--)
        {
            if (entries[i].IntentId == intentId)
            {
                return i;
            }
        }

        return -1;
    }

    private static void UpsertEntry(List<FileIntentJournalEntry> entries, FileIntentJournalEntry entry)
    {
        int existingIndex = FindIndexById(entries, entry.IntentId);
        if (existingIndex >= 0)
        {
            entries[existingIndex] = entry;
        }
        else
        {
            entries.Add(entry);
        }
    }

    private async Task<List<FileIntentJournalEntry>> ReadEntriesCoreAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(JournalFilePath))
        {
            return [];
        }

        byte[] bytes = await File.ReadAllBytesAsync(JournalFilePath, cancellationToken);
        if (bytes.Length == 0)
        {
            return [];
        }

        JournalDocument? doc = JsonSerializer.Deserialize<JournalDocument>(bytes, JournalJsonOptions);
        return doc?.Entries is { Count: > 0 } ? [.. doc.Entries] : [];
    }

    private async Task PersistEntriesCoreAsync(List<FileIntentJournalEntry> entries, CancellationToken cancellationToken)
    {
        while (entries.Count > _maxEntries)
        {
            int removeIndex = -1;
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].Phase is not (ConfigIntentPhase.PendingCandidate or ConfigIntentPhase.Committed))
                {
                    removeIndex = i;
                    break;
                }
            }

            if (removeIndex < 0)
            {
                break;
            }

            entries.RemoveAt(removeIndex);
        }

        var doc = new JournalDocument(1, entries);
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(doc, JournalJsonOptions);
        await PersistenceFileHelper.WriteAtomicAsync(JournalFilePath, jsonBytes, cancellationToken);
    }

    private static async Task<byte[]?> TryReadFileAsync(string path, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            return await File.ReadAllBytesAsync(path, cancellationToken);
        }
        catch (IOException)
        {
            return null;
        }
    }

    private sealed record JournalDocument(
        [property: JsonPropertyName("version")] int Version,
        [property: JsonPropertyName("entries")] List<FileIntentJournalEntry> Entries);
}
