namespace SqlTunnel.Unit.Tests.Persistence;

using System.Security.Cryptography;
using System.Text;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Persistence;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class FileIntentJournalTests : IDisposable
{
    private readonly string _tempDir;

    public FileIntentJournalTests()
    {
        _tempDir = PersistenceTestFixture.CreateTempDirectory();
    }

    public void Dispose()
    {
        PersistenceTestFixture.TryDeleteDirectory(_tempDir);
    }

    [Fact]
    public async Task WriteIntent_MarkCommittedAndCompleted_PersistsStateAndClearsPending()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 10, 0, 0, TimeSpan.Zero));
        string journalPath = Path.Combine(_tempDir, "intent-journal.json");
        var intentId = Guid.NewGuid();
        var correlationId = Guid.NewGuid();
        string sha = Convert.ToHexString(SHA256.HashData("candidate-v2"u8));

        using (var journal = new FileIntentJournal(journalPath, clock))
        {
            await journal.WriteIntentAsync(
                new ConfigIntentRecord(
                    intentId,
                    correlationId,
                    PreviousRevision: 1,
                    TargetRevision: 2,
                    ActorSid: "S-1-5-21-1001",
                    CreatedAtUtc: clock.UtcNow,
                    Phase: ConfigIntentPhase.PendingCandidate,
                    CandidateSha256: sha),
                CancellationToken.None);

            ConfigIntentRecord? pending = await journal.GetPendingIntentAsync(CancellationToken.None);
            Assert.NotNull(pending);
            Assert.Equal(intentId, pending.IntentId);
            Assert.Equal(ConfigIntentPhase.PendingCandidate, pending.Phase);
            Assert.Equal(sha, pending.CandidateSha256);

            FileIntentJournalEntry? entry = await journal.GetLatestEntryAsync(CancellationToken.None);
            Assert.NotNull(entry);
            Assert.Equal(IntentJournalState.Pending, entry.State);
            Assert.Equal(2, entry.TargetRevision);

            clock.Advance(TimeSpan.FromSeconds(2));
            await journal.MarkCommittedAsync(intentId, 2, CancellationToken.None);

            entry = await journal.GetLatestEntryAsync(CancellationToken.None);
            Assert.NotNull(entry);
            Assert.Equal(IntentJournalState.Committed, entry.State);
            Assert.Equal(ConfigIntentPhase.Committed, entry.Phase);
            Assert.Equal(2, entry.CommittedRevision);

            clock.Advance(TimeSpan.FromSeconds(1));
            await journal.MarkCompletedAsync(intentId, CancellationToken.None);
        }

        using var reloadedJournal = new FileIntentJournal(journalPath, clock);
        Assert.Null(await reloadedJournal.GetPendingIntentAsync(CancellationToken.None));

        FileIntentJournalEntry? finalEntry = await reloadedJournal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(finalEntry);
        Assert.Equal(IntentJournalState.Committed, finalEntry.State);
        Assert.Equal(ConfigIntentPhase.Completed, finalEntry.Phase);
        Assert.Equal(2, finalEntry.CommittedRevision);
    }

    [Fact]
    public async Task WriteIntent_WhileUnresolvedPendingExists_ThrowsInvalidOperationException()
    {
        var clock = new FakeClock();
        using var journal = new FileIntentJournal(_tempDir, clock);

        await journal.WriteIntentAsync(
            new ConfigIntentRecord(
                Guid.NewGuid(),
                Guid.NewGuid(),
                1,
                2,
                "S-1-5-21-1001",
                clock.UtcNow,
                ConfigIntentPhase.PendingCandidate,
                new string('A', 64)),
            CancellationToken.None);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            journal.WriteIntentAsync(
                new ConfigIntentRecord(
                    Guid.NewGuid(),
                    Guid.NewGuid(),
                    2,
                    3,
                    "S-1-5-21-1001",
                    clock.UtcNow,
                    ConfigIntentPhase.PendingCandidate,
                    new string('B', 64)),
                CancellationToken.None));
    }

    [Fact]
    public async Task RecoverAsync_WhenTargetMissing_RestoresLkgAndMarksRolledBack()
    {
        var clock = new FakeClock();
        string targetPath = Path.Combine(_tempDir, "config.json");
        string lkgPath = Path.Combine(_tempDir, "config.lkg.json");
        byte[] lkgBytes = Encoding.UTF8.GetBytes("{\"revision\":1}");
        await File.WriteAllBytesAsync(lkgPath, lkgBytes);

        string candidateSha = Convert.ToHexString(SHA256.HashData("{\"revision\":2}"u8));
        var intentId = Guid.NewGuid();

        using var journal = new FileIntentJournal(_tempDir, clock);
        await journal.WriteIntentAsync(
            new ConfigIntentRecord(intentId, Guid.NewGuid(), 1, 2, "S-1-5-21-1001", clock.UtcNow, ConfigIntentPhase.PendingCandidate, candidateSha),
            CancellationToken.None);

        JournalRecoveryResult result = await journal.RecoverAsync(targetPath, lkgPath, CancellationToken.None);

        Assert.True(result.Recovered);
        Assert.Equal(JournalRecoveryAction.RolledBack, result.Action);
        Assert.NotNull(result.Entry);
        Assert.Equal(IntentJournalState.RolledBack, result.Entry.State);
        Assert.Equal(ConfigIntentPhase.Compensated, result.Entry.Phase);
        Assert.True(File.Exists(targetPath));
        Assert.Equal(lkgBytes, await File.ReadAllBytesAsync(targetPath));
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
    }

    [Fact]
    public async Task RecoverAsync_WhenTargetCorrupt_RestoresLkgAndMarksRolledBack()
    {
        var clock = new FakeClock();
        string targetPath = Path.Combine(_tempDir, "config.json");
        string lkgPath = Path.Combine(_tempDir, "config.lkg.json");
        byte[] lkgBytes = Encoding.UTF8.GetBytes("{\"revision\":1}");
        await File.WriteAllBytesAsync(lkgPath, lkgBytes);
        await File.WriteAllTextAsync(targetPath, "{corrupt-json");

        string candidateSha = Convert.ToHexString(SHA256.HashData("{\"revision\":2}"u8));

        using var journal = new FileIntentJournal(_tempDir, clock);
        await journal.WriteIntentAsync(
            new ConfigIntentRecord(Guid.NewGuid(), Guid.NewGuid(), 1, 2, "S-1-5-21-1001", clock.UtcNow, ConfigIntentPhase.PendingCandidate, candidateSha),
            CancellationToken.None);

        JournalRecoveryResult result = await journal.RecoverAsync(targetPath, lkgPath, CancellationToken.None);

        Assert.True(result.Recovered);
        Assert.Equal(JournalRecoveryAction.RolledBack, result.Action);
        Assert.Equal(IntentJournalState.RolledBack, result.Entry!.State);
        Assert.Equal(lkgBytes, await File.ReadAllBytesAsync(targetPath));
    }

    [Fact]
    public async Task RecoverAsync_WhenTargetMatchesCommittedChecksum_CompletesCommitAndUpdatesLkg()
    {
        var clock = new FakeClock();
        string targetPath = Path.Combine(_tempDir, "config.json");
        string lkgPath = Path.Combine(_tempDir, "config.lkg.json");
        byte[] lkgBytes = Encoding.UTF8.GetBytes("{\"revision\":1}");
        byte[] newBytes = Encoding.UTF8.GetBytes("{\"revision\":2}");
        await File.WriteAllBytesAsync(lkgPath, lkgBytes);
        await File.WriteAllBytesAsync(targetPath, newBytes);

        string candidateSha = Convert.ToHexString(SHA256.HashData(newBytes));

        using var journal = new FileIntentJournal(_tempDir, clock);
        await journal.WriteIntentAsync(
            new ConfigIntentRecord(Guid.NewGuid(), Guid.NewGuid(), 1, 2, "S-1-5-21-1001", clock.UtcNow, ConfigIntentPhase.PendingCandidate, candidateSha),
            CancellationToken.None);

        JournalRecoveryResult result = await journal.RecoverAsync(targetPath, lkgPath, CancellationToken.None);

        Assert.True(result.Recovered);
        Assert.Equal(JournalRecoveryAction.CompletedCommit, result.Action);
        Assert.Equal(IntentJournalState.Committed, result.Entry!.State);
        Assert.Equal(ConfigIntentPhase.Completed, result.Entry.Phase);
        Assert.Equal(newBytes, await File.ReadAllBytesAsync(lkgPath));
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
    }

    [Fact]
    public async Task JournalHistory_RespectsMaxEntriesBound()
    {
        var clock = new FakeClock();
        using var journal = new FileIntentJournal(_tempDir, clock, maxEntries: 3);

        for (int i = 1; i <= 5; i++)
        {
            var id = Guid.NewGuid();
            await journal.WriteIntentAsync(
                new ConfigIntentRecord(id, Guid.NewGuid(), i, i + 1, "S-1-5-21-1001", clock.UtcNow, ConfigIntentPhase.PendingCandidate, new string('D', 64)),
                CancellationToken.None);
            await journal.MarkCommittedAsync(id, i + 1, CancellationToken.None);
            await journal.MarkCompletedAsync(id, CancellationToken.None);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        IReadOnlyList<FileIntentJournalEntry> entries = await journal.GetEntriesAsync(CancellationToken.None);
        Assert.Equal(3, entries.Count);
        Assert.Equal([4, 5, 6], entries.Select(e => e.TargetRevision).ToArray());
    }

    [Fact]
    public async Task WriteIntent_WhenCancelled_ThrowsOperationCanceledException()
    {
        using var journal = new FileIntentJournal(_tempDir);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            journal.WriteIntentAsync(
                new ConfigIntentRecord(Guid.NewGuid(), Guid.NewGuid(), 1, 2, "S-1-5-21-1001", DateTimeOffset.UtcNow, ConfigIntentPhase.PendingCandidate, new string('E', 64)),
                cts.Token));
    }
}
