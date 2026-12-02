namespace SqlTunnel.Unit.Tests.Persistence;

using System.Security.Cryptography;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class AtomicFileConfigStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly SchemaBackedTestValidator _validator = new();

    public AtomicFileConfigStoreTests()
    {
        _tempDir = PersistenceTestFixture.CreateTempDirectory();
    }

    public void Dispose()
    {
        PersistenceTestFixture.TryDeleteDirectory(_tempDir);
    }

    [Fact]
    public async Task LoadAndCommit_AtomicLifecycle_IncrementsRevisionUpdatesLkgAndJournal()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        var audit = new RecordingAuditSink();
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            auditSink: audit,
            expectedRole: TunnelRole.Gateway);

        TunnelConfig loaded = await store.LoadInitialAsync(CancellationToken.None);
        Assert.Equal(1, loaded.Revision);
        Assert.Equal(1, store.CurrentRevision);
        Assert.True(File.Exists(store.LkgFilePath));

        clock.Advance(TimeSpan.FromMinutes(1));
        GatewayConfig candidate = initial with { ProbeIntervalSeconds = 120 };

        ConfigCommitOutcome outcome = await store.CommitAsync(
            candidate,
            expectedRevision: 1,
            actorSid: "S-1-5-21-500",
            confirmProduction: false,
            CancellationToken.None);

        Assert.True(outcome.Succeeded);
        Assert.Equal(2, outcome.Revision);
        Assert.NotNull(outcome.CommittedConfig);
        Assert.Equal(2, outcome.CommittedConfig.Revision);
        Assert.Equal(2, store.CurrentRevision);

        var updatedGateway = Assert.IsType<GatewayConfig>(store.Current);
        Assert.Equal(120, updatedGateway.ProbeIntervalSeconds);

        byte[] activeBytes = await File.ReadAllBytesAsync(store.ConfigFilePath);
        byte[] lkgBytes = await File.ReadAllBytesAsync(store.LkgFilePath);
        Assert.Equal(activeBytes, lkgBytes);

        using var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
        FileIntentJournalEntry? latest = await journal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(latest);
        Assert.Equal(IntentJournalState.Committed, latest.State);
        Assert.Equal(ConfigIntentPhase.Completed, latest.Phase);
        Assert.Equal(2, latest.CommittedRevision);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(activeBytes)), latest.CandidateSha256);

        Assert.Single(audit.Events);
        Assert.Equal("config.commit", audit.Events[0].Action);
        Assert.Equal(2, audit.Events[0].Revision);
    }

    [Fact]
    public async Task CommitAsync_StaleRevision_ReturnsConflictAndPreservesActiveConfig()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);
        byte[] beforeBytes = await File.ReadAllBytesAsync(store.ConfigFilePath);

        GatewayConfig candidate = initial with { ProbeIntervalSeconds = 90 };
        ConfigCommitOutcome outcome = await store.CommitAsync(
            candidate,
            expectedRevision: 99,
            actorSid: "S-1-5-21-500",
            confirmProduction: false,
            CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.Equal(ErrorCode.Conflict, outcome.ErrorCode);
        Assert.Equal(1, outcome.Revision);
        Assert.Equal(1, store.CurrentRevision);
        Assert.Equal(beforeBytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
        Assert.False(File.Exists(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName)));
    }

    [Fact]
    public async Task CommitAsync_InvalidConfig_RejectsBeforeWritingAndLeavesActiveUntouched()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);
        byte[] beforeBytes = await File.ReadAllBytesAsync(store.ConfigFilePath);

        // Out-of-range port (0) and invalid route id fail schema validation
        GatewayConfig invalidCandidate = initial with
        {
            Listener = initial.Listener with { Port = 0 }
        };

        ConfigCommitOutcome outcome = await store.CommitAsync(
            invalidCandidate,
            expectedRevision: 1,
            actorSid: "S-1-5-21-500",
            confirmProduction: false,
            CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.Equal(ErrorCode.InvalidConfig, outcome.ErrorCode);
        Assert.NotNull(outcome.FieldErrors);
        Assert.NotEmpty(outcome.FieldErrors);
        Assert.Equal(1, store.CurrentRevision);
        Assert.Equal(beforeBytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
        Assert.False(File.Exists(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName)));
    }

    [Theory]
    [InlineData(PersistenceFaultPoint.AfterTempWrite)]
    [InlineData(PersistenceFaultPoint.AfterJournalWrite)]
    public async Task CrashBeforeSwap_StartupRecoveryRestoresLastCommittedRevisionAndRollsBackJournal(
        PersistenceFaultPoint faultPoint)
    {
        var clock = new FakeClock();
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using (var crashingStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            expectedRole: TunnelRole.Gateway,
            faultInjector: new FaultInjectingHook(faultPoint)))
        {
            await crashingStore.LoadInitialAsync(CancellationToken.None);
            GatewayConfig candidate = initial with { ProbeIntervalSeconds = 180 };

            await Assert.ThrowsAsync<SimulatedCrashException>(() =>
                crashingStore.CommitAsync(candidate, 1, "S-1-5-21-500", false, CancellationToken.None));
        }

        using var recoveredStore = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Gateway);
        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);

        var recoveredGateway = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(1, recoveredGateway.Revision);
        Assert.Equal(60, recoveredGateway.ProbeIntervalSeconds);

        // Orphan temp files should be cleaned up on startup
        Assert.Empty(Directory.EnumerateFiles(_tempDir, ".*.tmp"));

        if (faultPoint == PersistenceFaultPoint.AfterJournalWrite)
        {
            using var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
            FileIntentJournalEntry? latest = await journal.GetLatestEntryAsync(CancellationToken.None);
            Assert.NotNull(latest);
            Assert.Equal(IntentJournalState.RolledBack, latest.State);
            Assert.Equal(ConfigIntentPhase.Compensated, latest.Phase);
            Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
        }
    }

    [Theory]
    [InlineData(PersistenceFaultPoint.AfterActiveSwap)]
    [InlineData(PersistenceFaultPoint.AfterLkgUpdate)]
    [InlineData(PersistenceFaultPoint.BeforeJournalCommit)]
    public async Task CrashAfterSwapBeforeJournalCommit_StartupRecoveryCompletesCommitCleanly(
        PersistenceFaultPoint faultPoint)
    {
        var clock = new FakeClock();
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using (var crashingStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            expectedRole: TunnelRole.Gateway,
            faultInjector: new FaultInjectingHook(faultPoint)))
        {
            await crashingStore.LoadInitialAsync(CancellationToken.None);
            GatewayConfig candidate = initial with { ProbeIntervalSeconds = 240 };

            await Assert.ThrowsAsync<SimulatedCrashException>(() =>
                crashingStore.CommitAsync(candidate, 1, "S-1-5-21-500", false, CancellationToken.None));
        }

        using var recoveredStore = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Gateway);
        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);

        var recoveredGateway = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(2, recoveredGateway.Revision);
        Assert.Equal(240, recoveredGateway.ProbeIntervalSeconds);
        Assert.Equal(await File.ReadAllBytesAsync(recoveredStore.ConfigFilePath), await File.ReadAllBytesAsync(recoveredStore.LkgFilePath));

        using var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        FileIntentJournalEntry? latest = await journal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(latest);
        Assert.Equal(IntentJournalState.Committed, latest.State);
        Assert.Equal(ConfigIntentPhase.Completed, latest.Phase);
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
    }

    [Fact]
    public async Task CorruptActiveConfig_AutomaticLkgRecovery_RestoresActiveFromLkg()
    {
        var audit = new RecordingAuditSink();
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using (var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway))
        {
            await store.LoadInitialAsync(CancellationToken.None);
            GatewayConfig v2 = initial with { ProbeIntervalSeconds = 150 };
            ConfigCommitOutcome committed = await store.CommitAsync(v2, 1, "S-1-5-21-500", false, CancellationToken.None);
            Assert.True(committed.Succeeded);
        }

        // Corrupt active config.json on disk
        string activePath = Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName);
        await File.WriteAllTextAsync(activePath, "{ \"role\": \"gateway\", truncated_corrupt");

        using var recoveredStore = new AtomicFileConfigStore(_tempDir, _validator, auditSink: audit, expectedRole: TunnelRole.Gateway);
        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);

        var recoveredGateway = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(2, recoveredGateway.Revision);
        Assert.Equal(150, recoveredGateway.ProbeIntervalSeconds);
        Assert.Equal(await File.ReadAllBytesAsync(recoveredStore.LkgFilePath), await File.ReadAllBytesAsync(recoveredStore.ConfigFilePath));
        Assert.Contains(audit.Events, e => e.Action == "config.recover_lkg" && e.Revision == 2);
    }

    [Fact]
    public async Task CorruptActiveConfigWithPendingJournal_StartupRecoveryRestoresLkgAndRollsBackJournal()
    {
        var clock = new FakeClock();
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using (var store = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Gateway))
        {
            await store.LoadInitialAsync(CancellationToken.None);
        }

        // Simulate partial/corrupt write of target with a pending journal entry
        using (var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock))
        {
            await journal.WriteIntentAsync(
                new ConfigIntentRecord(
                    Guid.NewGuid(),
                    Guid.NewGuid(),
                    1,
                    2,
                    "S-1-5-21-500",
                    clock.UtcNow,
                    ConfigIntentPhase.PendingCandidate,
                    new string('F', 64)),
                CancellationToken.None);
        }

        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), "CORRUPT_BYTES");

        using var recoveredStore = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Gateway);
        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);

        Assert.Equal(1, recovered.Revision);
        using var reloadedJournal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        FileIntentJournalEntry? entry = await reloadedJournal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(entry);
        Assert.Equal(IntentJournalState.RolledBack, entry.State);
    }

    [Fact]
    public async Task ConcurrentWriters_AreSerializedAndEnforceOptimisticConcurrency()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        const int writerCount = 12;
        using var startGate = new ManualResetEventSlim(false);

        Task<ConfigCommitOutcome>[] tasks = Enumerable.Range(0, writerCount)
            .Select(i => Task.Run(async () =>
            {
                startGate.Wait();
                GatewayConfig candidate = initial with { ProbeIntervalSeconds = 60 + i };
                return await store.CommitAsync(candidate, expectedRevision: 1, $"S-1-5-21-{i}", false, CancellationToken.None);
            }))
            .ToArray();

        startGate.Set();
        ConfigCommitOutcome[] results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(writerCount - 1, results.Count(r => !r.Succeeded && r.ErrorCode == ErrorCode.Conflict));
        Assert.Equal(2, store.CurrentRevision);
    }

    [Fact]
    public async Task GetSummary_ExposesRedactedMetadataWithoutSensitiveFields()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 14, 0, 0, TimeSpan.Zero));
        ClientConfig client = PersistenceTestFixture.CreateSampleClientConfig(revision: 1);
        await SeedConfigFileAsync(client);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Client);
        await store.LoadInitialAsync(CancellationToken.None);

        clock.Advance(TimeSpan.FromSeconds(30));
        ConfigCommitOutcome outcome = await store.CommitAsync(
            client with { InstanceId = "cli-test-02" },
            expectedRevision: 1,
            actorSid: "S-1-5-21-500",
            confirmProduction: false,
            CancellationToken.None);
        Assert.True(outcome.Succeeded);

        ConfigSummary? summary = store.GetSummary();
        Assert.NotNull(summary);
        Assert.Equal(2, summary.Revision);
        Assert.Equal(TunnelRole.Client, summary.Role);
        Assert.Equal("cli-test-02", summary.InstanceId);
        Assert.Equal(64, summary.ConfigSha256.Length);
        Assert.Equal(1, summary.RouteCount);
        Assert.Equal(1, summary.EnabledRouteCount);
        Assert.Equal(0, summary.IdentityCount);
        Assert.Equal(1, summary.ProfileCount);
        Assert.Equal(new DateTimeOffset(2026, 11, 24, 14, 0, 30, TimeSpan.Zero), summary.LastCommittedAtUtc);

        string summaryJson = JsonSerializer.Serialize(summary, TunnelJsonOptions.Default);
        Assert.DoesNotContain("CCCCCCCC", summaryJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AAAAAAAA", summaryJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SqlTunnelAdmins", summaryJson, StringComparison.Ordinal);
        Assert.DoesNotContain("gateway.internal.example", summaryJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProductionProtection_WithoutConfirmation_ReturnsPreconditionRequired()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1, productionProtection: true);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        GatewayConfig candidate = initial with
        {
            Routes =
            [
                initial.Routes[0],
                initial.Routes[1] with { Enabled = true }
            ]
        };

        ConfigCommitOutcome blocked = await store.CommitAsync(candidate, 1, "S-1-5-21-500", confirmProduction: false, CancellationToken.None);
        Assert.False(blocked.Succeeded);
        Assert.Equal(ErrorCode.PreconditionRequired, blocked.ErrorCode);
        Assert.Equal(1, store.CurrentRevision);

        ConfigCommitOutcome allowed = await store.CommitAsync(candidate, 1, "S-1-5-21-500", confirmProduction: true, CancellationToken.None);
        Assert.True(allowed.Succeeded);
        Assert.Equal(2, store.CurrentRevision);
    }

    [Fact]
    public async Task LoadInitialAsync_WhenNeitherActiveNorLkgExists_ThrowsFileNotFoundException()
    {
        using var store = new AtomicFileConfigStore(_tempDir, _validator);
        await Assert.ThrowsAsync<FileNotFoundException>(() => store.LoadInitialAsync(CancellationToken.None));
    }

    [Fact]
    public async Task LoadInitialAsync_WhenBothActiveAndLkgCorrupt_ThrowsInvalidDataException()
    {
        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), "bad");
        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.LkgConfigFileName), "bad");

        using var store = new AtomicFileConfigStore(_tempDir, _validator);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.LoadInitialAsync(CancellationToken.None));
    }

    [Fact]
    public async Task AuditSinkUnhealthy_BlocksMutationBeforeDiskWrite()
    {
        var audit = new RecordingAuditSink { IsHealthy = false };
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, auditSink: audit, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        ConfigCommitOutcome outcome = await store.CommitAsync(
            initial with { ProbeIntervalSeconds = 75 },
            1,
            "S-1-5-21-500",
            false,
            CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.Equal(ErrorCode.AuditUnavailable, outcome.ErrorCode);
        Assert.Equal(1, store.CurrentRevision);
    }

    [Fact]
    public async Task LoadInitialAsync_WhenActiveMissingAndLkgValid_RestoresActiveFromLkg()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 3);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(initial, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(_tempDir, AtomicFileConfigStore.LkgConfigFileName), bytes);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        TunnelConfig loaded = await store.LoadInitialAsync(CancellationToken.None);

        Assert.Equal(3, loaded.Revision);
        Assert.True(File.Exists(store.ConfigFilePath));
        Assert.Equal(bytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
    }

    [Fact]
    public async Task LoadInitialAsync_LkgRecovery_WhenAuditThrowsUnauthorizedAccessException_SucceedsGracefully()
    {
        var audit = new RecordingAuditSink
        {
            ExceptionToThrow = new UnauthorizedAccessException("Simulated ACL denial on audit directory.")
        };
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 4);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(initial, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(_tempDir, AtomicFileConfigStore.LkgConfigFileName), bytes);
        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), "{ corrupt");

        using var store = new AtomicFileConfigStore(_tempDir, _validator, auditSink: audit, expectedRole: TunnelRole.Gateway);
        TunnelConfig loaded = await store.LoadInitialAsync(CancellationToken.None);

        Assert.Equal(4, loaded.Revision);
        Assert.True(File.Exists(store.ConfigFilePath));
        Assert.Equal(bytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
    }

    [Fact]
    public async Task CommitAsync_WhenCancelled_ThrowsAndLeavesActiveUntouched()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);
        byte[] beforeBytes = await File.ReadAllBytesAsync(store.ConfigFilePath);

        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.CommitAsync(initial with { ProbeIntervalSeconds = 95 }, 1, "S-1-5-21-500", false, cts.Token));

        Assert.Equal(1, store.CurrentRevision);
        Assert.Equal(beforeBytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
    }

    [Fact]
    public async Task CommitAsync_MultipleSequentialCommits_IncrementsRevisionMonotonically()
    {
        GatewayConfig initial = PersistenceTestFixture.CreateSampleGatewayConfig(revision: 1);
        await SeedConfigFileAsync(initial);

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        for (long expected = 1; expected <= 4; expected++)
        {
            ConfigCommitOutcome outcome = await store.CommitAsync(
                initial with { ProbeIntervalSeconds = (int)(60 + expected) },
                expected,
                "S-1-5-21-500",
                false,
                CancellationToken.None);

            Assert.True(outcome.Succeeded);
            Assert.Equal(expected + 1, outcome.Revision);
            Assert.Equal(expected + 1, store.CurrentRevision);
        }
    }

    private async Task SeedConfigFileAsync(TunnelConfig config)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(config, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), bytes);
    }
}
