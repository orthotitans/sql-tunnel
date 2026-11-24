namespace SqlTunnel.Integration.Tests.Faults;

using System.Security.Cryptography;
using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.TestFixtures;
using Xunit;

/// <summary>
/// Fault-injection tests for crash-at-commit recovery, LKG fallback, temp-file cleanup,
/// and audit fail-closed invariants (CFG-03, CFG-04, SEC-10, QA-06).
/// </summary>
public sealed class ConfigCrashRecoveryFaultTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ConfigValidator _validator = new();

    public ConfigCrashRecoveryFaultTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "sqltunnel-cfg-faults-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try
            {
                Directory.Delete(_tempDir, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    [Theory]
    [InlineData(PersistenceFaultPoint.AfterTempWrite)]
    [InlineData(PersistenceFaultPoint.AfterJournalWrite)]
    public async Task CrashBeforeSwap_RestoresLastKnownGoodAndRollsBackJournal(PersistenceFaultPoint crashPoint)
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        string auditDir = Path.Combine(_tempDir, "audit");
        using var audit = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);

        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 60);
        await SeedActiveAndLkgAsync(initial);

        using (var crashingStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            auditSink: audit,
            expectedRole: TunnelRole.Gateway,
            faultInjector: new FaultInjector(crashPoint)))
        {
            await crashingStore.LoadInitialAsync(CancellationToken.None);
            GatewayConfig candidate = initial with { ProbeIntervalSeconds = 180 };

            await Assert.ThrowsAsync<SimulatedCrashException>(() =>
                crashingStore.CommitAsync(candidate, expectedRevision: 1, "S-1-5-21-1001", false, CancellationToken.None));
        }

        using var recoveredStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            auditSink: audit,
            expectedRole: TunnelRole.Gateway);

        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);
        GatewayConfig recoveredGw = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(1, recoveredGw.Revision);
        Assert.Equal(60, recoveredGw.ProbeIntervalSeconds);
        Assert.Empty(Directory.EnumerateFiles(_tempDir, ".*.tmp"));

        using var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
        if (crashPoint == PersistenceFaultPoint.AfterJournalWrite)
        {
            FileIntentJournalEntry? latest = await journal.GetLatestEntryAsync(CancellationToken.None);
            Assert.NotNull(latest);
            Assert.Equal(IntentJournalState.RolledBack, latest.State);
            Assert.Equal(ConfigIntentPhase.Compensated, latest.Phase);
        }
    }

    [Theory]
    [InlineData(PersistenceFaultPoint.AfterActiveSwap)]
    [InlineData(PersistenceFaultPoint.AfterLkgUpdate)]
    [InlineData(PersistenceFaultPoint.BeforeJournalCommit)]
    public async Task CrashPostSwapPreCommit_CompletesCommitCleanlyWithoutDataLoss(PersistenceFaultPoint crashPoint)
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 60);
        await SeedActiveAndLkgAsync(initial);

        using (var crashingStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            expectedRole: TunnelRole.Gateway,
            faultInjector: new FaultInjector(crashPoint)))
        {
            await crashingStore.LoadInitialAsync(CancellationToken.None);
            GatewayConfig candidate = initial with { ProbeIntervalSeconds = 240 };

            await Assert.ThrowsAsync<SimulatedCrashException>(() =>
                crashingStore.CommitAsync(candidate, expectedRevision: 1, "S-1-5-21-1001", false, CancellationToken.None));
        }

        using var recoveredStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            expectedRole: TunnelRole.Gateway);

        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);
        GatewayConfig recoveredGw = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(2, recoveredGw.Revision);
        Assert.Equal(240, recoveredGw.ProbeIntervalSeconds);
        Assert.Equal(
            await File.ReadAllBytesAsync(recoveredStore.ConfigFilePath),
            await File.ReadAllBytesAsync(recoveredStore.LkgFilePath));

        using var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        Assert.Null(await journal.GetPendingIntentAsync(CancellationToken.None));
        FileIntentJournalEntry? latest = await journal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(latest);
        Assert.Equal(IntentJournalState.Committed, latest.State);
        Assert.Equal(ConfigIntentPhase.Completed, latest.Phase);
        Assert.Equal(2, latest.CommittedRevision);
    }

    [Fact]
    public async Task CorruptPendingTempFiles_AreCleanedUpOnStartupWithoutAffectingAuthoritativeConfig()
    {
        var clock = new FakeClock();
        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 75);
        await SeedActiveAndLkgAsync(initial);

        string orphanConfigTmp = Path.Combine(_tempDir, $".{AtomicFileConfigStore.ActiveConfigFileName}.{Guid.NewGuid():N}.tmp");
        string orphanLkgTmp = Path.Combine(_tempDir, $".{AtomicFileConfigStore.LkgConfigFileName}.{Guid.NewGuid():N}.tmp");
        string orphanJournalTmp = Path.Combine(_tempDir, $".{AtomicFileConfigStore.JournalFileName}.{Guid.NewGuid():N}.tmp");

        await File.WriteAllBytesAsync(orphanConfigTmp, [0xFF, 0x00, 0x13, 0x37]);
        await File.WriteAllTextAsync(orphanLkgTmp, "{corrupt_lkg_tmp");
        await File.WriteAllTextAsync(orphanJournalTmp, "{corrupt_journal_tmp");

        using var store = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, expectedRole: TunnelRole.Gateway);
        TunnelConfig loaded = await store.LoadInitialAsync(CancellationToken.None);

        GatewayConfig loadedGw = Assert.IsType<GatewayConfig>(loaded);
        Assert.Equal(1, loadedGw.Revision);
        Assert.Equal(75, loadedGw.ProbeIntervalSeconds);
        Assert.False(File.Exists(orphanConfigTmp));
        Assert.False(File.Exists(orphanLkgTmp));
        Assert.False(File.Exists(orphanJournalTmp));
    }

    [Fact]
    public async Task MissingActiveFileWithPendingJournal_RecoversDeterministicallyToLkg()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 13, 0, 0, TimeSpan.Zero));
        string auditDir = Path.Combine(_tempDir, "audit");
        using var audit = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);

        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 90);
        await SeedActiveAndLkgAsync(initial);

        // Record pending intent and remove active config.json to simulate crash during swap.
        byte[] pendingCandidateBytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(
            initial with { Revision = 2, ProbeIntervalSeconds = 300 },
            TunnelJsonOptions.Indented);
        string pendingSha = Convert.ToHexString(SHA256.HashData(pendingCandidateBytes));

        using (var journal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock))
        {
            await journal.WriteIntentAsync(
                new ConfigIntentRecord(
                    Guid.NewGuid(),
                    Guid.NewGuid(),
                    1,
                    2,
                    "S-1-5-21-1001",
                    clock.UtcNow,
                    ConfigIntentPhase.PendingCandidate,
                    pendingSha),
                CancellationToken.None);
        }

        File.Delete(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName));

        using var store = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            auditSink: audit,
            expectedRole: TunnelRole.Gateway);

        TunnelConfig recovered = await store.LoadInitialAsync(CancellationToken.None);
        GatewayConfig recoveredGw = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(1, recoveredGw.Revision);
        Assert.Equal(90, recoveredGw.ProbeIntervalSeconds);
        Assert.True(File.Exists(store.ConfigFilePath));
        Assert.Equal(
            await File.ReadAllBytesAsync(store.LkgFilePath),
            await File.ReadAllBytesAsync(store.ConfigFilePath));

        using var reopenedJournal = new FileIntentJournal(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName), clock);
        FileIntentJournalEntry? latest = await reopenedJournal.GetLatestEntryAsync(CancellationToken.None);
        Assert.NotNull(latest);
        Assert.Equal(IntentJournalState.RolledBack, latest.State);
        Assert.Equal(ConfigIntentPhase.Compensated, latest.Phase);
        Assert.Null(await reopenedJournal.GetPendingIntentAsync(CancellationToken.None));
    }

    [Theory]
    [InlineData("{ \"role\": \"gateway\", \"broken\": ")]
    [InlineData("\0\0\0\0\0\0")]
    [InlineData("{\"unexpectedRootField\": true}")]
    public async Task TruncatedOrGarbageActiveConfig_RecoversLkgAndWritesValidAuditChain(string corruptContent)
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 14, 0, 0, TimeSpan.Zero));
        string auditDir = Path.Combine(_tempDir, "audit");
        using var audit = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);

        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 60);
        await SeedActiveAndLkgAsync(initial);

        using (var store = new AtomicFileConfigStore(_tempDir, _validator, clock: clock, auditSink: audit, expectedRole: TunnelRole.Gateway))
        {
            await store.LoadInitialAsync(CancellationToken.None);
            ConfigCommitOutcome v2 = await store.CommitAsync(
                initial with { ProbeIntervalSeconds = 120 },
                expectedRevision: 1,
                actorSid: "S-1-5-21-1001",
                confirmProduction: false,
                CancellationToken.None);
            Assert.True(v2.Succeeded);
        }

        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), corruptContent);

        using var recoveredStore = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            clock: clock,
            auditSink: audit,
            expectedRole: TunnelRole.Gateway);

        TunnelConfig recovered = await recoveredStore.LoadInitialAsync(CancellationToken.None);
        GatewayConfig recoveredGw = Assert.IsType<GatewayConfig>(recovered);
        Assert.Equal(2, recoveredGw.Revision);
        Assert.Equal(120, recoveredGw.ProbeIntervalSeconds);
        Assert.Equal(
            await File.ReadAllBytesAsync(recoveredStore.LkgFilePath),
            await File.ReadAllBytesAsync(recoveredStore.ConfigFilePath));

        string auditFile = Assert.Single(Directory.GetFiles(auditDir, "audit-*.jsonl"));
        AuditChainVerificationResult chain = JsonlAuditSink.VerifyFileChain(auditFile);
        Assert.True(chain.IsValid, chain.FailureReason);
        string auditContent = await File.ReadAllTextAsync(auditFile);
        Assert.Contains("config.recover_lkg", auditContent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CorruptActiveAndCorruptLkg_FailsStartupDeterministically()
    {
        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), "{corrupt_active");
        await File.WriteAllTextAsync(Path.Combine(_tempDir, AtomicFileConfigStore.LkgConfigFileName), "{corrupt_lkg");

        using var store = new AtomicFileConfigStore(_tempDir, _validator, expectedRole: TunnelRole.Gateway);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.LoadInitialAsync(CancellationToken.None));
    }

    [Fact]
    public async Task UnhealthyAuditSink_RejectsConfigCommitBeforeModifyingActiveConfig()
    {
        string blockingAuditFile = Path.Combine(_tempDir, "audit-blocked-file");
        await File.WriteAllTextAsync(blockingAuditFile, "occupied");
        using var brokenAudit = new JsonlAuditSink(blockingAuditFile, new LoggingConfig());
        Assert.False(brokenAudit.IsHealthy);

        GatewayConfig initial = CreateValidGatewayConfig(revision: 1, probeIntervalSeconds: 60);
        await SeedActiveAndLkgAsync(initial);

        using var store = new AtomicFileConfigStore(
            _tempDir,
            _validator,
            auditSink: brokenAudit,
            expectedRole: TunnelRole.Gateway);

        await store.LoadInitialAsync(CancellationToken.None);
        byte[] beforeBytes = await File.ReadAllBytesAsync(store.ConfigFilePath);

        ConfigCommitOutcome outcome = await store.CommitAsync(
            initial with { ProbeIntervalSeconds = 111 },
            expectedRevision: 1,
            actorSid: "S-1-5-21-1001",
            confirmProduction: false,
            CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.Equal(ErrorCode.AuditUnavailable, outcome.ErrorCode);
        Assert.Equal(1, store.CurrentRevision);
        Assert.Equal(beforeBytes, await File.ReadAllBytesAsync(store.ConfigFilePath));
        Assert.False(File.Exists(Path.Combine(_tempDir, AtomicFileConfigStore.JournalFileName)));
    }

    private async Task SeedActiveAndLkgAsync(TunnelConfig config)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(config, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(_tempDir, AtomicFileConfigStore.ActiveConfigFileName), bytes);
        await File.WriteAllBytesAsync(Path.Combine(_tempDir, AtomicFileConfigStore.LkgConfigFileName), bytes);
    }

    private static GatewayConfig CreateValidGatewayConfig(long revision, int probeIntervalSeconds) =>
        new()
        {
            SchemaVersion = 1,
            Revision = revision,
            InstanceId = "gw-fault-01",
            Management = new ManagementConfig(true, "127.0.0.1", 8787, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            Listener = new ListenerConfig(
                "10.20.0.10",
                7443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.LocalMachine, new string('B', 64)),
                new TrustConfig([new string('A', 64)], RevocationModeSetting.Online)),
            Routes =
            [
                new RouteConfig("sql-a", "SQL Server A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false)
            ],
            Identities =
            [
                new IdentityConfig("workstation-01", true, [new string('C', 64)], ["sql-a"])
            ],
            ProbeIntervalSeconds = probeIntervalSeconds
        };

    private sealed class FaultInjector(PersistenceFaultPoint point) : IPersistenceFaultInjector
    {
        public void OnStage(PersistenceFaultPoint current)
        {
            if (current == point)
            {
                throw new SimulatedCrashException(current);
            }
        }
    }

    private sealed class SimulatedCrashException(PersistenceFaultPoint point)
        : Exception($"Simulated crash at {point}.");
}
