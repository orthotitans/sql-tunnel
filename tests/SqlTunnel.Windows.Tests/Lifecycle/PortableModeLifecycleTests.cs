namespace SqlTunnel.Windows.Tests.Lifecycle;

using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.TestFixtures;
using Xunit;

/// <summary>
/// Qualifies portable client mode storage isolation (WIN-06, WIN-03, WIN-08).
/// </summary>
public sealed class PortableModeLifecycleTests : IDisposable
{
    private readonly string _tempLocalAppDataRoot;

    public PortableModeLifecycleTests()
    {
        _tempLocalAppDataRoot = LifecycleTestFixture.CreateTempDirectory("PortableLocalAppData");
    }

    public void Dispose()
    {
        LifecycleTestFixture.TryDeleteDirectory(_tempLocalAppDataRoot);
    }

    [Fact]
    public async Task PortableMode_IsolatesConfigJournalLkgLogsAndAuditUnderTempLocalAppDataRoot()
    {
        string programDataTunnelDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SqlTunnel");
        bool programDataExistedBefore = Directory.Exists(programDataTunnelDir);
        DateTime? programDataWriteBeforeUtc = programDataExistedBefore
            ? Directory.GetLastWriteTimeUtc(programDataTunnelDir)
            : null;

        string portableRoot = Path.Combine(_tempLocalAppDataRoot, "SqlTunnel", "Client-Portable");
        string stateDir = Path.Combine(portableRoot, "state");
        string logsDir = Path.Combine(portableRoot, "logs");
        string auditDir = Path.Combine(portableRoot, "audit");
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(logsDir);
        Directory.CreateDirectory(auditDir);

        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 14, 0, 0, TimeSpan.Zero));
        var validator = new ConfigValidator();
        ClientConfig initialConfig = LifecycleTestFixture.CreatePortableClientConfig(revision: 1);

        ConfigValidationResult validation = validator.Validate(initialConfig, TunnelRole.Client);
        Assert.True(validation.IsValid, string.Join("; ", validation.FieldErrors.Select(e => $"{e.Field}: {e.Message}")));

        string configPath = Path.Combine(stateDir, AtomicFileConfigStore.ActiveConfigFileName);
        byte[] initialBytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(initialConfig, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(configPath, initialBytes);

        using var auditSink = new JsonlAuditSink(auditDir, initialConfig.Logging, clock);
        Assert.True(auditSink.IsHealthy);

        using var logStore = new StructuredLogEventStore(
            new StructuredLogEventStoreOptions
            {
                LogDirectory = logsDir,
                LoggingConfig = initialConfig.Logging,
                MinimumLevel = LogSeverity.Info
            },
            clock);
        Assert.True(logStore.IsHealthy);

        using var configStore = new AtomicFileConfigStore(
            stateDir,
            validator,
            clock: clock,
            auditSink: auditSink,
            expectedRole: TunnelRole.Client);

        TunnelConfig loaded = await configStore.LoadInitialAsync(CancellationToken.None);
        Assert.Equal(TunnelRole.Client, loaded.Role);
        Assert.Equal(1, loaded.Revision);
        Assert.True(File.Exists(configStore.LkgFilePath), "LKG snapshot should be created under portable state directory.");

        logStore.Record(new LogEventRecord(
            clock.UtcNow,
            "client.portable.started",
            LogSeverity.Info,
            "Portable client mode started under isolated user root.",
            "sql-a",
            Guid.NewGuid(),
            null));

        clock.Advance(TimeSpan.FromSeconds(10));
        ClientConfig updatedConfig = initialConfig with
        {
            Mappings =
            [
                initialConfig.Mappings[0] with { LocalPort = 14335 }
            ]
        };

        ConfigCommitOutcome commit = await configStore.CommitAsync(
            updatedConfig,
            expectedRevision: 1,
            actorSid: "S-1-5-21-1001",
            confirmProduction: false,
            CancellationToken.None);

        Assert.True(commit.Succeeded, commit.Detail);
        Assert.Equal(2, commit.Revision);

        string journalPath = Path.Combine(stateDir, AtomicFileConfigStore.JournalFileName);
        Assert.True(File.Exists(configPath), "config.json must exist under portable state dir.");
        Assert.True(File.Exists(configStore.LkgFilePath), "config.lkg.json must exist under portable state dir.");
        Assert.True(File.Exists(journalPath), "intent-journal.json must exist under portable state dir.");

        string[] logFiles = Directory.GetFiles(logsDir, "*.jsonl");
        Assert.NotEmpty(logFiles);

        string[] auditFiles = Directory.GetFiles(auditDir, "*.jsonl");
        Assert.NotEmpty(auditFiles);
        AuditChainVerificationResult chainResult = JsonlAuditSink.VerifyFileChain(auditFiles[0]);
        Assert.True(chainResult.IsValid, chainResult.FailureReason);
        Assert.True(chainResult.ValidEntryCount >= 1);

        // Verify all generated artifacts reside under portableRoot and never touched %ProgramData%\SqlTunnel.
        Assert.StartsWith(portableRoot, configStore.ConfigFilePath, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(portableRoot, configStore.LkgFilePath, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(portableRoot, journalPath, StringComparison.OrdinalIgnoreCase);

        if (!programDataExistedBefore)
        {
            Assert.False(Directory.Exists(programDataTunnelDir), "%ProgramData%\\SqlTunnel must not be created by portable mode.");
        }
        else
        {
            Assert.Equal(programDataWriteBeforeUtc, Directory.GetLastWriteTimeUtc(programDataTunnelDir));
        }
    }

    [Fact]
    public async Task PortableMode_InvalidConfigValidation_RejectsWithoutMutatingCommittedConfig()
    {
        string stateDir = Path.Combine(_tempLocalAppDataRoot, "state-validation");
        Directory.CreateDirectory(stateDir);

        var validator = new ConfigValidator();
        ClientConfig validConfig = LifecycleTestFixture.CreatePortableClientConfig(revision: 1);
        byte[] validBytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(validConfig, TunnelJsonOptions.Indented);
        await File.WriteAllBytesAsync(Path.Combine(stateDir, AtomicFileConfigStore.ActiveConfigFileName), validBytes);

        using var store = new AtomicFileConfigStore(stateDir, validator, expectedRole: TunnelRole.Client);
        await store.LoadInitialAsync(CancellationToken.None);
        byte[] beforeConfig = await File.ReadAllBytesAsync(store.ConfigFilePath);
        byte[] beforeLkg = await File.ReadAllBytesAsync(store.LkgFilePath);

        byte[] malformedJson = Encoding.UTF8.GetBytes("{ \"schemaVersion\": 1, \"role\": \"client\", \"mappings\": [");
        ConfigValidationResult malformedResult = validator.ValidateJson(malformedJson, TunnelRole.Client, out TunnelConfig? parsedMalformed);
        Assert.False(malformedResult.IsValid);
        Assert.Null(parsedMalformed);
        Assert.Equal(ErrorCode.InvalidConfig, malformedResult.ErrorCode);

        // Non-loopback client mapping must also fail validation without mutating active/LKG files.
        ClientConfig nonLoopbackClient = validConfig with
        {
            Mappings = [validConfig.Mappings[0] with { BindAddress = "0.0.0.0" }]
        };
        ConfigCommitOutcome commitOutcome = await store.CommitAsync(
            nonLoopbackClient,
            expectedRevision: 1,
            actorSid: "S-1-5-21-1001",
            confirmProduction: false,
            CancellationToken.None);

        Assert.False(commitOutcome.Succeeded);
        Assert.Equal(ErrorCode.InvalidConfig, commitOutcome.ErrorCode);
        Assert.Equal(beforeConfig, await File.ReadAllBytesAsync(store.ConfigFilePath));
        Assert.Equal(beforeLkg, await File.ReadAllBytesAsync(store.LkgFilePath));
    }
}
