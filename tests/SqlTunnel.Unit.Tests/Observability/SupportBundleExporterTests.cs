namespace SqlTunnel.Unit.Tests.Observability;

using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SupportBundleExporterTests
{
    private sealed class StubCertificateInventory(IReadOnlyList<CertificateMetadata> certs) : ICertificateInventory
    {
        public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(
            bool includeEligibleLocal,
            int limit = 50,
            string? cursor = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<CertificateMetadata>(certs, null));

        public Task<CertificateMetadata?> FindByFingerprintAsync(
            CertificateStoreLocation store,
            string fingerprintSha256,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(certs.FirstOrDefault(c => c.FingerprintSha256 == fingerprintSha256));
    }

    [Fact]
    public async Task ExportAsync_ThrowsFeatureDisabled_WhenSupportBundleFlagIsFalse()
    {
        var clock = new FakeClock();
        using var logStore = new StructuredLogEventStore(clock: clock);
        var exporter = new SupportBundleExporter(clock, logStore);

        StatusSnapshot status = CreateStatus(clock, supportBundleEnabled: false);
        ConfigSummarySnapshot summary = CreateSummary(supportBundleEnabled: false);

        ObservabilityRequestException ex = await Assert.ThrowsAsync<ObservabilityRequestException>(() =>
            exporter.ExportAsync(status, summary));

        Assert.Equal(ErrorCode.FeatureDisabled, ex.ErrorCode);
    }

    [Fact]
    public async Task ExportAsync_ProducesValidZipWithManifestHashesAndZeroSecrets()
    {
        var clock = new FakeClock();
        using var metrics = new TunnelMetricsRegistry(clock);
        metrics.SessionOpened("prod-sql");
        metrics.RecordBytesIn(2048, "prod-sql");
        metrics.RecordBytesOut(4096, "prod-sql");
        metrics.SetActiveRoutes(1);
        metrics.SetConfigRevision(7);

        using var pki = new FakePkiFixture();
        string certFingerprint = pki.GatewayServerCert.GetCertHashString(HashAlgorithmName.SHA256);
        var certInventory = new StubCertificateInventory(
        [
            new CertificateMetadata(
                certFingerprint,
                CertificateStoreLocation.LocalMachine,
                pki.GatewayServerCert.Subject,
                pki.GatewayServerCert.NotBefore.ToUniversalTime(),
                pki.GatewayServerCert.NotAfter.ToUniversalTime(),
                HasAccessibleKey: true,
                Eligible: true,
                Eku: ["1.3.6.1.5.5.7.3.1"],
                San: ["gateway.internal"],
                Configured: true)
        ]);

        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        logStore.Record(new LogEventRecord(
            clock.UtcNow,
            "session.failed",
            LogSeverity.Error,
            "Failed Server=sql01;Database=Payroll;Password=SuperSecretValue99; Bearer secret-jwt-token-xyz SELECT * FROM dbo.Employees",
            "prod-sql",
            Guid.NewGuid(),
            ErrorCode.TargetRefused));

        var diagnostic = new DiagnosticResult(
            Guid.NewGuid(),
            "prod-sql",
            clock.UtcNow,
            [
                new DiagnosticStageResult(DiagnosticStageId.LocalListener, DiagnosticStageState.Passed, 1, null, "Listening"),
                new DiagnosticStageResult(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Passed, 2, null, "Connected"),
                new DiagnosticStageResult(DiagnosticStageId.Tls, DiagnosticStageState.Passed, 3, null, "mTLS ok"),
                new DiagnosticStageResult(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, 1, null, "Authorized"),
                new DiagnosticStageResult(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, 2, null, "Resolved"),
                new DiagnosticStageResult(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Failed, 5, ErrorCode.TargetRefused, "Refused Password=LeakInDiag"),
                new DiagnosticStageResult(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "Skipped")
            ]);

        var exporter = new SupportBundleExporter(
            clock,
            logStore,
            metrics,
            certInventory,
            diagnosticsProvider: () => [diagnostic]);

        StatusSnapshot status = CreateStatus(clock, supportBundleEnabled: true);
        ConfigSummarySnapshot summary = CreateSummary(supportBundleEnabled: true);

        byte[] zipBytes = await exporter.ExportAsync(status, summary, SupportBundleExporter.DefaultMaxBytes);
        Assert.NotEmpty(zipBytes);
        Assert.True(zipBytes.Length <= SupportBundleExporter.DefaultMaxBytes);

        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);

        string[] expectedEntries =
        [
            "certificates.json",
            "config-summary.json",
            "logs/recent.jsonl",
            "manifest.json",
            "metrics.json",
            "routes-diagnostics.json",
            "runtime.json",
            "status.json"
        ];

        foreach (string entryName in expectedEntries)
        {
            Assert.NotNull(archive.GetEntry(entryName));
        }

        // Verify no secrets appear anywhere in any ZIP entry and verify manifest SHA-256 hashes.
        var actualEntryContents = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            using Stream s = entry.Open();
            using var entryMs = new MemoryStream();
            await s.CopyToAsync(entryMs);
            byte[] content = entryMs.ToArray();
            actualEntryContents[entry.FullName] = content;

            string text = Encoding.UTF8.GetString(content);
            Assert.DoesNotContain("SuperSecretValue99", text, StringComparison.Ordinal);
            Assert.DoesNotContain("secret-jwt-token-xyz", text, StringComparison.Ordinal);
            Assert.DoesNotContain("dbo.Employees", text, StringComparison.Ordinal);
            Assert.DoesNotContain("LeakInDiag", text, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE KEY", text, StringComparison.OrdinalIgnoreCase);
        }

        using JsonDocument manifestDoc = JsonDocument.Parse(actualEntryContents["manifest.json"]);
        JsonElement manifestRoot = manifestDoc.RootElement;
        Assert.False(manifestRoot.GetProperty("truncatedLogs").GetBoolean());
        Assert.Equal(1, manifestRoot.GetProperty("includedLogCount").GetInt32());

        foreach (JsonElement fileEl in manifestRoot.GetProperty("files").EnumerateArray())
        {
            string path = fileEl.GetProperty("path").GetString()!;
            long size = fileEl.GetProperty("sizeBytes").GetInt64();
            string expectedHash = fileEl.GetProperty("sha256").GetString()!;

            byte[] bytes = actualEntryContents[path];
            Assert.Equal(bytes.LongLength, size);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), expectedHash);
        }
    }

    [Fact]
    public async Task ExportAsync_BoundsArchiveSizeByTruncatingLogsWhenSmallMaxBytesProvided()
    {
        var clock = new FakeClock();
        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);

        for (int i = 0; i < 400; i++)
        {
            clock.Advance(TimeSpan.FromMilliseconds(10));
            logStore.Record(new LogEventRecord(
                clock.UtcNow,
                "traffic.evt",
                LogSeverity.Info,
                $"Log event {i} unique-marker-{Guid.NewGuid():N}",
                "prod-sql",
                Guid.NewGuid(),
                null));
        }

        var exporter = new SupportBundleExporter(clock, logStore);
        StatusSnapshot status = CreateStatus(clock, supportBundleEnabled: true);
        ConfigSummarySnapshot summary = CreateSummary(supportBundleEnabled: true);

        const long smallLimit = 4096;
        byte[] zipBytes = await exporter.ExportAsync(status, summary, maxBytes: smallLimit);

        Assert.True(zipBytes.Length <= smallLimit);

        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
        ZipArchiveEntry manifestEntry = archive.GetEntry("manifest.json")!;
        using Stream stream = manifestEntry.Open();
        using JsonDocument doc = await JsonDocument.ParseAsync(stream);
        Assert.True(doc.RootElement.GetProperty("truncatedLogs").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("includedLogCount").GetInt32() < 400);
    }

    [Fact]
    public async Task StructuredLogEventStore_ExportSupportBundleAsync_DelegatesThroughInterface()
    {
        var clock = new FakeClock();
        using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);
        logStore.Record(new LogEventRecord(clock.UtcNow, "session.ok", LogSeverity.Info, "Interface export test", "prod-sql", Guid.NewGuid(), null));

        Assert.IsAssignableFrom<ILogEventStore>(logStore);
        byte[] zipBytes = await logStore.ExportSupportBundleAsync(
            CreateStatus(clock, supportBundleEnabled: true),
            CreateSummary(supportBundleEnabled: true),
            SupportBundleExporter.DefaultMaxBytes,
            CancellationToken.None);

        Assert.NotEmpty(zipBytes);
        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
        Assert.NotNull(archive.GetEntry("manifest.json"));
        Assert.NotNull(archive.GetEntry("logs/recent.jsonl"));
    }

    [Fact]
    public void FatalFailureReporter_WritesRedactedStructuredErrorToStderrAndSink_OBS04()
    {
        var clock = new FakeClock();
        using var stderr = new StringWriter();
        StartupFailureReport? sinkReceived = null;

        StartupFailureReport report = FatalFailureReporter.Report(
            TunnelRole.Gateway,
            ErrorCode.InvalidConfig,
            "Invalid settings near Password=SecretOnStartup!",
            correlationId: Guid.NewGuid(),
            exception: new InvalidOperationException("Bad config"),
            clock: clock,
            stderr: stderr,
            platformSink: r => sinkReceived = r);

        string output = stderr.ToString();
        Assert.DoesNotContain("SecretOnStartup", output, StringComparison.Ordinal);
        Assert.Contains("INVALID_CONFIG", output, StringComparison.Ordinal);
        Assert.NotNull(sinkReceived);
        Assert.Equal(ErrorCode.InvalidConfig, report.Category);
        Assert.Equal("InvalidOperationException", report.ExceptionType);
    }

    [Fact]
    public async Task ExportAsync_TenThousandRedactedLogs_SinglePassFullAndTruncatedExportsStayFastAndValid()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        await using var logStore = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);

        for (int i = 0; i < 10_000; i++)
        {
            clock.Advance(TimeSpan.FromMilliseconds(1));
            string noise = Convert.ToHexString(BitConverter.GetBytes((long)i * 6364136223846793005L + 1442695040888963407L));
            logStore.Record(new LogEventRecord(
                clock.UtcNow,
                "perf.bundle",
                LogSeverity.Info,
                $"Trace event {i} Bearer secretToken_{i} entropy={noise}",
                "prod-sql",
                null,
                null));
        }

        var exporter = new SupportBundleExporter(clock, logStore);
        StatusSnapshot status = CreateStatus(clock, supportBundleEnabled: true);
        ConfigSummarySnapshot summary = CreateSummary(supportBundleEnabled: true);

        var sw = Stopwatch.StartNew();
        byte[] fullZip = await exporter.ExportAsync(status, summary, SupportBundleExporter.DefaultMaxBytes, CancellationToken.None);
        byte[] truncatedZip = await exporter.ExportAsync(status, summary, 24 * 1024, CancellationToken.None);
        sw.Stop();

        Assert.True(
            sw.Elapsed < TimeSpan.FromSeconds(5),
            $"10k support bundle exports took too long: {sw.Elapsed.TotalMilliseconds:F1} ms.");

        Assert.True(fullZip.Length <= SupportBundleExporter.DefaultMaxBytes);
        Assert.True(truncatedZip.Length <= 24 * 1024);

        using (var fullMs = new MemoryStream(fullZip))
        using (var archive = new ZipArchive(fullMs, ZipArchiveMode.Read))
        {
            ZipArchiveEntry recentLogs = archive.GetEntry("logs/recent.jsonl")!;
            using var reader = new StreamReader(recentLogs.Open(), Encoding.UTF8);
            string text = await reader.ReadToEndAsync();
            string[] lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(10_000, lines.Length);
            Assert.DoesNotContain("secretToken_", text, StringComparison.Ordinal);
            Assert.Contains("Trace event 9999", lines[0], StringComparison.Ordinal);
        }

        using (var truncMs = new MemoryStream(truncatedZip))
        using (var archive = new ZipArchive(truncMs, ZipArchiveMode.Read))
        {
            ZipArchiveEntry manifestEntry = archive.GetEntry("manifest.json")!;
            using var stream = manifestEntry.Open();
            using JsonDocument doc = await JsonDocument.ParseAsync(stream);
            Assert.True(doc.RootElement.GetProperty("truncatedLogs").GetBoolean());
            int includedCount = doc.RootElement.GetProperty("includedLogCount").GetInt32();
            Assert.InRange(includedCount, 1, 9_999);
        }
    }

    private static StatusSnapshot CreateStatus(FakeClock clock, bool supportBundleEnabled) =>
        new(
            TunnelRole.Gateway,
            "2.0.0",
            "gw-test",
            7,
            ServiceState.Running,
            ReadinessState.Ready,
            ManagementHealthy: true,
            AuditHealthy: true,
            LoggingHealthy: true,
            StartedAt: clock.UtcNow.AddMinutes(-10),
            ObservedAt: clock.UtcNow,
            ActiveSessions: 1,
            PendingSessions: 0,
            BytesUp: 2048,
            BytesDown: 4096,
            Features: new FeaturesConfig(SupportBundle: supportBundleEnabled),
            CanMutate: true);

    private static ConfigSummarySnapshot CreateSummary(bool supportBundleEnabled) =>
        new(
            TunnelRole.Gateway,
            7,
            new FeaturesConfig(SupportBundle: supportBundleEnabled),
            [
                new RouteRuntimeStatus(
                    "prod-sql",
                    "Production SQL",
                    RouteEnvironment.Prod,
                    Enabled: true,
                    ListenerState: ListenerState.Bound,
                    Reachability: ReachabilityState.Reachable,
                    LastCheckedAt: null,
                    ActiveSessions: 1,
                    LocalEndpoint: null,
                    LastErrorCode: null,
                    Protected: true)
            ]);
}
