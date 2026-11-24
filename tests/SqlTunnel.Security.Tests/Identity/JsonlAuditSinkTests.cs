namespace SqlTunnel.Security.Tests.Identity;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class JsonlAuditSinkTests : IDisposable
{
    private readonly string _tempRoot;

    public JsonlAuditSinkTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "sqltunnel-audit-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task WriteAsync_CreatesHashChainedJsonl_AndRedactsSecrets()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 10, 0, 0, TimeSpan.Zero));
        using var sink = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock);

        Assert.True(sink.IsHealthy);

        string[] actions =
        [
            AuditActions.AuthSuccess,
            AuditActions.AuthFailure,
            AuditActions.PolicyDenied,
            AuditActions.ConfigCommitted,
            AuditActions.SessionTerminated,
            AuditActions.RouteDrainStarted,
            AuditActions.CertificateValidationFailed
        ];

        foreach (string action in actions)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await sink.WriteAsync(
                new AuditEvent(
                    EventId: Guid.NewGuid(),
                    CorrelationId: Guid.NewGuid(),
                    TimestampUtc: clock.UtcNow,
                    ActorSid: "S-1-5-21-1000",
                    Action: action,
                    Target: "route:prod-sql",
                    Outcome: action == AuditActions.AuthFailure ? "denied" : "completed",
                    Revision: 1,
                    ErrorCode: action == AuditActions.PolicyDenied ? ErrorCode.RouteDenied : null,
                    Detail: "Password=LeakyValue123; Authorization: Bearer secretToken999"),
                CancellationToken.None);
        }

        string[] files = Directory.GetFiles(_tempRoot, "audit-*.jsonl");
        string auditFile = Assert.Single(files);

        AuditChainVerificationResult verification = JsonlAuditSink.VerifyFileChain(auditFile);
        Assert.True(verification.IsValid, verification.FailureReason);
        Assert.Equal(actions.Length, verification.ValidEntryCount);

        string fileText = await File.ReadAllTextAsync(auditFile);
        Assert.DoesNotContain("LeakyValue123", fileText, StringComparison.Ordinal);
        Assert.DoesNotContain("secretToken999", fileText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task VerifyFileChain_DetectsTampering_AndReopenContinuesChain()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 11, 0, 0, TimeSpan.Zero));
        using (var sink1 = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock))
        {
            await sink1.WriteAsync(CreateSampleEvent(clock.UtcNow, AuditActions.AuthSuccess), CancellationToken.None);
            clock.Advance(TimeSpan.FromSeconds(5));
            await sink1.WriteAsync(CreateSampleEvent(clock.UtcNow, AuditActions.ConfigIntent), CancellationToken.None);
        }

        // Reopen new sink instance on same directory and append a 3rd entry.
        using (var sink2 = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock))
        {
            clock.Advance(TimeSpan.FromSeconds(5));
            await sink2.WriteAsync(CreateSampleEvent(clock.UtcNow, AuditActions.ConfigCommitted), CancellationToken.None);
        }

        string auditFile = Assert.Single(Directory.GetFiles(_tempRoot, "audit-*.jsonl"));
        AuditChainVerificationResult validResult = JsonlAuditSink.VerifyFileChain(auditFile);
        Assert.True(validResult.IsValid, validResult.FailureReason);
        Assert.Equal(3, validResult.ValidEntryCount);

        string[] originalLines = await File.ReadAllLinesAsync(auditFile);

        // 1. Tamper with field on line 2.
        string[] modifiedFieldLines = (string[])originalLines.Clone();
        modifiedFieldLines[1] = modifiedFieldLines[1].Replace("completed", "tampered", StringComparison.Ordinal);
        AuditChainVerificationResult modifiedCheck = JsonlAuditSink.VerifyLinesChain(modifiedFieldLines);
        Assert.False(modifiedCheck.IsValid);
        Assert.Equal(2, modifiedCheck.FailedLineNumber);

        // 2. Delete middle line.
        string[] deletedLine = [originalLines[0], originalLines[2]];
        AuditChainVerificationResult deletedCheck = JsonlAuditSink.VerifyLinesChain(deletedLine);
        Assert.False(deletedCheck.IsValid);
        Assert.Equal(2, deletedCheck.FailedLineNumber);

        // 3. Swap lines.
        string[] swappedLines = [originalLines[1], originalLines[0], originalLines[2]];
        AuditChainVerificationResult swappedCheck = JsonlAuditSink.VerifyLinesChain(swappedLines);
        Assert.False(swappedCheck.IsValid);
        Assert.Equal(1, swappedCheck.FailedLineNumber);

        // 4. Corrupt file on disk prevents new sink from silently appending.
        await File.WriteAllLinesAsync(auditFile, modifiedFieldLines);
        using var sinkAfterTamper = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock);
        await Assert.ThrowsAsync<AuditUnavailableException>(() =>
            sinkAfterTamper.WriteAsync(CreateSampleEvent(clock.UtcNow, AuditActions.SessionTerminated), CancellationToken.None));
        Assert.False(sinkAfterTamper.IsHealthy);
    }

    [Fact]
    public async Task ExportAuditBundleAsync_CreatesBoundedZipWithJsonlAndManifest_AndAuditsExport()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        using var sink = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock);

        for (int i = 0; i < 15; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await sink.WriteAsync(CreateSampleEvent(clock.UtcNow, AuditActions.AuthSuccess, $"entry-{i}"), CancellationToken.None);
        }

        byte[] zipBytes = await sink.ExportAuditBundleAsync(
            maxBytes: JsonlAuditSink.MaxExportBundleBytes,
            actorSid: "S-1-5-21-ADMIN",
            correlationId: Guid.NewGuid());

        Assert.True(zipBytes.Length <= JsonlAuditSink.MaxExportBundleBytes);

        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);

        ZipArchiveEntry? manifestEntry = archive.GetEntry("manifest.json");
        Assert.NotNull(manifestEntry);

        AuditExportManifest? manifest;
        await using (Stream manifestStream = manifestEntry.Open())
        {
            manifest = await JsonSerializer.DeserializeAsync<AuditExportManifest>(manifestStream, TunnelJsonOptions.Default);
        }

        Assert.NotNull(manifest);
        Assert.False(manifest.Truncated);
        AuditExportFileEntry fileEntry = Assert.Single(manifest.Files);
        Assert.Equal(16, fileEntry.EntryCount); // 15 events + 1 export audit event.

        ZipArchiveEntry? auditZipEntry = archive.GetEntry(fileEntry.Path);
        Assert.NotNull(auditZipEntry);

        byte[] exportedFileBytes;
        using (var entryMs = new MemoryStream())
        await using (Stream entryStream = auditZipEntry.Open())
        {
            await entryStream.CopyToAsync(entryMs);
            exportedFileBytes = entryMs.ToArray();
        }

        Assert.Equal(fileEntry.Sha256, Convert.ToHexString(SHA256.HashData(exportedFileBytes)));

        string[] exportedLines = Encoding.UTF8.GetString(exportedFileBytes)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        AuditChainVerificationResult chainCheck = JsonlAuditSink.VerifyLinesChain(exportedLines);
        Assert.True(chainCheck.IsValid, chainCheck.FailureReason);
        Assert.Contains(exportedLines, l => l.Contains(AuditActions.AuditExported, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExportAuditBundleAsync_EnforcesSmallMaxBytesLimitAndSetsTruncated()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 13, 0, 0, TimeSpan.Zero));
        using var sink = new JsonlAuditSink(_tempRoot, new LoggingConfig(), clock, maxFileBytes: 1200);

        for (int i = 0; i < 40; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await sink.WriteAsync(
                CreateSampleEvent(clock.UtcNow, AuditActions.PolicyDenied, new string('X', 80) + $"-{i}"),
                CancellationToken.None);
        }

        const long tightCap = 2500;
        byte[] zipBytes = await sink.ExportArchiveAsync(tightCap, CancellationToken.None);

        Assert.True(zipBytes.Length <= tightCap, $"Expected <= {tightCap} bytes, got {zipBytes.Length}");

        using var ms = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(ms, ZipArchiveMode.Read);
        ZipArchiveEntry? manifestEntry = archive.GetEntry("manifest.json");
        Assert.NotNull(manifestEntry);

        await using Stream stream = manifestEntry.Open();
        AuditExportManifest? manifest = await JsonSerializer.DeserializeAsync<AuditExportManifest>(stream, TunnelJsonOptions.Default);
        Assert.NotNull(manifest);
        Assert.True(manifest.Truncated);
    }

    [Fact]
    public async Task WriteAsync_WhenAuditPathIsBlockedByFile_MarksUnhealthyAndThrows()
    {
        string blockingFile = Path.Combine(_tempRoot, "not-a-directory");
        await File.WriteAllTextAsync(blockingFile, "occupied");

        using var sink = new JsonlAuditSink(blockingFile, new LoggingConfig());
        Assert.False(sink.IsHealthy);

        await Assert.ThrowsAsync<AuditUnavailableException>(() =>
            sink.WriteAsync(CreateSampleEvent(DateTimeOffset.UtcNow, AuditActions.ConfigCommitted), CancellationToken.None));
        Assert.False(sink.IsHealthy);
    }

    private static AuditEvent CreateSampleEvent(DateTimeOffset timestampUtc, string action, string detail = "ok") =>
        new(
            EventId: Guid.NewGuid(),
            CorrelationId: Guid.NewGuid(),
            TimestampUtc: timestampUtc,
            ActorSid: "S-1-5-21-100",
            Action: action,
            Target: "route:sql-prod",
            Outcome: "completed",
            Revision: 1,
            ErrorCode: null,
            Detail: detail);
}
