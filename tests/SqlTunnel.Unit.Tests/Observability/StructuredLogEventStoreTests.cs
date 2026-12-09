namespace SqlTunnel.Unit.Tests.Observability;

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class StructuredLogEventStoreTests : IDisposable
{
    private readonly string _tempRoot;

    public StructuredLogEventStoreTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "SqlTunnel.ObsTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (IOException)
            {
                // Ignore cleanup failure in temp directory.
            }
        }
    }

    [Fact]
    public void Record_EnforcesMinimumLevelAndBounded10kRingBuffer()
    {
        var clock = new FakeClock();
        var options = new StructuredLogEventStoreOptions
        {
            MinimumLevel = LogSeverity.Info
        };
        using var store = new StructuredLogEventStore(options, clock);

        store.Record(new LogEventRecord(clock.UtcNow, "debug.skip", LogSeverity.Debug, "Should be skipped", null, null, null));
        Assert.Equal(0, store.InMemoryCount);

        for (int i = 0; i < 10_500; i++)
        {
            clock.Advance(TimeSpan.FromMilliseconds(1));
            store.Record(new LogEventRecord(
                clock.UtcNow,
                "session.event",
                LogSeverity.Info,
                $"Event #{i}",
                "route-a",
                null,
                null));
        }

        Assert.Equal(10_000, store.InMemoryCount);

        // Verify paging through all records stops at 10,000 cap and returns newest first.
        var all = new List<LogEventRecord>();
        string? cursor = null;
        do
        {
            PagedResult<LogEventRecord> page = store.Query(new LogQueryFilter(), limit: 200, cursor: cursor);
            all.AddRange(page.Items);
            cursor = page.NextCursor;
        }
        while (cursor is not null);

        Assert.Equal(10_000, all.Count);
        Assert.Equal("Event #10499", all[0].Message);
        Assert.Equal("Event #500", all[^1].Message);
    }

    [Fact]
    public async Task Record_RotatesFilesAtMaxBytesAndPrunesExcessFiles()
    {
        var clock = new FakeClock();
        string logDir = Path.Combine(_tempRoot, "rotate-count");
        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = logDir,
            LoggingConfig = new LoggingConfig(
                DiagnosticRetentionDays: 14,
                DiagnosticFileMiB: 1,
                DiagnosticFileCount: 3),
            MaxFileBytesOverride = 600
        };

        await using var store = new StructuredLogEventStore(options, clock);

        for (int i = 0; i < 40; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            store.Record(new LogEventRecord(
                clock.UtcNow,
                "route.connect",
                LogSeverity.Info,
                $"Connection attempt {i} with sufficient payload to rotate files cleanly",
                "route-01",
                Guid.NewGuid(),
                null));
        }

        await store.FlushAsync();

        Assert.True(store.IsHealthy);
        string[] files = Directory.GetFiles(logDir, "diagnostics*.jsonl");
        Assert.InRange(files.Length, 2, 3);
        Assert.True(File.Exists(Path.Combine(logDir, "diagnostics.jsonl")));

        // Verify valid JSONL format with required OpenAPI LogEvent properties.
        string[] lines = ReadAllLinesShared(Path.Combine(logDir, "diagnostics.jsonl"));
        Assert.NotEmpty(lines);
        using JsonDocument doc = JsonDocument.Parse(lines[0]);
        JsonElement root = doc.RootElement;
        Assert.True(root.TryGetProperty("timestamp", out _));
        Assert.True(root.TryGetProperty("eventId", out _));
        Assert.True(root.TryGetProperty("level", out _));
        Assert.True(root.TryGetProperty("message", out _));
        Assert.True(root.TryGetProperty("routeId", out _));
        Assert.True(root.TryGetProperty("correlationId", out _));
        Assert.True(root.TryGetProperty("errorCode", out _));
    }

    [Fact]
    public async Task Record_EnforcesLoggingConfigDiagnosticFileMiBRotation()
    {
        var clock = new FakeClock();
        string logDir = Path.Combine(_tempRoot, "rotate-1mib");
        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = logDir,
            LoggingConfig = new LoggingConfig(
                DiagnosticRetentionDays: 14,
                DiagnosticFileMiB: 1,
                DiagnosticFileCount: 5)
        };

        await using var store = new StructuredLogEventStore(options, clock);
        string padding = new('a', 700);

        for (int i = 0; i < 1600; i++)
        {
            store.Record(new LogEventRecord(
                clock.UtcNow,
                "bulk.event",
                LogSeverity.Info,
                $"Item {i} {padding}",
                "route-bulk",
                null,
                null));
        }

        await store.FlushAsync();

        string[] archives = Directory.GetFiles(logDir, "diagnostics-*.jsonl");
        Assert.NotEmpty(archives);
    }

    [Fact]
    public async Task Prune_DeletesFilesOlderThanRetentionDaysViaFakeClock()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero));
        string logDir = Path.Combine(_tempRoot, "retention");
        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = logDir,
            LoggingConfig = new LoggingConfig(
                DiagnosticRetentionDays: 7,
                DiagnosticFileMiB: 1,
                DiagnosticFileCount: 20),
            MaxFileBytesOverride = 300
        };

        await using var store = new StructuredLogEventStore(options, clock);

        // Day 0: produce archived files.
        for (int i = 0; i < 10; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            store.Record(new LogEventRecord(clock.UtcNow, "day0.evt", LogSeverity.Info, $"Old event {i} padding text", "r1", null, null));
        }

        await store.FlushAsync();
        int initialArchiveCount = Directory.GetFiles(logDir, "diagnostics-*.jsonl").Length;
        Assert.True(initialArchiveCount >= 2);

        // Advance 8 days (past 7-day retention) and trigger rotation on day 8.
        clock.Advance(TimeSpan.FromDays(8));
        for (int i = 0; i < 6; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            store.Record(new LogEventRecord(clock.UtcNow, "day8.evt", LogSeverity.Info, $"New event {i} padding text", "r1", null, null));
        }

        await store.FlushAsync();
        string[] remainingArchives = Directory.GetFiles(logDir, "diagnostics-*.jsonl");
        Assert.All(remainingArchives, path => Assert.DoesNotContain("20261101", Path.GetFileName(path), StringComparison.Ordinal));
    }

    [Fact]
    public void Record_DegradesGracefullyWhenDiskWriteFails_OBS02()
    {
        var clock = new FakeClock();
        // Create a file where LogDirectory expects a folder so CreateDirectory/FileStream fails.
        string blockedPath = Path.Combine(_tempRoot, "not-a-directory");
        File.WriteAllText(blockedPath, "occupied");

        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = blockedPath
        };

        using var store = new StructuredLogEventStore(options, clock);
        Assert.False(store.IsHealthy);
        Assert.NotNull(store.LastWriteError);

        // Forwarding continues without throwing; events remain available in memory.
        store.Record(new LogEventRecord(clock.UtcNow, "relay.ok", LogSeverity.Info, "Relay active despite disk failure", "r1", null, null));

        Assert.False(store.IsHealthy);
        PagedResult<LogEventRecord> page = store.Query(new LogQueryFilter());
        Assert.Single(page.Items);
        Assert.Equal("Relay active despite disk failure", page.Items[0].Message);
    }

    [Fact]
    public void Query_SupportsPaginationFiltersSortingAndStabilityWithinTtl()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        using var store = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);

        Guid targetCorrelation = Guid.NewGuid();
        Guid otherCorrelation = Guid.NewGuid();

        for (int i = 0; i < 120; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            store.Record(new LogEventRecord(
                clock.UtcNow,
                i % 2 == 0 ? "auth.denied" : "relay.bytes",
                i % 3 == 0 ? LogSeverity.Warning : LogSeverity.Info,
                $"Message {i}",
                i % 4 == 0 ? "route-alpha" : "route-beta",
                i == 100 ? targetCorrelation : otherCorrelation,
                i % 3 == 0 ? ErrorCode.RouteDenied : null));
        }

        // Page 1 (default limit 50)
        PagedResult<LogEventRecord> page1 = store.Query(new LogQueryFilter());
        Assert.Equal(50, page1.Items.Count);
        Assert.NotNull(page1.NextCursor);
        Assert.Equal("Message 119", page1.Items[0].Message);

        // Record a new event between page 1 and page 2: snapshot must stay stable.
        clock.Advance(TimeSpan.FromSeconds(1));
        store.Record(new LogEventRecord(clock.UtcNow, "relay.new", LogSeverity.Info, "Post-snapshot event", "route-alpha", null, null));

        PagedResult<LogEventRecord> page2 = store.Query(new LogQueryFilter(), limit: 50, cursor: page1.NextCursor);
        Assert.Equal(50, page2.Items.Count);
        Assert.NotNull(page2.NextCursor);
        Assert.Equal("Message 69", page2.Items[0].Message);

        PagedResult<LogEventRecord> page3 = store.Query(new LogQueryFilter(), limit: 50, cursor: page2.NextCursor);
        Assert.Equal(20, page3.Items.Count);
        Assert.Null(page3.NextCursor);
        Assert.Equal("Message 0", page3.Items[^1].Message);

        // Extended filters: category, level, routeId, correlationId, since/until
        PagedResult<LogEventRecord> byCategory = store.Query(new ExtendedLogQueryFilter(Category: "auth"));
        Assert.Equal(50, byCategory.Items.Count);
        Assert.All(byCategory.Items, item => Assert.StartsWith("auth.", item.EventId, StringComparison.Ordinal));

        PagedResult<LogEventRecord> byCorrelation = store.Query(new ExtendedLogQueryFilter(CorrelationId: targetCorrelation));
        Assert.Single(byCorrelation.Items);
        Assert.Equal("Message 100", byCorrelation.Items[0].Message);

        PagedResult<LogEventRecord> byRouteAndLevel = store.Query(
            new ExtendedLogQueryFilter(Level: LogSeverity.Warning, RouteId: "route-alpha"));
        Assert.NotEmpty(byRouteAndLevel.Items);
        Assert.All(byRouteAndLevel.Items, item =>
        {
            Assert.Equal(LogSeverity.Warning, item.Level);
            Assert.Equal("route-alpha", item.RouteId);
        });
    }

    [Fact]
    public void Query_RejectsTamperedExpiredMismatchedCursorsAndInvalidLimits()
    {
        var clock = new FakeClock();
        using var store = new StructuredLogEventStore(new StructuredLogEventStoreOptions(), clock);

        for (int i = 0; i < 60; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            store.Record(new LogEventRecord(clock.UtcNow, "evt.test", LogSeverity.Info, $"Item {i}", "r1", null, null));
        }

        // Invalid limits
        Assert.Equal(ErrorCode.InvalidRequest, Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new LogQueryFilter(), limit: 0)).ErrorCode);
        Assert.Equal(ErrorCode.InvalidRequest, Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new LogQueryFilter(), limit: 201)).ErrorCode);

        // Invalid time window
        Assert.Equal(ErrorCode.InvalidRequest, Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new LogQueryFilter(From: clock.UtcNow, To: clock.UtcNow.AddSeconds(-1)))).ErrorCode);
        Assert.Equal(ErrorCode.InvalidRequest, Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new LogQueryFilter(From: clock.UtcNow.AddDays(-15), To: clock.UtcNow))).ErrorCode);

        PagedResult<LogEventRecord> page1 = store.Query(
            new ExtendedLogQueryFilter(RouteId: "r1"),
            limit: 10,
            actorSid: "S-1-5-21-100");
        Assert.NotNull(page1.NextCursor);
        string validCursor = page1.NextCursor!;

        // Tampered cursor
        char flipped = validCursor[^1] == 'A' ? 'B' : 'A';
        string tampered = validCursor[..^1] + flipped;
        ObservabilityRequestException tamperEx = Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new ExtendedLogQueryFilter(RouteId: "r1"), limit: 10, cursor: tampered, actorSid: "S-1-5-21-100"));
        Assert.Equal(ErrorCode.InvalidRequest, tamperEx.ErrorCode);

        // Changed filter binding
        ObservabilityRequestException filterEx = Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new ExtendedLogQueryFilter(RouteId: "r2"), limit: 10, cursor: validCursor, actorSid: "S-1-5-21-100"));
        Assert.Equal(ErrorCode.InvalidRequest, filterEx.ErrorCode);

        // Changed actor binding
        ObservabilityRequestException actorEx = Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new ExtendedLogQueryFilter(RouteId: "r1"), limit: 10, cursor: validCursor, actorSid: "S-1-5-21-999"));
        Assert.Equal(ErrorCode.InvalidRequest, actorEx.ErrorCode);

        // Still valid at 4m 59s
        clock.Advance(TimeSpan.FromMinutes(4) + TimeSpan.FromSeconds(59));
        PagedResult<LogEventRecord> page2 = store.Query(
            new ExtendedLogQueryFilter(RouteId: "r1"),
            limit: 10,
            cursor: validCursor,
            actorSid: "S-1-5-21-100");
        Assert.Equal(10, page2.Items.Count);

        // Expired at >= 5m
        clock.Advance(TimeSpan.FromSeconds(1));
        ObservabilityRequestException expiredEx = Assert.Throws<ObservabilityRequestException>(() =>
            store.Query(new ExtendedLogQueryFilter(RouteId: "r1"), limit: 10, cursor: validCursor, actorSid: "S-1-5-21-100"));
        Assert.Equal(ErrorCode.InvalidRequest, expiredEx.ErrorCode);
    }

    [Fact]
    public void Constructor_ReloadsExistingJsonlLogsFromDisk()
    {
        var clock = new FakeClock();
        string logDir = Path.Combine(_tempRoot, "reload");
        var options = new StructuredLogEventStoreOptions { LogDirectory = logDir };

        using (var store1 = new StructuredLogEventStore(options, clock))
        {
            store1.Record(new LogEventRecord(clock.UtcNow, "boot.init", LogSeverity.Info, "Password=ShouldNotBePersisted", "r1", null, null));
        }

        using var store2 = new StructuredLogEventStore(options, clock);
        PagedResult<LogEventRecord> result = store2.Query(new LogQueryFilter());
        Assert.Single(result.Items);
        Assert.DoesNotContain("ShouldNotBePersisted", result.Items[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Startup_StreamsLargeJsonlHistoryIntoBounded10kRingBuffer()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero));
        string logDir = Path.Combine(_tempRoot, "stream-reload");
        Directory.CreateDirectory(logDir);

        string activePath = Path.Combine(logDir, "diagnostics.jsonl");
        using (var writer = new StreamWriter(activePath, append: false, System.Text.Encoding.UTF8))
        {
            for (int i = 0; i < 10_250; i++)
            {
                string ts = clock.UtcNow.AddMilliseconds(i).ToString("O");
                writer.WriteLine(
                    $"{{\"timestamp\":\"{ts}\",\"eventId\":\"evt.stream\",\"level\":\"info\",\"message\":\"Line {i}\",\"routeId\":\"r1\",\"correlationId\":null,\"errorCode\":null}}");
            }
        }

        using var store = new StructuredLogEventStore(
            new StructuredLogEventStoreOptions { LogDirectory = logDir },
            clock);

        Assert.Equal(10_000, store.InMemoryCount);
        PagedResult<LogEventRecord> firstPage = store.Query(new LogQueryFilter(), limit: 1);
        Assert.Equal("Line 10249", firstPage.Items[0].Message);
    }

    [Fact]
    public async Task Record_ConcurrentWriters_PreserveAllRecordsAndValidJsonl()
    {
        var clock = new FakeClock();
        string logDir = Path.Combine(_tempRoot, "concurrent-write");
        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = logDir,
            LoggingConfig = new LoggingConfig(DiagnosticFileMiB: 10, DiagnosticFileCount: 5)
        };

        using (var store = new StructuredLogEventStore(options, clock))
        {
            await Task.WhenAll(Enumerable.Range(0, 8).Select(worker => Task.Run(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    store.Record(new LogEventRecord(
                        clock.UtcNow,
                        "concurrent.evt",
                        LogSeverity.Info,
                        $"Worker {worker} entry {i} Password=Secret{i}",
                        "r1",
                        null,
                        null));
                }
            })));

            Assert.Equal(400, store.InMemoryCount);
            Assert.True(store.IsHealthy);
        }

        string[] lines = File.ReadAllLines(Path.Combine(logDir, "diagnostics.jsonl"));
        Assert.Equal(400, lines.Length);
        Assert.All(lines, line =>
        {
            Assert.DoesNotContain("Secret", line, StringComparison.Ordinal);
            using JsonDocument doc = JsonDocument.Parse(line);
            Assert.Equal("concurrent.evt", doc.RootElement.GetProperty("eventId").GetString());
        });
    }

    [Fact]
    public async Task Record_HighThroughputConcurrentBurst_IsNonBlockingAndFlushDurablyPersists()
    {
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        string logDir = Path.Combine(_tempRoot, "burst-perf");
        var options = new StructuredLogEventStoreOptions
        {
            LogDirectory = logDir,
            LoggingConfig = new LoggingConfig(DiagnosticRetentionDays: 7, DiagnosticFileMiB: 10, DiagnosticFileCount: 5)
        };

        const int Workers = 8;
        const int PerWorker = 1_250;
        const int TotalEvents = Workers * PerWorker;

        await using var store = new StructuredLogEventStore(options, clock);

        var sw = Stopwatch.StartNew();
        await Task.WhenAll(Enumerable.Range(0, Workers).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < PerWorker; i++)
            {
                store.Record(new LogEventRecord(
                    clock.UtcNow,
                    "burst.evt",
                    LogSeverity.Info,
                    $"Worker {worker} sequence {i} Password=LeakyBurstSecret{i}",
                    "prod-sql",
                    null,
                    null));
            }
        })));
        sw.Stop();

        Assert.True(
            sw.Elapsed < TimeSpan.FromSeconds(5),
            $"Non-blocking 10k concurrent Record() burst unexpectedly took {sw.Elapsed.TotalMilliseconds:F1} ms.");

        await store.FlushAsync();

        Assert.True(store.IsHealthy);
        Assert.Equal(0, store.DroppedDiskEventCount);
        Assert.Equal(TotalEvents, store.InMemoryCount);

        string[] persisted = ReadAllLinesShared(Path.Combine(logDir, "diagnostics.jsonl"));
        Assert.Equal(TotalEvents, persisted.Length);
        Assert.DoesNotContain("LeakyBurstSecret", persisted[0], StringComparison.Ordinal);
    }

    private static string[] ReadAllLinesShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        var lines = new List<string>();
        while (reader.ReadLine() is { } line)
        {
            lines.Add(line);
        }

        return [.. lines];
    }
}
