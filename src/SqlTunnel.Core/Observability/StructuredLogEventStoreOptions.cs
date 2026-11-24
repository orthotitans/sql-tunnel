namespace SqlTunnel.Core.Observability;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

/// <summary>
/// Configuration options for <see cref="StructuredLogEventStore"/>.
/// </summary>
public sealed record StructuredLogEventStoreOptions
{
    public const int DefaultMaxInMemoryEvents = 10_000;
    public const int DefaultMaxSnapshotRecords = 10_000;
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;
    public const int MaxQueryWindowDays = 14;
    public static readonly TimeSpan DefaultCursorTtl = TimeSpan.FromMinutes(5);

    public string? LogDirectory { get; init; }

    public LoggingConfig LoggingConfig { get; init; } = new();

    public LogSeverity MinimumLevel { get; init; } = LogSeverity.Debug;

    public byte[]? CursorSigningKey { get; init; }

    public long? MaxFileBytesOverride { get; init; }

    public TimeSpan CursorTtl { get; init; } = DefaultCursorTtl;

    public int MaxInMemoryEvents { get; init; } = DefaultMaxInMemoryEvents;

    public int MaxSnapshotRecords { get; init; } = DefaultMaxSnapshotRecords;
}
