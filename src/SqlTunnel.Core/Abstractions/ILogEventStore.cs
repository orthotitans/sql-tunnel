namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface ILogEventStore
{
    bool IsHealthy { get; }

    void Record(LogEventRecord logEvent);

    PagedResult<LogEventRecord> Query(LogQueryFilter filter, int limit = 50, string? cursor = null);

    Task<byte[]> ExportSupportBundleAsync(
        StatusSnapshot status,
        ConfigSummarySnapshot summary,
        long maxBytes,
        CancellationToken cancellationToken);
}
