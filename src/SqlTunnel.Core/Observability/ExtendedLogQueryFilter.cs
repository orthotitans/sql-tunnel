namespace SqlTunnel.Core.Observability;

using SqlTunnel.Core.Contracts;

/// <summary>
/// Extended log query filter supporting level, category, routeId, correlationId, and UTC time bounds.
/// </summary>
public sealed record ExtendedLogQueryFilter(
    LogSeverity? Level = null,
    string? Category = null,
    string? RouteId = null,
    Guid? CorrelationId = null,
    DateTimeOffset? SinceUtc = null,
    DateTimeOffset? UntilUtc = null,
    LogSeverity? MinimumLevel = null)
{
    public static ExtendedLogQueryFilter From(LogQueryFilter filter)
    {
        ArgumentNullException.ThrowIfNull(filter);
        return new ExtendedLogQueryFilter(
            Level: filter.Level,
            RouteId: filter.RouteId,
            SinceUtc: filter.From,
            UntilUtc: filter.To);
    }
}
