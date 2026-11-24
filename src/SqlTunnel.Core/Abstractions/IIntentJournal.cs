namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Contracts;

public interface IIntentJournal
{
    Task WriteIntentAsync(ConfigIntentRecord intent, CancellationToken cancellationToken);

    Task MarkCommittedAsync(Guid intentId, long committedRevision, CancellationToken cancellationToken);

    Task MarkCompletedAsync(Guid intentId, CancellationToken cancellationToken);

    Task MarkCompensatedAsync(Guid intentId, CancellationToken cancellationToken);

    Task<ConfigIntentRecord?> GetPendingIntentAsync(CancellationToken cancellationToken);
}
