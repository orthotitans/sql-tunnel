namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public interface IConfigStore
{
    string ConfigFilePath { get; }

    string DataRootPath { get; }

    TunnelConfig? Current { get; }

    long CurrentRevision { get; }

    Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken);

    Task<ConfigCommitOutcome> CommitAsync(
        TunnelConfig candidate,
        long expectedRevision,
        string actorSid,
        bool confirmProduction,
        CancellationToken cancellationToken);
}
