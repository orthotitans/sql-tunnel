namespace SqlTunnel.Gateway.Hosting;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Persistence;

public sealed class GatewayConfigStoreCoordinator : IConfigStore
{
    private readonly AtomicFileConfigStore _inner;
    private Func<GatewayConfig, CancellationToken, Task>? _onCommittedAsync;

    public GatewayConfigStoreCoordinator(AtomicFileConfigStore inner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public string ConfigFilePath => _inner.ConfigFilePath;

    public string DataRootPath => _inner.DataRootPath;

    public TunnelConfig? Current => _inner.Current;

    public long CurrentRevision => _inner.CurrentRevision;

    public void AttachCommitHandler(Func<GatewayConfig, CancellationToken, Task> onCommittedAsync)
    {
        ArgumentNullException.ThrowIfNull(onCommittedAsync);
        _onCommittedAsync = onCommittedAsync;
    }

    public Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken) =>
        _inner.LoadInitialAsync(cancellationToken);

    public async Task<ConfigCommitOutcome> CommitAsync(
        TunnelConfig candidate,
        long expectedRevision,
        string actorSid,
        bool confirmProduction,
        CancellationToken cancellationToken)
    {
        ConfigCommitOutcome outcome = await _inner.CommitAsync(
            candidate,
            expectedRevision,
            actorSid,
            confirmProduction,
            cancellationToken).ConfigureAwait(false);

        if (outcome.Succeeded && outcome.CommittedConfig is GatewayConfig committedGw && _onCommittedAsync is not null)
        {
            await _onCommittedAsync(committedGw, cancellationToken).ConfigureAwait(false);
        }

        return outcome;
    }
}
