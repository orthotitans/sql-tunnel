namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public interface IPolicyStore
{
    long CurrentGeneration { get; }

    TunnelConfig? CurrentConfig { get; }

    PolicySnapshot? GetSnapshot();

    bool IsRouteEnabled(string routeId);

    bool TryGetRouteTarget(string routeId, out RouteTargetSnapshot? target);

    bool TryAuthorizeIdentity(string fingerprintSha256, string routeId, out string? identityId);

    bool IsFingerprintRevoked(string fingerprintSha256);

    ValueTask<IDisposable> AcquireReadBarrierAsync(CancellationToken cancellationToken);

    ValueTask<IDisposable> AcquireWriteBarrierAsync(CancellationToken cancellationToken);

    void Publish(TunnelConfig config, long generation);

    void MarkSecurityRevoked(IReadOnlyCollection<string> revokedFingerprints);
}
