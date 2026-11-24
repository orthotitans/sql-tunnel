namespace SqlTunnel.Core.Abstractions;

using System.Collections.Frozen;
using System.Net;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;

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

    IReadOnlySet<string> GetAllowedClientFingerprints()
    {
        if (CurrentConfig is not GatewayConfig gw)
        {
            return FrozenSet<string>.Empty;
        }

        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (IdentityConfig identity in gw.Identities)
        {
            if (!identity.Enabled)
            {
                continue;
            }

            foreach (string fp in identity.Fingerprints)
            {
                if (!string.IsNullOrWhiteSpace(fp))
                {
                    set.Add(fp.Trim().ToUpperInvariant());
                }
            }
        }

        return set;
    }

    PolicyAuthorizationResult AuthorizeConnection(
        IPAddress? sourceIp,
        string fingerprintSha256,
        string routeId,
        bool checkCircuitBreakerAttempt = true,
        long? expectedGeneration = null)
    {
        PolicySnapshot? snapshot = GetSnapshot();
        long generation = snapshot?.Generation ?? CurrentGeneration;
        if (snapshot is null)
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Policy snapshot has not been published.");
        }

        if (expectedGeneration.HasValue && generation != expectedGeneration.Value)
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Policy generation changed.");
        }

        if (string.IsNullOrWhiteSpace(fingerprintSha256) || string.IsNullOrWhiteSpace(routeId))
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Route or identity denied.");
        }

        string normalizedFingerprint = PolicyEngine.NormalizeFingerprint(fingerprintSha256);
        if (IsFingerprintRevoked(normalizedFingerprint) ||
            !IsRouteEnabled(routeId) ||
            !TryAuthorizeIdentity(normalizedFingerprint, routeId, out string? identityId) ||
            identityId is null ||
            !TryGetRouteTarget(routeId, out RouteTargetSnapshot? target) ||
            target is null)
        {
            return PolicyAuthorizationResult.Denied(generation, ErrorCode.RouteDenied, "Route or identity denied.");
        }

        return PolicyAuthorizationResult.Allowed(generation, identityId, target);
    }

    void ClearSecurityRevoked(IReadOnlyCollection<string> fingerprints)
    {
    }

    void DisconnectTransientRevalidationFailure(IReadOnlyCollection<string> fingerprints)
    {
    }
}
