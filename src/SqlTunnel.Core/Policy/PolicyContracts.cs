namespace SqlTunnel.Core.Policy;

using System.Net;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

/// <summary>
/// Result of evaluating the policy barrier for an incoming tunnel connection.
/// </summary>
public sealed record PolicyAuthorizationResult(
    bool IsAuthorized,
    long PolicyGeneration,
    string? IdentityId,
    RouteTargetSnapshot? Target,
    ErrorCode? ErrorCode,
    string? DenialReason)
{
    public static PolicyAuthorizationResult Allowed(
        long generation,
        string identityId,
        RouteTargetSnapshot target) =>
        new(true, generation, identityId, target, null, null);

    public static PolicyAuthorizationResult Denied(
        long generation,
        ErrorCode errorCode,
        string reason) =>
        new(false, generation, null, null, errorCode, reason);
}

/// <summary>
/// Identifies a revoked identity-to-route grant pair detected during a policy reload.
/// </summary>
public readonly record struct IdentityRouteGrant(string IdentityId, string RouteId);

/// <summary>
/// Computed difference between consecutive gateway policy generations on live reload.
/// </summary>
public sealed record PolicyReloadDiff(
    long PreviousGeneration,
    long NewGeneration,
    IReadOnlySet<string> RevokedIdentityIds,
    IReadOnlySet<string> RevokedFingerprints,
    IReadOnlySet<IdentityRouteGrant> RevokedIdentityRouteGrants,
    IReadOnlySet<string> DisabledOrDeletedRouteIds,
    bool SourceCidrsTightened,
    IReadOnlyList<IpCidr> NewAllowedSourceCidrs,
    IReadOnlySet<string> TightenedRouteTargetCidrIds,
    IReadOnlyDictionary<string, IReadOnlyList<IpCidr>> NewRouteTargetCidrs,
    IReadOnlySet<string> ChangedTargetRouteIds)
{
    public bool HasAnyChanges =>
        RevokedIdentityIds.Count > 0 ||
        RevokedFingerprints.Count > 0 ||
        RevokedIdentityRouteGrants.Count > 0 ||
        DisabledOrDeletedRouteIds.Count > 0 ||
        SourceCidrsTightened ||
        TightenedRouteTargetCidrIds.Count > 0 ||
        ChangedTargetRouteIds.Count > 0;
}
