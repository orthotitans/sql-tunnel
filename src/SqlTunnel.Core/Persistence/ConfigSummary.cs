namespace SqlTunnel.Core.Persistence;

using SqlTunnel.Core.Configuration.Models;

public sealed record ConfigSummary(
    long Revision,
    TunnelRole Role,
    string InstanceId,
    string ConfigSha256,
    DateTimeOffset LoadedAtUtc,
    DateTimeOffset? LastCommittedAtUtc,
    int RouteCount,
    int EnabledRouteCount,
    int IdentityCount,
    int ProfileCount,
    FeaturesConfig Features);
