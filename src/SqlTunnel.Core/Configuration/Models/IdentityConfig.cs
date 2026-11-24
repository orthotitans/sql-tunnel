namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record IdentityConfig(
    [property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("enabled"), JsonRequired] bool Enabled,
    [property: JsonPropertyName("fingerprints"), JsonRequired] IReadOnlyList<string> Fingerprints,
    [property: JsonPropertyName("allowedRouteIds"), JsonRequired] IReadOnlyList<string> AllowedRouteIds);
