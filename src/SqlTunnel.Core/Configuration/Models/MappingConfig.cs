namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record MappingConfig(
    [property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("label"), JsonRequired] string Label,
    [property: JsonPropertyName("environment"), JsonRequired] RouteEnvironment Environment,
    [property: JsonPropertyName("profileId"), JsonRequired] string ProfileId,
    [property: JsonPropertyName("routeId"), JsonRequired] string RouteId,
    [property: JsonPropertyName("bindAddress"), JsonRequired] string BindAddress,
    [property: JsonPropertyName("localPort"), JsonRequired] int LocalPort,
    [property: JsonPropertyName("enabled"), JsonRequired] bool Enabled,
    [property: JsonPropertyName("sqlExpectedServerName")] string? SqlExpectedServerName = null,
    [property: JsonPropertyName("sqlServerSpn")] string? SqlServerSpn = null,
    [property: JsonPropertyName("secondaryProfileId")] string? SecondaryProfileId = null);
