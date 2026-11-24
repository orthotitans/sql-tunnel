namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record RouteConfig(
    [property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("label"), JsonRequired] string Label,
    [property: JsonPropertyName("environment"), JsonRequired] RouteEnvironment Environment,
    [property: JsonPropertyName("host"), JsonRequired] string Host,
    [property: JsonPropertyName("port"), JsonRequired] int Port,
    [property: JsonPropertyName("allowedCidrs"), JsonRequired] IReadOnlyList<string> AllowedCidrs,
    [property: JsonPropertyName("enabled"), JsonRequired] bool Enabled,
    [property: JsonPropertyName("protected"), JsonRequired] bool Protected,
    [property: JsonPropertyName("quota")] int? Quota = null);
