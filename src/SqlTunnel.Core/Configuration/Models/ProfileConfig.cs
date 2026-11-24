namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record ProfileConfig(
    [property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("label"), JsonRequired] string Label,
    [property: JsonPropertyName("host"), JsonRequired] string Host,
    [property: JsonPropertyName("port"), JsonRequired] int Port,
    [property: JsonPropertyName("transport"), JsonRequired] TransportKind Transport,
    [property: JsonPropertyName("expectedServerName"), JsonRequired] string ExpectedServerName,
    [property: JsonPropertyName("certificate"), JsonRequired] CertificateRef Certificate,
    [property: JsonPropertyName("trust"), JsonRequired] TrustConfig Trust,
    [property: JsonPropertyName("webSocketPath")] string? WebSocketPath = null);
