namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record ListenerConfig(
    [property: JsonPropertyName("bindAddress"), JsonRequired] string BindAddress,
    [property: JsonPropertyName("port"), JsonRequired] int Port,
    [property: JsonPropertyName("transport"), JsonRequired] TransportKind Transport,
    [property: JsonPropertyName("allowedSourceCidrs"), JsonRequired] IReadOnlyList<string> AllowedSourceCidrs,
    [property: JsonPropertyName("certificate"), JsonRequired] CertificateRef Certificate,
    [property: JsonPropertyName("trust"), JsonRequired] TrustConfig Trust,
    [property: JsonPropertyName("webSocketPath")] string? WebSocketPath = null);
