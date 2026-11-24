namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record TrustConfig(
    [property: JsonPropertyName("trustedRootFingerprints")] IReadOnlyList<string> TrustedRootFingerprints,
    [property: JsonPropertyName("revocationMode")] RevocationModeSetting RevocationMode);
