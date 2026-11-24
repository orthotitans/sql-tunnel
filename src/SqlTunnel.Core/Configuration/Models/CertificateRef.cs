namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record CertificateRef(
    [property: JsonPropertyName("store")] CertificateStoreLocation Store,
    [property: JsonPropertyName("fingerprintSha256")] string FingerprintSha256);
