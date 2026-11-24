namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record FeaturesConfig(
    [property: JsonPropertyName("multipleGateways")] bool MultipleGateways = false,
    [property: JsonPropertyName("webSocket")] bool WebSocket = false,
    [property: JsonPropertyName("networkChangeMonitoring")] bool NetworkChangeMonitoring = false,
    [property: JsonPropertyName("ipv6")] bool Ipv6 = false,
    [property: JsonPropertyName("drain")] bool Drain = false,
    [property: JsonPropertyName("routeQuota")] bool RouteQuota = false,
    [property: JsonPropertyName("productionProtection")] bool ProductionProtection = false,
    [property: JsonPropertyName("certificateAlerts")] bool CertificateAlerts = false,
    [property: JsonPropertyName("profileImportExport")] bool ProfileImportExport = false,
    [property: JsonPropertyName("circuitBreaker")] bool CircuitBreaker = false,
    [property: JsonPropertyName("periodicProbes")] bool PeriodicProbes = false,
    [property: JsonPropertyName("connectionStrings")] bool ConnectionStrings = false,
    [property: JsonPropertyName("marsQualified")] bool MarsQualified = false,
    [property: JsonPropertyName("tray")] bool Tray = false,
    [property: JsonPropertyName("supportBundle")] bool SupportBundle = false,
    [property: JsonPropertyName("offlineUpgrade")] bool OfflineUpgrade = false,
    [property: JsonPropertyName("auditExport")] bool AuditExport = false,
    [property: JsonPropertyName("secondaryGateway")] bool SecondaryGateway = false)
{
    public static FeaturesConfig DefaultP0 { get; } = new();
}
