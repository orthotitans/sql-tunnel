namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record LoggingConfig(
    [property: JsonPropertyName("diagnosticRetentionDays")] int DiagnosticRetentionDays = 14,
    [property: JsonPropertyName("diagnosticFileMiB")] int DiagnosticFileMiB = 10,
    [property: JsonPropertyName("diagnosticFileCount")] int DiagnosticFileCount = 10,
    [property: JsonPropertyName("auditRetentionDays")] int AuditRetentionDays = 90,
    [property: JsonPropertyName("auditMaxMiB")] int AuditMaxMiB = 1024);
