namespace SqlTunnel.Core.Audit;

using System.Text.Json.Serialization;
using SqlTunnel.Core.Errors;

public static class AuditActions
{
    public const string AuthSuccess = "auth.success";
    public const string AuthFailure = "auth.failure";
    public const string PolicyDenied = "policy.denied";
    public const string ConfigIntent = "config.intent";
    public const string ConfigCommitted = "config.committed";
    public const string ConfigRolledBack = "config.rolled_back";
    public const string ConfigValidationFailed = "config.validation_failed";
    public const string SessionTerminated = "session.terminated";
    public const string SessionRevoked = "session.revoked";
    public const string RouteDrainStarted = "route.drain_started";
    public const string RouteDrainCompleted = "route.drain_completed";
    public const string CertificateValidationFailed = "cert.validation_failed";
    public const string CertificateRevoked = "cert.revoked";
    public const string CertificateExpired = "cert.expired";
    public const string CertificateExpiryWarning = "cert.expiry_warning";
    public const string AuditExported = "audit.export";
    public const string SupportExported = "support.export";
    public const string ProfileExported = "profile.export";
}

public sealed record AuditJournalEntry(
    [property: JsonPropertyName("sequence")] long Sequence,
    [property: JsonPropertyName("eventId")] Guid EventId,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("actorSid")] string ActorSid,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("revision")] long? Revision,
    [property: JsonPropertyName("errorCode")] ErrorCode? ErrorCode,
    [property: JsonPropertyName("detail")] string? Detail,
    [property: JsonPropertyName("previousHashSha256")] string PreviousHashSha256,
    [property: JsonPropertyName("entryHashSha256")] string EntryHashSha256);

public sealed record AuditChainVerificationResult(
    bool IsValid,
    int ValidEntryCount,
    string? FailureReason = null,
    int? FailedLineNumber = null);

public sealed record AuditExportFileEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("sizeBytes")] long SizeBytes,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("entryCount")] int EntryCount,
    [property: JsonPropertyName("firstEntryHashSha256")] string? FirstEntryHashSha256,
    [property: JsonPropertyName("lastEntryHashSha256")] string? LastEntryHashSha256);

public sealed record AuditExportManifest(
    [property: JsonPropertyName("formatVersion")] int FormatVersion,
    [property: JsonPropertyName("generatedAtUtc")] DateTimeOffset GeneratedAtUtc,
    [property: JsonPropertyName("truncated")] bool Truncated,
    [property: JsonPropertyName("files")] IReadOnlyList<AuditExportFileEntry> Files);

public sealed class AuditUnavailableException : IOException
{
    public AuditUnavailableException(string message)
        : base(message)
    {
    }

    public AuditUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
