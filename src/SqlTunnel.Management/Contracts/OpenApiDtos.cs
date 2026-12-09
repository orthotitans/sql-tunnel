namespace SqlTunnel.Management.Contracts;

using System.Text.Json.Serialization;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public static class OperationIds
{
    public const string GetStatus = "getStatus";
    public const string GetCsrf = "getCsrf";
    public const string GetConfigSummary = "getConfigSummary";
    public const string GetConfig = "getConfig";
    public const string PutConfig = "putConfig";
    public const string ValidateConfig = "validateConfig";
    public const string ListRoutes = "listRoutes";
    public const string TestRoute = "testRoute";
    public const string DrainRoute = "drainRoute";
    public const string ListSessions = "listSessions";
    public const string TerminateSession = "terminateSession";
    public const string ListCertificates = "listCertificates";
    public const string ListLogs = "listLogs";
    public const string PreviewImport = "previewImport";
    public const string ExportProfiles = "exportProfiles";
    public const string ExportSupport = "exportSupport";
    public const string ExportAudit = "exportAudit";
}

public sealed record CsrfDto(
    [property: JsonPropertyName("token")] string Token);

public sealed record StatusDto(
    [property: JsonPropertyName("role")] TunnelRole Role,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("instanceId")] string InstanceId,
    [property: JsonPropertyName("revision")] long Revision,
    [property: JsonPropertyName("serviceState")] ServiceState ServiceState,
    [property: JsonPropertyName("readiness")] ReadinessState Readiness,
    [property: JsonPropertyName("managementHealthy")] bool ManagementHealthy,
    [property: JsonPropertyName("auditHealthy")] bool AuditHealthy,
    [property: JsonPropertyName("loggingHealthy")] bool LoggingHealthy,
    [property: JsonPropertyName("startedAt")] DateTimeOffset StartedAt,
    [property: JsonPropertyName("observedAt")] DateTimeOffset ObservedAt,
    [property: JsonPropertyName("activeSessions")] long ActiveSessions,
    [property: JsonPropertyName("pendingSessions")] long PendingSessions,
    [property: JsonPropertyName("bytesUp")] long BytesUp,
    [property: JsonPropertyName("bytesDown")] long BytesDown,
    [property: JsonPropertyName("features")] FeaturesConfig Features,
    [property: JsonPropertyName("canMutate")] bool CanMutate);

public sealed record RouteSummaryDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("environment")] RouteEnvironment Environment,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("listenerState")] ListenerState ListenerState,
    [property: JsonPropertyName("reachability")] ReachabilityState Reachability,
    [property: JsonPropertyName("lastCheckedAt")] DateTimeOffset? LastCheckedAt,
    [property: JsonPropertyName("activeSessions")] int ActiveSessions,
    [property: JsonPropertyName("localEndpoint")] string? LocalEndpoint,
    [property: JsonPropertyName("lastErrorCode")] ErrorCode? LastErrorCode,
    [property: JsonPropertyName("draining"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Draining = null,
    [property: JsonPropertyName("drainUntil")] DateTimeOffset? DrainUntil = null,
    [property: JsonPropertyName("reachabilitySource")] ReachabilitySource? ReachabilitySource = null,
    [property: JsonPropertyName("profileId")] string? ProfileId = null,
    [property: JsonPropertyName("routeId")] string? RouteId = null,
    [property: JsonPropertyName("protected"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Protected = null,
    [property: JsonPropertyName("quota")] int? Quota = null,
    [property: JsonPropertyName("sqlExpectedServerName")] string? SqlExpectedServerName = null);

public sealed record ConfigSummaryDto(
    [property: JsonPropertyName("role")] TunnelRole Role,
    [property: JsonPropertyName("revision")] long Revision,
    [property: JsonPropertyName("features")] FeaturesConfig Features,
    [property: JsonPropertyName("routes")] IReadOnlyList<RouteSummaryDto> Routes);

public sealed record SessionDto(
    [property: JsonPropertyName("id")] Guid Id,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("routeId")] string RouteId,
    [property: JsonPropertyName("identityId")] string? IdentityId,
    [property: JsonPropertyName("state")] SessionState State,
    [property: JsonPropertyName("startedAt")] DateTimeOffset StartedAt,
    [property: JsonPropertyName("bytesUp")] long BytesUp,
    [property: JsonPropertyName("bytesDown")] long BytesDown);

public sealed record LogEventDto(
    [property: JsonPropertyName("timestamp")] DateTimeOffset Timestamp,
    [property: JsonPropertyName("eventId")] string EventId,
    [property: JsonPropertyName("level")] LogSeverity Level,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("routeId")] string? RouteId,
    [property: JsonPropertyName("correlationId")] Guid? CorrelationId,
    [property: JsonPropertyName("errorCode")] ErrorCode? ErrorCode);

public sealed record CertificateSummaryDto(
    [property: JsonPropertyName("fingerprintSha256")] string FingerprintSha256,
    [property: JsonPropertyName("store")] CertificateStoreLocation Store,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("notBefore")] DateTimeOffset NotBefore,
    [property: JsonPropertyName("notAfter")] DateTimeOffset NotAfter,
    [property: JsonPropertyName("hasAccessibleKey")] bool HasAccessibleKey,
    [property: JsonPropertyName("eligible")] bool Eligible,
    [property: JsonPropertyName("eku"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Eku = null,
    [property: JsonPropertyName("san"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? San = null,
    [property: JsonPropertyName("configured"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Configured = null);

public sealed record DiagnosticStageDto(
    [property: JsonPropertyName("id")] DiagnosticStageId Id,
    [property: JsonPropertyName("state")] DiagnosticStageState State,
    [property: JsonPropertyName("durationMs")] long DurationMs,
    [property: JsonPropertyName("code")] ErrorCode? Code,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record DiagnosticDto(
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("routeId")] string RouteId,
    [property: JsonPropertyName("observedAt")] DateTimeOffset ObservedAt,
    [property: JsonPropertyName("stages")] IReadOnlyList<DiagnosticStageDto> Stages);

public sealed record ActionResultDto(
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("outcome")] ActionOutcome Outcome);

public sealed record ImportConflictDto(
    [property: JsonPropertyName("field")] string Field,
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message);

public sealed record ImportPreviewDto(
    [property: JsonPropertyName("valid")] bool Valid,
    [property: JsonPropertyName("fieldErrors")] IReadOnlyList<FieldValidationError> FieldErrors,
    [property: JsonPropertyName("candidate")] TunnelConfig? Candidate,
    [property: JsonPropertyName("warnings"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Warnings = null,
    [property: JsonPropertyName("conflicts"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<ImportConflictDto>? Conflicts = null,
    [property: JsonPropertyName("addedProfileIds"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? AddedProfileIds = null,
    [property: JsonPropertyName("updatedProfileIds"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? UpdatedProfileIds = null,
    [property: JsonPropertyName("addedMappingIds"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? AddedMappingIds = null,
    [property: JsonPropertyName("updatedMappingIds"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? UpdatedMappingIds = null);

public sealed record RoutePageDto(
    [property: JsonPropertyName("items")] IReadOnlyList<RouteSummaryDto> Items,
    [property: JsonPropertyName("nextCursor")] string? NextCursor);

public sealed record SessionPageDto(
    [property: JsonPropertyName("items")] IReadOnlyList<SessionDto> Items,
    [property: JsonPropertyName("nextCursor")] string? NextCursor);

public sealed record LogPageDto(
    [property: JsonPropertyName("items")] IReadOnlyList<LogEventDto> Items,
    [property: JsonPropertyName("nextCursor")] string? NextCursor);

public sealed record CertificatePageDto(
    [property: JsonPropertyName("items")] IReadOnlyList<CertificateSummaryDto> Items,
    [property: JsonPropertyName("nextCursor")] string? NextCursor);
