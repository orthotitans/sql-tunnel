namespace SqlTunnel.Core.Contracts;

using System.Net;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

public sealed record AuthIdentity(
    string ActorSid,
    string AccountName,
    ManagementRole Role,
    bool IsLocalOwner);

public sealed record PeerEndpoint(
    IPAddress Address,
    int Port);

public sealed record RouteTargetSnapshot(
    string RouteId,
    string Host,
    int Port,
    IReadOnlyList<string> AllowedCidrs,
    bool Protected,
    int? Quota);

public sealed record PolicySnapshot(
    long Generation,
    long Revision,
    TunnelRole Role,
    FeaturesConfig EffectiveFeatures,
    TunnelConfig Config);

public sealed record RouteRuntimeStatus(
    string Id,
    string Label,
    RouteEnvironment Environment,
    bool Enabled,
    ListenerState ListenerState,
    ReachabilityState Reachability,
    DateTimeOffset? LastCheckedAt,
    int ActiveSessions,
    string? LocalEndpoint,
    ErrorCode? LastErrorCode,
    bool? Draining = null,
    DateTimeOffset? DrainUntil = null,
    ReachabilitySource? ReachabilitySource = null,
    string? ProfileId = null,
    string? RouteId = null,
    bool? Protected = null,
    int? Quota = null,
    string? SqlExpectedServerName = null);

public sealed record SessionSnapshot(
    Guid Id,
    Guid CorrelationId,
    string RouteId,
    string? IdentityId,
    SessionState State,
    DateTimeOffset StartedAt,
    long BytesUp,
    long BytesDown);

public sealed record CertificateMetadata(
    string FingerprintSha256,
    CertificateStoreLocation Store,
    string Subject,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    bool HasAccessibleKey,
    bool Eligible,
    IReadOnlyList<string>? Eku = null,
    IReadOnlyList<string>? San = null,
    bool? Configured = null);

public sealed record LogEventRecord(
    DateTimeOffset Timestamp,
    string EventId,
    LogSeverity Level,
    string Message,
    string? RouteId,
    Guid? CorrelationId,
    ErrorCode? ErrorCode,
    long SequenceNumber = 0);

public sealed record LogQueryFilter(
    LogSeverity? Level = null,
    string? RouteId = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null);

public sealed record AuditEvent(
    Guid EventId,
    Guid CorrelationId,
    DateTimeOffset TimestampUtc,
    string ActorSid,
    string Action,
    string Target,
    string Outcome,
    long? Revision = null,
    ErrorCode? ErrorCode = null,
    string? Detail = null);

public sealed record DiagnosticStageResult(
    DiagnosticStageId Id,
    DiagnosticStageState State,
    long DurationMs,
    ErrorCode? Code,
    string Detail);

public sealed record DiagnosticResult(
    Guid CorrelationId,
    string RouteId,
    DateTimeOffset ObservedAt,
    IReadOnlyList<DiagnosticStageResult> Stages);

public sealed record StatusSnapshot(
    TunnelRole Role,
    string Version,
    string InstanceId,
    long Revision,
    ServiceState ServiceState,
    ReadinessState Readiness,
    bool ManagementHealthy,
    bool AuditHealthy,
    bool LoggingHealthy,
    DateTimeOffset StartedAt,
    DateTimeOffset ObservedAt,
    long ActiveSessions,
    long PendingSessions,
    long BytesUp,
    long BytesDown,
    FeaturesConfig Features,
    bool CanMutate);

public sealed record ConfigSummarySnapshot(
    TunnelRole Role,
    long Revision,
    FeaturesConfig Features,
    IReadOnlyList<RouteRuntimeStatus> Routes);

public sealed record CircuitBreakerSnapshot(
    string RouteId,
    CircuitBreakerStatus Status,
    int ConsecutiveFailures,
    DateTimeOffset? OpenUntilUtc);

public sealed record PagedResult<T>(
    IReadOnlyList<T> Items,
    string? NextCursor);
