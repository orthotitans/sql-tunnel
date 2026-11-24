namespace SqlTunnel.Core.Errors;

using System.Text.Json.Serialization;

[JsonConverter(typeof(JsonStringEnumConverter<ErrorCode>))]
public enum ErrorCode
{
    [JsonStringEnumMemberName("INVALID_CONFIG")]
    InvalidConfig,

    [JsonStringEnumMemberName("INVALID_REQUEST")]
    InvalidRequest,

    [JsonStringEnumMemberName("AUTH_REQUIRED")]
    AuthRequired,

    [JsonStringEnumMemberName("ACCESS_DENIED")]
    AccessDenied,

    [JsonStringEnumMemberName("ORIGIN_DENIED")]
    OriginDenied,

    [JsonStringEnumMemberName("NOT_FOUND")]
    NotFound,

    [JsonStringEnumMemberName("CONFLICT")]
    Conflict,

    [JsonStringEnumMemberName("REVISION_MISMATCH")]
    RevisionMismatch,

    [JsonStringEnumMemberName("PRECONDITION_REQUIRED")]
    PreconditionRequired,

    [JsonStringEnumMemberName("RATE_LIMITED")]
    RateLimited,

    [JsonStringEnumMemberName("FEATURE_DISABLED")]
    FeatureDisabled,

    [JsonStringEnumMemberName("BIND_FAILED")]
    BindFailed,

    [JsonStringEnumMemberName("GATEWAY_UNREACHABLE")]
    GatewayUnreachable,

    [JsonStringEnumMemberName("TLS_VALIDATION_FAILED")]
    TlsValidationFailed,

    [JsonStringEnumMemberName("ROUTE_DENIED")]
    RouteDenied,

    [JsonStringEnumMemberName("DNS_FAILED")]
    DnsFailed,

    [JsonStringEnumMemberName("TARGET_POLICY_FAILED")]
    TargetPolicyFailed,

    [JsonStringEnumMemberName("TARGET_REFUSED")]
    TargetRefused,

    [JsonStringEnumMemberName("TARGET_TIMEOUT")]
    TargetTimeout,

    [JsonStringEnumMemberName("TARGET_UNAVAILABLE")]
    TargetUnavailable,

    [JsonStringEnumMemberName("CAPACITY_EXCEEDED")]
    CapacityExceeded,

    [JsonStringEnumMemberName("CIRCUIT_OPEN")]
    CircuitOpen,

    [JsonStringEnumMemberName("PROTOCOL_UNSUPPORTED")]
    ProtocolUnsupported,

    [JsonStringEnumMemberName("PROTOCOL_INVALID")]
    ProtocolInvalid,

    [JsonStringEnumMemberName("AUDIT_UNAVAILABLE")]
    AuditUnavailable,

    [JsonStringEnumMemberName("ROLLBACK_FAILED")]
    RollbackFailed,

    [JsonStringEnumMemberName("INTERNAL_ERROR")]
    InternalError
}
