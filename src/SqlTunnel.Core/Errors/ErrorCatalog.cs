namespace SqlTunnel.Core.Errors;

using System.Collections.Frozen;

public sealed record ErrorDescriptor(
    ErrorCode Code,
    string CodeString,
    int HttpStatus,
    string TypeUri,
    string Title,
    string DefaultAction,
    CliExitCode CliExitCode);

public static class ErrorCatalog
{
    public const string TypeUriPrefix = "urn:sqltunnel:error:";

    private static readonly ErrorDescriptor[] Descriptors =
    [
        Create(ErrorCode.InvalidConfig, "INVALID_CONFIG", 400, "Invalid configuration", "Correct indicated fields; no commit", CliExitCode.UsageOrValidation),
        Create(ErrorCode.InvalidRequest, "INVALID_REQUEST", 400, "Invalid request", "Correct malformed request", CliExitCode.UsageOrValidation),
        Create(ErrorCode.AuthRequired, "AUTH_REQUIRED", 401, "Authentication required", "Authenticate with approved Windows identity", CliExitCode.AccessDenied),
        Create(ErrorCode.AccessDenied, "ACCESS_DENIED", 403, "Access denied", "Verify group / route grant; no enumeration", CliExitCode.AccessDenied),
        Create(ErrorCode.OriginDenied, "ORIGIN_DENIED", 403, "Origin denied", "Use local trusted UI origin", CliExitCode.AccessDenied),
        Create(ErrorCode.NotFound, "NOT_FOUND", 404, "Not found", "Refresh resource list", CliExitCode.UsageOrValidation),
        Create(ErrorCode.Conflict, "CONFLICT", 409, "Conflict", "Resource collision or activation conflict; existing config preserved", CliExitCode.Conflict),
        Create(ErrorCode.RevisionMismatch, "REVISION_MISMATCH", 412, "Revision mismatch", "Refresh and reconcile unsaved edits", CliExitCode.Conflict),
        Create(ErrorCode.PreconditionRequired, "PRECONDITION_REQUIRED", 428, "Precondition required", "Supply If-Match current ETag", CliExitCode.Conflict),
        Create(ErrorCode.RateLimited, "RATE_LIMITED", 429, "Rate limited", "Retry after indicated delay", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.FeatureDisabled, "FEATURE_DISABLED", 409, "Feature disabled", "Feature requires explicit release/approval", CliExitCode.Conflict),
        Create(ErrorCode.BindFailed, "BIND_FAILED", 409, "Listener bind failed", "Check configured IP/port and owning process; do not displace service", CliExitCode.Conflict),
        Create(ErrorCode.GatewayUnreachable, "GATEWAY_UNREACHABLE", 503, "Gateway unreachable", "Check approved VPN, endpoint and firewall", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.TlsValidationFailed, "TLS_VALIDATION_FAILED", 503, "TLS validation failed", "Check CA, SAN, EKU, expiry and revocation", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.RouteDenied, "ROUTE_DENIED", 403, "Route denied", "Verify route registration and grant", CliExitCode.AccessDenied),
        Create(ErrorCode.DnsFailed, "DNS_FAILED", 503, "DNS resolution failed", "Check approved DNS and route host", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.TargetPolicyFailed, "TARGET_POLICY_FAILED", 503, "Target policy check failed", "Ask administrator to verify approved inventory", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.TargetRefused, "TARGET_REFUSED", 503, "Target connection refused", "Verify SQL TCP listener and egress", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.TargetTimeout, "TARGET_TIMEOUT", 503, "Target connection timed out", "Check SQL network reachability", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.TargetUnavailable, "TARGET_UNAVAILABLE", 503, "Target unavailable", "Verify destination availability", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.CapacityExceeded, "CAPACITY_EXCEEDED", 503, "Capacity exceeded", "Wait or review connection limits", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.CircuitOpen, "CIRCUIT_OPEN", 503, "Circuit open", "Wait for recovery or authorized probe", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.ProtocolUnsupported, "PROTOCOL_UNSUPPORTED", 503, "Protocol unsupported", "Use compatible gateway/client version", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.ProtocolInvalid, "PROTOCOL_INVALID", 503, "Protocol invalid", "Check client release and protocol logs", CliExitCode.ConnectivityFailure),
        Create(ErrorCode.AuditUnavailable, "AUDIT_UNAVAILABLE", 503, "Audit storage unavailable", "Restore secured audit storage before mutations", CliExitCode.InternalFailure),
        Create(ErrorCode.RollbackFailed, "ROLLBACK_FAILED", 503, "Rollback failed", "Follow recovery runbook; health degraded", CliExitCode.InternalFailure),
        Create(ErrorCode.InternalError, "INTERNAL_ERROR", 500, "Internal error", "Use correlation ID with operator support", CliExitCode.InternalFailure)
    ];

    private static readonly FrozenDictionary<ErrorCode, ErrorDescriptor> ByEnum =
        Descriptors.ToFrozenDictionary(static d => d.Code);

    private static readonly FrozenDictionary<string, ErrorDescriptor> ByCodeString =
        Descriptors.ToFrozenDictionary(static d => d.CodeString, StringComparer.Ordinal);

    public static IReadOnlyCollection<ErrorDescriptor> All => Descriptors;

    public static ErrorDescriptor Get(ErrorCode code) =>
        ByEnum.TryGetValue(code, out ErrorDescriptor? descriptor)
            ? descriptor
            : throw new ArgumentOutOfRangeException(nameof(code), code, "Unknown error code.");

    public static bool TryGetByCodeString(string codeString, out ErrorDescriptor? descriptor) =>
        ByCodeString.TryGetValue(codeString, out descriptor);

    public static bool TryParse(string codeString, out ErrorCode code)
    {
        if (ByCodeString.TryGetValue(codeString, out ErrorDescriptor? descriptor))
        {
            code = descriptor.Code;
            return true;
        }

        code = default;
        return false;
    }

    public static TunnelProblem ToProblem(
        ErrorCode code,
        Guid correlationId,
        string? detail = null,
        IReadOnlyList<FieldValidationError>? fieldErrors = null)
    {
        ErrorDescriptor descriptor = Get(code);
        return new TunnelProblem(
            descriptor.TypeUri,
            descriptor.Title,
            descriptor.HttpStatus,
            string.IsNullOrEmpty(detail) ? descriptor.DefaultAction : detail,
            descriptor.Code,
            correlationId,
            fieldErrors);
    }

    private static ErrorDescriptor Create(
        ErrorCode code,
        string codeString,
        int httpStatus,
        string title,
        string defaultAction,
        CliExitCode cliExitCode) =>
        new(code, codeString, httpStatus, $"{TypeUriPrefix}{codeString}", title, defaultAction, cliExitCode);
}
