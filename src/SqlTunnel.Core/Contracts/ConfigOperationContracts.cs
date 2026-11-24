namespace SqlTunnel.Core.Contracts;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

public sealed record ConfigValidationContext(
    FeaturesConfig SupportedCapabilities,
    bool RequireLocalTrustAccepted = true,
    IReadOnlySet<string>? ApprovedSourceCidrs = null,
    IReadOnlySet<string>? ApprovedTargetCidrs = null,
    bool AllowLoopbackGatewayBind = false,
    bool AllowUnqualifiedDnsHosts = false);

public sealed record ConfigValidationResult(
    bool IsValid,
    IReadOnlyList<FieldValidationError> FieldErrors,
    ErrorCode? ErrorCode = null)
{
    public static ConfigValidationResult Valid() => new(true, [], null);

    public static ConfigValidationResult Invalid(
        IReadOnlyList<FieldValidationError> errors,
        Errors.ErrorCode code = Errors.ErrorCode.InvalidConfig) => new(false, errors, code);
}

public sealed record ConfigCommitOutcome(
    bool Succeeded,
    TunnelConfig? CommittedConfig,
    long Revision,
    ErrorCode? ErrorCode,
    string? Detail,
    IReadOnlyList<FieldValidationError>? FieldErrors = null);

public sealed record ImportPreviewResult(
    bool Valid,
    IReadOnlyList<FieldValidationError> FieldErrors,
    TunnelConfig? Candidate);

public enum ConfigIntentPhase
{
    PendingCandidate,
    Committed,
    Completed,
    Compensated,
    Failed
}

public sealed record ConfigIntentRecord(
    Guid IntentId,
    Guid CorrelationId,
    long PreviousRevision,
    long TargetRevision,
    string ActorSid,
    DateTimeOffset CreatedAtUtc,
    ConfigIntentPhase Phase,
    string CandidateSha256);
