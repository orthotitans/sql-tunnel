namespace SqlTunnel.Core.Security;

using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

public enum CertificateValidationRole
{
    Server = 0,
    Client = 1
}

public enum RevocationCheckOutcome
{
    Good = 0,
    Revoked = 1,
    UnknownOrUnreachable = 2
}

public enum CertificateExpiryLevel
{
    Ok = 0,
    Warning = 1,
    Critical = 2,
    Expired = 3
}

public sealed record RevocationCheckResult(
    RevocationCheckOutcome Outcome,
    string? Reason = null);

public interface ICertificateRevocationChecker
{
    RevocationCheckResult CheckRevocation(
        X509Certificate2 leafCertificate,
        IReadOnlyList<X509Certificate2> chainCertificates,
        TrustConfig trustConfig);
}

public interface ITrustedRootProvider
{
    IReadOnlyList<X509Certificate2> ResolveTrustedRoots(IReadOnlyList<string> trustedRootFingerprintsSha256);
}

public sealed record CertificateValidationRequest(
    X509Certificate2? Certificate,
    CertificateValidationRole Role,
    TrustConfig Trust,
    string? ExpectedServerName = null,
    string? ExpectedLeafFingerprintSha256 = null,
    IReadOnlySet<string>? AllowedLeafFingerprintsSha256 = null,
    IReadOnlyList<X509Certificate2>? IntermediateCertificates = null,
    IReadOnlyList<X509Certificate2>? TrustedRootCertificatesOverride = null);

public sealed record CertificateValidationResult(
    bool IsValid,
    string? FingerprintSha256,
    ErrorCode? ErrorCode,
    string? FailureReason,
    IReadOnlyList<string> ChainFingerprintsSha256,
    DateTimeOffset ValidatedAtUtc,
    RevocationCheckOutcome? RevocationOutcome = null)
{
    public static CertificateValidationResult Valid(
        string fingerprintSha256,
        IReadOnlyList<string> chainFingerprintsSha256,
        DateTimeOffset validatedAtUtc) =>
        new(true, fingerprintSha256, null, null, chainFingerprintsSha256, validatedAtUtc, RevocationCheckOutcome.Good);

    public static CertificateValidationResult Failed(
        string? fingerprintSha256,
        string failureReason,
        DateTimeOffset validatedAtUtc,
        ErrorCode errorCode = Errors.ErrorCode.TlsValidationFailed,
        RevocationCheckOutcome? revocationOutcome = null) =>
        new(false, fingerprintSha256, errorCode, failureReason, [], validatedAtUtc, revocationOutcome);
}
