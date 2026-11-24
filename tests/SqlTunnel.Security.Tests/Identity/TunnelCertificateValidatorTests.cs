namespace SqlTunnel.Security.Tests.Identity;

using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Security;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class TunnelCertificateValidatorTests : IDisposable
{
    private readonly FakePkiFixture _pki = new();

    public void Dispose() => _pki.Dispose();

    [Fact]
    public void Valid_ServerAndClientCertificates_PassValidation_WithCrlRevocationChecker()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult serverResult = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.GatewayServerCert,
            Role: CertificateValidationRole.Server,
            Trust: trust,
            ExpectedServerName: "gateway.internal.example",
            ExpectedLeafFingerprintSha256: _pki.GatewayServerFingerprintSha256,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.True(serverResult.IsValid, serverResult.FailureReason);
        Assert.Equal(_pki.GatewayServerFingerprintSha256, serverResult.FingerprintSha256);
        Assert.Null(serverResult.ErrorCode);
        Assert.Equal([_pki.GatewayServerFingerprintSha256, _pki.RootCaFingerprintSha256], serverResult.ChainFingerprintsSha256);

        CertificateValidationResult clientResult = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            AllowedLeafFingerprintsSha256: new HashSet<string>(StringComparer.Ordinal)
            {
                _pki.ClientAuthFingerprintSha256
            },
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.True(clientResult.IsValid, clientResult.FailureReason);
        Assert.Equal(_pki.ClientAuthFingerprintSha256, clientResult.FingerprintSha256);
    }

    [Fact]
    public void UntrustedCaCertificate_IsRejected()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult result = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.UntrustedClientCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(result.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, result.ErrorCode);
    }

    [Fact]
    public void ExpiredCertificate_AndNotYetValidCertificate_AreRejected()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult expiredFixtureResult = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ExpiredClientCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(expiredFixtureResult.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, expiredFixtureResult.ErrorCode);

        // Advance FakeClock past ClientAuthCert NotAfter.
        clock.SetUtcNow(new DateTimeOffset(_pki.ClientAuthCert.NotAfter.ToUniversalTime(), TimeSpan.Zero).AddMinutes(1));
        CertificateValidationResult clockExpiredResult = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(clockExpiredResult.IsValid);

        // Rewind FakeClock before ClientAuthCert NotBefore.
        clock.SetUtcNow(new DateTimeOffset(_pki.ClientAuthCert.NotBefore.ToUniversalTime(), TimeSpan.Zero).AddMinutes(-1));
        CertificateValidationResult notYetValidResult = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(notYetValidResult.IsValid);
    }

    [Fact]
    public void WrongEkuCertificate_IsRejected()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        // CodeSigning EKU rejected for client and server.
        Assert.False(validator.Validate(new CertificateValidationRequest(
            _pki.WrongEkuCert,
            CertificateValidationRole.Client,
            trust,
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.False(validator.Validate(new CertificateValidationRequest(
            _pki.WrongEkuCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "wrong-eku.internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        // ClientAuth EKU rejected for Server role.
        Assert.False(validator.Validate(new CertificateValidationRequest(
            _pki.ClientAuthCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "workstation-01.internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        // ServerAuth EKU rejected for Client role.
        Assert.False(validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Client,
            trust,
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);
    }

    [Fact]
    public void LeafFingerprintPinning_RejectsMismatch_AndNormalizesLowercase()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult mismatch = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            ExpectedLeafFingerprintSha256: new string('A', 64),
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(mismatch.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, mismatch.ErrorCode);

        CertificateValidationResult lowercaseMatch = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            ExpectedLeafFingerprintSha256: _pki.ClientAuthFingerprintSha256.ToLowerInvariant(),
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.True(lowercaseMatch.IsValid, lowercaseMatch.FailureReason);
    }

    [Fact]
    public void RevokedCertificate_IsRejected_ByCrlRevocationChecker()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult result = validator.Validate(new CertificateValidationRequest(
            Certificate: _pki.RevokedClientCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(result.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, result.ErrorCode);
        Assert.Equal(RevocationCheckOutcome.Revoked, result.RevocationOutcome);
        Assert.Contains("revoked", result.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void UnreachableOrExpiredRevocation_FailsClosed()
    {
        var now = DateTimeOffset.UtcNow;
        var clock = new FakeClock(now);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        // 1. Default SystemOnlineRevocationChecker fails closed when certificate lacks reachable online revocation.
        var defaultValidator = new TunnelCertificateValidator(clock);
        CertificateValidationResult defaultResult = defaultValidator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(defaultResult.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, defaultResult.ErrorCode);

        // 2. Injectable checker returning UnknownOrUnreachable fails closed.
        var unreachableValidator = new TunnelCertificateValidator(
            clock,
            revocationChecker: new StubRevocationChecker(
                new RevocationCheckResult(RevocationCheckOutcome.UnknownOrUnreachable, "OCSP responder unreachable")));

        CertificateValidationResult unreachableResult = unreachableValidator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(unreachableResult.IsValid);
        Assert.Equal(RevocationCheckOutcome.UnknownOrUnreachable, unreachableResult.RevocationOutcome);

        // 3. Injectable checker throwing exception fails closed.
        var throwingValidator = new TunnelCertificateValidator(
            clock,
            revocationChecker: new ThrowingRevocationChecker());

        Assert.False(throwingValidator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        // 4. Expired CRL fails closed.
        var expiredCrlClock = new FakeClock(now.AddDays(31));
        var expiredCrlValidator = new TunnelCertificateValidator(
            expiredCrlClock,
            revocationChecker: new CrlCertificateRevocationChecker(_pki.CrlDer, expiredCrlClock));

        Assert.False(expiredCrlValidator.Validate(new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);
    }

    [Fact]
    public void ServerSanMatch_ValidatesDnsAndIp_AndRejectsMismatch()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        Assert.True(validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "GATEWAY.INTERNAL.EXAMPLE.",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.True(validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "127.0.0.1",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.True(validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "::1",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.True(validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "::ffff:127.0.0.1",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        CertificateValidationResult wrongDns = validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "evil.internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(wrongDns.IsValid);
        Assert.Equal(ErrorCode.TlsValidationFailed, wrongDns.ErrorCode);

        CertificateValidationResult wrongIp = validator.Validate(new CertificateValidationRequest(
            _pki.GatewayServerCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "10.20.30.40",
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(wrongIp.IsValid);
    }

    [Fact]
    public void WildcardSan_RejectsTopLevelDomainWildcard_MatchesSingleSubdomainLabelOnly()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var clock = new FakeClock(now);
        var revocationChecker = new CrlCertificateRevocationChecker(_pki.CrlDer, clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: revocationChecker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        using X509Certificate2 tldWildcardCert = CreateServerLeafWithDnsSan(
            "CN=tld-wildcard",
            "*.com",
            _pki.RootCa,
            now.AddDays(-1),
            now.AddYears(1));

        Assert.False(validator.Validate(new CertificateValidationRequest(
            tldWildcardCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "evil.com",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.False(validator.Validate(new CertificateValidationRequest(
            tldWildcardCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "sub.evil.com",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        using X509Certificate2 multiLabelWildcardCert = CreateServerLeafWithDnsSan(
            "CN=domain-wildcard",
            "*.internal.example",
            _pki.RootCa,
            now.AddDays(-1),
            now.AddYears(1));

        Assert.True(validator.Validate(new CertificateValidationRequest(
            multiLabelWildcardCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "gw.internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.False(validator.Validate(new CertificateValidationRequest(
            multiLabelWildcardCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);

        Assert.False(validator.Validate(new CertificateValidationRequest(
            multiLabelWildcardCert,
            CertificateValidationRole.Server,
            trust,
            ExpectedServerName: "a.b.internal.example",
            TrustedRootCertificatesOverride: [_pki.RootCa])).IsValid);
    }

    [Fact]
    public void IntermediateCertificate_UsesExtraStore_AndRequiresConfiguredRoot()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var clock = new FakeClock(now);

        using X509Certificate2 intermediate = CreateIntermediateCa(_pki.RootCa, now.AddDays(-1), now.AddYears(2));
        using X509Certificate2 leaf = CreateClientLeaf(
            "CN=chained-client.internal.example",
            intermediate,
            now.AddDays(-1),
            now.AddYears(1));

        byte[] rootCrl = BuildEmptyCrl(_pki.RootCa, now.AddMinutes(-5), now.AddDays(30));
        byte[] intermediateCrl = BuildEmptyCrl(intermediate, now.AddMinutes(-5), now.AddDays(30));

        var checker = new CrlCertificateRevocationChecker(() => [rootCrl, intermediateCrl], clock);
        var validator = new TunnelCertificateValidator(clock, revocationChecker: checker);
        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

        CertificateValidationResult withoutIntermediate = validator.Validate(new CertificateValidationRequest(
            Certificate: leaf,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.False(withoutIntermediate.IsValid);

        CertificateValidationResult withIntermediate = validator.Validate(new CertificateValidationRequest(
            Certificate: leaf,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            IntermediateCertificates: [intermediate],
            TrustedRootCertificatesOverride: [_pki.RootCa]));

        Assert.True(withIntermediate.IsValid, withIntermediate.FailureReason);
        Assert.Equal(3, withIntermediate.ChainFingerprintsSha256.Count);
    }

    [Fact]
    public async Task ActiveSessionRevalidation_EnforcesMax60sInterval_AndCancelsOnInvalidity()
    {
        var start = DateTimeOffset.UtcNow;
        var clock = new FakeClock(start);
        bool revokedNow = false;

        var checker = new DelegateRevocationChecker((_, _, _) =>
            revokedNow
                ? new RevocationCheckResult(RevocationCheckOutcome.Revoked, "Revoked mid-session")
                : new RevocationCheckResult(RevocationCheckOutcome.Good));

        var validator = new TunnelCertificateValidator(clock, revocationChecker: checker);

        Assert.False(validator.NeedsRevalidation(start));
        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.False(validator.NeedsRevalidation(start));
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(validator.NeedsRevalidation(start));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            validator.NeedsRevalidation(start, TimeSpan.FromSeconds(61)));

        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var request = new CertificateValidationRequest(
            Certificate: _pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [_pki.RootCa]);

        CertificateValidationResult? observedInvalid = null;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        revokedNow = true;
        await validator.MonitorActiveSessionAsync(
            request,
            invalidResult =>
            {
                observedInvalid = invalidResult;
                return Task.CompletedTask;
            },
            TimeSpan.FromMilliseconds(20),
            cts.Token);

        Assert.NotNull(observedInvalid);
        Assert.False(observedInvalid.IsValid);
        Assert.Contains("Revoked mid-session", observedInvalid.FailureReason, StringComparison.Ordinal);
    }

    private sealed class StubRevocationChecker(RevocationCheckResult result) : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) => result;
    }

    private sealed class ThrowingRevocationChecker : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) => throw new HttpRequestException("Simulated responder outage");
    }

    private sealed class DelegateRevocationChecker(
        Func<X509Certificate2, IReadOnlyList<X509Certificate2>, TrustConfig, RevocationCheckResult> callback) : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig) => callback(leafCertificate, chainCertificates, trustConfig);
    }

    private static X509Certificate2 CreateIntermediateCa(
        X509Certificate2 rootCa,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=SqlTunnel Intermediate CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] = 0x10;

        using X509Certificate2 signed = request.Create(rootCa, notBefore, notAfter, serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateClientLeaf(
        string subjectName,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([FakePkiFixture.ClientAuthOid], critical: false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] = 0x20;

        using X509Certificate2 signed = request.Create(issuer, notBefore, notAfter, serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateServerLeafWithDnsSan(
        string subjectName,
        string dnsSan,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([FakePkiFixture.ServerAuthOid], critical: false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(dnsSan);
        request.CertificateExtensions.Add(sanBuilder.Build());

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] = 0x21;

        using X509Certificate2 signed = request.Create(issuer, notBefore, notAfter, serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private static byte[] BuildEmptyCrl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var builder = new CertificateRevocationListBuilder();
        return builder.Build(
            issuer,
            crlNumber: BigInteger.One,
            nextUpdate: nextUpdate,
            hashAlgorithm: HashAlgorithmName.SHA256,
            rsaSignaturePadding: RSASignaturePadding.Pkcs1,
            thisUpdate: thisUpdate);
    }
}
