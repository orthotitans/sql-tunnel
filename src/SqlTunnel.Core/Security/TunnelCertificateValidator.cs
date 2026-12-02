namespace SqlTunnel.Core.Security;

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public sealed class TunnelCertificateValidator
{
    public const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthEkuOid = "1.3.6.1.5.5.7.3.2";
    public static readonly TimeSpan MaxRevalidationInterval = TimeSpan.FromSeconds(60);

    private static readonly TimeSpan DefaultUrlRetrievalTimeout = TimeSpan.FromSeconds(5);

    private readonly IClock _clock;
    private readonly ITrustedRootProvider _trustedRootProvider;
    private readonly ICertificateRevocationChecker _revocationChecker;
    private readonly bool _hasCustomRevocationChecker;

    public TunnelCertificateValidator(
        IClock? clock = null,
        ITrustedRootProvider? trustedRootProvider = null,
        ICertificateRevocationChecker? revocationChecker = null)
    {
        _clock = clock ?? SystemClock.Instance;
        _trustedRootProvider = trustedRootProvider ?? WindowsTrustedRootProvider.Instance;
        _hasCustomRevocationChecker = revocationChecker is not null && revocationChecker is not SystemOnlineRevocationChecker;
        _revocationChecker = revocationChecker ?? SystemOnlineRevocationChecker.Instance;
    }

    public static string GetNormalizedSha256Fingerprint(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return certificate.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant();
    }

    /// <summary>
    /// Collects deduplicated intermediate CA certificates from a chain's <see cref="X509ChainPolicy.ExtraStore"/>
    /// and built <see cref="X509Chain.ChainElements"/>, excluding the leaf certificate itself.
    /// </summary>
    public static IReadOnlyList<X509Certificate2>? ExtractIntermediateCertificates(
        X509Certificate2? leafCertificate,
        X509Chain? chain)
    {
        if (leafCertificate is null || chain is null)
        {
            return null;
        }

        string leafFingerprint = GetNormalizedSha256Fingerprint(leafCertificate);
        var seenFingerprints = new HashSet<string>(StringComparer.Ordinal) { leafFingerprint };
        List<X509Certificate2>? intermediates = null;

        void TryAdd(X509Certificate2 candidate)
        {
            string fingerprint = GetNormalizedSha256Fingerprint(candidate);
            if (seenFingerprints.Add(fingerprint))
            {
                intermediates ??= [];
                intermediates.Add(candidate);
            }
        }

        foreach (X509Certificate2 extra in chain.ChainPolicy.ExtraStore)
        {
            TryAdd(extra);
        }

        for (int i = 0; i < chain.ChainElements.Count; i++)
        {
            TryAdd(chain.ChainElements[i].Certificate);
        }

        return intermediates;
    }

    public CertificateValidationResult Validate(CertificateValidationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        DateTimeOffset now = _clock.UtcNow;

        if (request.Certificate is null)
        {
            return CertificateValidationResult.Failed(null, "Peer certificate is required.", now);
        }

        string fingerprint = GetNormalizedSha256Fingerprint(request.Certificate);

        if (request.Trust is null || request.Trust.TrustedRootFingerprints is null || request.Trust.TrustedRootFingerprints.Count == 0)
        {
            return CertificateValidationResult.Failed(fingerprint, "Trusted root fingerprints must be configured.", now);
        }

        if (request.Trust.RevocationMode != RevocationModeSetting.Online)
        {
            return CertificateValidationResult.Failed(fingerprint, "Online revocation checking is mandatory.", now);
        }

        // 1. Validate leaf fingerprint pinning if configured.
        if (!ValidateLeafFingerprint(fingerprint, request, out string? fingerprintError))
        {
            return CertificateValidationResult.Failed(fingerprint, fingerprintError!, now);
        }

        // 2. Validate leaf basic constraints, EKU, validity period, and SAN/hostname.
        if (!ValidateLeafConstraintsAndUsage(request.Certificate, request.Role, now, out string? usageError))
        {
            return CertificateValidationResult.Failed(fingerprint, usageError!, now);
        }

        if (request.Role == CertificateValidationRole.Server)
        {
            if (string.IsNullOrWhiteSpace(request.ExpectedServerName))
            {
                return CertificateValidationResult.Failed(fingerprint, "Expected server name is required for server validation.", now);
            }

            if (!MatchesServerSan(request.Certificate, request.ExpectedServerName.Trim()))
            {
                return CertificateValidationResult.Failed(
                    fingerprint,
                    $"Server certificate SAN does not match expected host '{request.ExpectedServerName}'.",
                    now);
            }
        }

        // 3. Resolve configured trusted root certificates ONLY.
        var configuredRootSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string rootFp in request.Trust.TrustedRootFingerprints)
        {
            if (!string.IsNullOrWhiteSpace(rootFp))
            {
                configuredRootSet.Add(rootFp.Trim().ToUpperInvariant());
            }
        }

        if (configuredRootSet.Count == 0)
        {
            return CertificateValidationResult.Failed(fingerprint, "Trusted root fingerprints cannot be empty.", now);
        }

        IReadOnlyList<X509Certificate2>? providerRoots = request.TrustedRootCertificatesOverride is null
            ? _trustedRootProvider.ResolveTrustedRoots(request.Trust.TrustedRootFingerprints)
            : null;

        try
        {
            List<X509Certificate2> resolvedRoots = FilterRootsByConfiguredFingerprints(
                request.TrustedRootCertificatesOverride ?? providerRoots!,
                configuredRootSet);

            if (resolvedRoots.Count == 0)
            {
                return CertificateValidationResult.Failed(fingerprint, "No configured trusted root certificates could be resolved.", now);
            }

            // 4. Build strict X.509 chain pinned ONLY to configured TrustConfig roots, Online revocation, ExcludeRoot.
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            chain.ChainPolicy.UrlRetrievalTimeout = DefaultUrlRetrievalTimeout;

            foreach (X509Certificate2 root in resolvedRoots)
            {
                chain.ChainPolicy.CustomTrustStore.Add(root);
            }

            if (request.IntermediateCertificates is not null)
            {
                foreach (X509Certificate2 intermediate in request.IntermediateCertificates)
                {
                    chain.ChainPolicy.ExtraStore.Add(intermediate);
                }
            }

            bool chainBuilt = chain.Build(request.Certificate);

            // Extract built chain elements and check every element's validity window via IClock.
            List<X509Certificate2> chainElements = new(chain.ChainElements.Count);
            List<string> chainFingerprints = new(chain.ChainElements.Count);
            foreach (X509ChainElement element in chain.ChainElements)
            {
                chainElements.Add(element.Certificate);
                chainFingerprints.Add(GetNormalizedSha256Fingerprint(element.Certificate));

                if (!IsWithinValidityPeriod(element.Certificate, now))
                {
                    return CertificateValidationResult.Failed(
                        fingerprint,
                        $"Certificate '{element.Certificate.Subject}' in chain is expired or not yet valid.",
                        now);
                }
            }

            if (chainElements.Count == 0)
            {
                return CertificateValidationResult.Failed(fingerprint, "Certificate chain is empty.", now);
            }

            // Verify the chain anchor is explicitly one of the configured TrustConfig root fingerprints.
            string chainRootFingerprint = chainFingerprints[^1];
            if (!configuredRootSet.Contains(chainRootFingerprint))
            {
                return CertificateValidationResult.Failed(
                    fingerprint,
                    "Certificate chain does not terminate at a configured trusted root.",
                    now);
            }

            // Evaluate chain statuses fail-closed.
            bool onlyRevocationStatusUnknown = true;
            List<string> statusErrors = [];
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                if (status.Status == X509ChainStatusFlags.NoError)
                {
                    continue;
                }

                if (status.Status == X509ChainStatusFlags.Revoked)
                {
                    return CertificateValidationResult.Failed(
                        fingerprint,
                        $"Certificate is revoked: {status.StatusInformation}".Trim(),
                        now,
                        revocationOutcome: RevocationCheckOutcome.Revoked);
                }

                if (status.Status != X509ChainStatusFlags.RevocationStatusUnknown &&
                    status.Status != X509ChainStatusFlags.OfflineRevocation)
                {
                    onlyRevocationStatusUnknown = false;
                }

                statusErrors.Add($"{status.Status}: {status.StatusInformation}".Trim());
            }

            if (!chainBuilt)
            {
                if (!onlyRevocationStatusUnknown || !_hasCustomRevocationChecker)
                {
                    string detail = statusErrors.Count > 0
                        ? string.Join("; ", statusErrors)
                        : "X.509 chain validation failed.";
                    return CertificateValidationResult.Failed(
                        fingerprint,
                        detail,
                        now,
                        revocationOutcome: onlyRevocationStatusUnknown ? RevocationCheckOutcome.UnknownOrUnreachable : null);
                }
            }

            if (_hasCustomRevocationChecker)
            {
                RevocationCheckResult revResult;
                try
                {
                    revResult = _revocationChecker.CheckRevocation(request.Certificate, chainElements, request.Trust);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    return CertificateValidationResult.Failed(
                        fingerprint,
                        $"Revocation check failed closed: {ex.Message}",
                        now,
                        revocationOutcome: RevocationCheckOutcome.UnknownOrUnreachable);
                }

                if (revResult.Outcome != RevocationCheckOutcome.Good)
                {
                    return CertificateValidationResult.Failed(
                        fingerprint,
                        revResult.Reason ?? $"Revocation check failed ({revResult.Outcome}).",
                        now,
                        revocationOutcome: revResult.Outcome);
                }
            }

            return CertificateValidationResult.Valid(fingerprint, chainFingerprints, now);
        }
        finally
        {
            if (providerRoots is not null)
            {
                foreach (X509Certificate2 cert in providerRoots)
                {
                    cert.Dispose();
                }
            }
        }
    }

    public bool NeedsRevalidation(DateTimeOffset lastValidatedUtc, TimeSpan? interval = null)
    {
        TimeSpan effectiveInterval = NormalizeRevalidationInterval(interval);
        return _clock.UtcNow - lastValidatedUtc >= effectiveInterval;
    }

    public async Task MonitorActiveSessionAsync(
        CertificateValidationRequest request,
        Func<CertificateValidationResult, Task> onInvalidAsync,
        TimeSpan? interval = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(onInvalidAsync);

        TimeSpan effectiveInterval = NormalizeRevalidationInterval(interval);

        using var timer = new PeriodicTimer(effectiveInterval);
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            CertificateValidationResult result = Validate(request);
            if (!result.IsValid)
            {
                await onInvalidAsync(result).ConfigureAwait(false);
                return;
            }
        }
    }

    private static TimeSpan NormalizeRevalidationInterval(TimeSpan? interval)
    {
        TimeSpan effective = interval ?? MaxRevalidationInterval;
        if (effective <= TimeSpan.Zero || effective > MaxRevalidationInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(interval),
                interval,
                $"Revalidation interval must be > 0 and <= {MaxRevalidationInterval.TotalSeconds} seconds.");
        }

        return effective;
    }

    private static List<X509Certificate2> FilterRootsByConfiguredFingerprints(
        IReadOnlyList<X509Certificate2> candidates,
        HashSet<string> configuredRootSet)
    {
        List<X509Certificate2> filtered = [];
        foreach (X509Certificate2 cert in candidates)
        {
            string fp = GetNormalizedSha256Fingerprint(cert);
            if (configuredRootSet.Contains(fp))
            {
                filtered.Add(cert);
            }
        }

        return filtered;
    }

    private static bool ValidateLeafFingerprint(
        string actualFingerprint,
        CertificateValidationRequest request,
        out string? error)
    {
        if (!string.IsNullOrWhiteSpace(request.ExpectedLeafFingerprintSha256))
        {
            string expected = request.ExpectedLeafFingerprintSha256.Trim().ToUpperInvariant();
            if (!string.Equals(actualFingerprint, expected, StringComparison.Ordinal))
            {
                error = "Peer certificate SHA-256 fingerprint does not match expected pinned fingerprint.";
                return false;
            }
        }

        if (request.AllowedLeafFingerprintsSha256 is not null)
        {
            bool matched = false;
            foreach (string candidate in request.AllowedLeafFingerprintsSha256)
            {
                if (!string.IsNullOrWhiteSpace(candidate) &&
                    string.Equals(actualFingerprint, candidate.Trim().ToUpperInvariant(), StringComparison.Ordinal))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                error = "Peer certificate SHA-256 fingerprint is not in the allowed fingerprint set.";
                return false;
            }
        }

        error = null;
        return true;
    }

    private static bool ValidateLeafConstraintsAndUsage(
        X509Certificate2 certificate,
        CertificateValidationRole role,
        DateTimeOffset now,
        out string? error)
    {
        if (!IsWithinValidityPeriod(certificate, now))
        {
            error = "Certificate is expired or not yet valid.";
            return false;
        }

        foreach (X509Extension ext in certificate.Extensions)
        {
            if (ext is X509BasicConstraintsExtension basic && basic.CertificateAuthority)
            {
                error = "CA certificate cannot be used as a tunnel leaf certificate.";
                return false;
            }

            if (ext is X509KeyUsageExtension keyUsage &&
                (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                error = "Leaf certificate key usage must permit digital signatures.";
                return false;
            }
        }

        string requiredEku = role == CertificateValidationRole.Server ? ServerAuthEkuOid : ClientAuthEkuOid;
        bool hasRequiredEku = false;
        foreach (X509Extension ext in certificate.Extensions)
        {
            if (ext is X509EnhancedKeyUsageExtension ekuExt)
            {
                foreach (Oid oid in ekuExt.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, requiredEku, StringComparison.Ordinal))
                    {
                        hasRequiredEku = true;
                        break;
                    }
                }
            }
        }

        if (!hasRequiredEku)
        {
            error = $"Certificate lacks required EKU '{requiredEku}' for role '{role}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool IsWithinValidityPeriod(X509Certificate2 certificate, DateTimeOffset now)
    {
        var notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        return now >= notBefore && now <= notAfter;
    }

    private static bool MatchesServerSan(X509Certificate2 certificate, string expectedServerName)
    {
        X509SubjectAlternativeNameExtension? sanExt = certificate.Extensions
            .OfType<X509SubjectAlternativeNameExtension>()
            .FirstOrDefault();

        if (sanExt is null)
        {
            return false;
        }

        if (IPAddress.TryParse(expectedServerName, out IPAddress? expectedIp))
        {
            IPAddress normalizedExpected = expectedIp.IsIPv4MappedToIPv6
                ? expectedIp.MapToIPv4()
                : expectedIp;

            foreach (IPAddress sanIp in sanExt.EnumerateIPAddresses())
            {
                IPAddress normalizedSan = sanIp.IsIPv4MappedToIPv6 ? sanIp.MapToIPv4() : sanIp;
                if (normalizedExpected.Equals(normalizedSan))
                {
                    return true;
                }
            }

            return false;
        }

        string normalizedHost = CanonicalizeDnsName(expectedServerName);
        if (string.IsNullOrEmpty(normalizedHost))
        {
            return false;
        }

        foreach (string sanDns in sanExt.EnumerateDnsNames())
        {
            string normalizedSan = CanonicalizeDnsName(sanDns);
            if (string.IsNullOrEmpty(normalizedSan))
            {
                continue;
            }

            if (string.Equals(normalizedHost, normalizedSan, StringComparison.Ordinal))
            {
                return true;
            }

            if (MatchesSingleLabelWildcard(normalizedHost, normalizedSan))
            {
                return true;
            }
        }

        return false;
    }

    private static string CanonicalizeDnsName(string host)
    {
        string trimmed = host.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        if (trimmed.StartsWith("*.", StringComparison.Ordinal))
        {
            string rest = trimmed[2..];
            try
            {
                var idn = new IdnMapping();
                return "*." + idn.GetAscii(rest).ToLowerInvariant();
            }
            catch (ArgumentException)
            {
                return string.Empty;
            }
        }

        try
        {
            var idn = new IdnMapping();
            return idn.GetAscii(trimmed).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return string.Empty;
        }
    }

    private static bool MatchesSingleLabelWildcard(string host, string sanPattern)
    {
        if (!sanPattern.StartsWith("*.", StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> suffix = sanPattern.AsSpan(1); // ".example.com"
        if (suffix.Length < 4)
        {
            return false;
        }

        ReadOnlySpan<char> domain = suffix[1..]; // "example.com"
        int dotIndex = domain.IndexOf('.');
        if (dotIndex <= 0 || dotIndex == domain.Length - 1)
        {
            return false;
        }

        if (!host.AsSpan().EndsWith(suffix, StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> prefix = host.AsSpan(0, host.Length - suffix.Length);
        return prefix.Length > 0 && !prefix.Contains('.');
    }
}
