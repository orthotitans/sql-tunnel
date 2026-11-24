namespace SqlTunnel.Transport.Tls;

using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;

public static class StrictCertificateValidator
{
    public const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthEkuOid = "1.3.6.1.5.5.7.3.2";

    public static PeerCertificateValidationCallback Create(
        IReadOnlyList<X509Certificate2>? additionalTrustRoots = null,
        Func<X509Certificate2, bool>? customRevocationCheck = null,
        IClock? clock = null)
    {
        return (certificate, _, _, context) =>
            Validate(certificate, context, additionalTrustRoots, customRevocationCheck, clock);
    }

    public static bool Validate(
        X509Certificate2? certificate,
        PeerCertificateValidationContext context,
        IReadOnlyList<X509Certificate2>? additionalTrustRoots = null,
        Func<X509Certificate2, bool>? customRevocationCheck = null,
        IClock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (certificate is null)
        {
            return false;
        }

        DateTimeOffset now = clock?.UtcNow ?? DateTimeOffset.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
        {
            return false;
        }

        string requiredEkuOid = context.IsServerSide ? ClientAuthEkuOid : ServerAuthEkuOid;
        if (!HasEnhancedKeyUsage(certificate, requiredEkuOid))
        {
            return false;
        }

        if (!context.IsServerSide)
        {
            if (string.IsNullOrWhiteSpace(context.ExpectedServerName) ||
                !certificate.MatchesHostname(context.ExpectedServerName, allowWildcards: false, allowCommonName: false))
            {
                return false;
            }
        }

        using var chain = new X509Chain();
        if (additionalTrustRoots is { Count: > 0 })
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (X509Certificate2 root in additionalTrustRoots)
            {
                chain.ChainPolicy.CustomTrustStore.Add(root);
            }
        }
        else
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.System;
        }

        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.RevocationMode = customRevocationCheck is not null
            ? X509RevocationMode.NoCheck
            : X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;

        if (!chain.Build(certificate))
        {
            return false;
        }

        if (chain.ChainElements.Count == 0)
        {
            return false;
        }

        if (context.Trust.TrustedRootFingerprints.Count > 0)
        {
            X509Certificate2 rootCert = chain.ChainElements[^1].Certificate;
            string rootFingerprint = GetSha256Fingerprint(rootCert);
            bool rootMatched = false;
            foreach (string trusted in context.Trust.TrustedRootFingerprints)
            {
                if (string.Equals(trusted, rootFingerprint, StringComparison.OrdinalIgnoreCase))
                {
                    rootMatched = true;
                    break;
                }
            }

            if (!rootMatched)
            {
                return false;
            }
        }

        if (customRevocationCheck is not null && !customRevocationCheck(certificate))
        {
            return false;
        }

        return true;
    }

    public static string GetSha256Fingerprint(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
    }

    private static bool HasEnhancedKeyUsage(X509Certificate2 certificate, string requiredOid)
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension eku)
            {
                foreach (Oid oid in eku.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, requiredOid, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }

                return false;
            }
        }

        return false;
    }
}
