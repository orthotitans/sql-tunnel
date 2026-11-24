namespace SqlTunnel.Core.Security;

using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Configuration.Models;

public sealed class SystemOnlineRevocationChecker : ICertificateRevocationChecker
{
    public static SystemOnlineRevocationChecker Instance { get; } = new();

    public RevocationCheckResult CheckRevocation(
        X509Certificate2 leafCertificate,
        IReadOnlyList<X509Certificate2> chainCertificates,
        TrustConfig trustConfig)
    {
        return new RevocationCheckResult(
            RevocationCheckOutcome.UnknownOrUnreachable,
            "Online revocation status could not be confirmed by the operating system chain.");
    }
}

public sealed class WindowsTrustedRootProvider : ITrustedRootProvider
{
    public static WindowsTrustedRootProvider Instance { get; } = new();

    public IReadOnlyList<X509Certificate2> ResolveTrustedRoots(IReadOnlyList<string> trustedRootFingerprintsSha256)
    {
        ArgumentNullException.ThrowIfNull(trustedRootFingerprintsSha256);

        if (trustedRootFingerprintsSha256.Count == 0)
        {
            return [];
        }

        var wanted = new HashSet<string>(StringComparer.Ordinal);
        foreach (string fp in trustedRootFingerprintsSha256)
        {
            if (!string.IsNullOrWhiteSpace(fp))
            {
                wanted.Add(fp.Trim().ToUpperInvariant());
            }
        }

        var matched = new Dictionary<string, X509Certificate2>(StringComparer.Ordinal);
        SearchStore(StoreName.Root, StoreLocation.LocalMachine, wanted, matched);
        SearchStore(StoreName.Root, StoreLocation.CurrentUser, wanted, matched);

        return matched.Values.ToArray();
    }

    private static void SearchStore(
        StoreName storeName,
        StoreLocation storeLocation,
        HashSet<string> wanted,
        Dictionary<string, X509Certificate2> matched)
    {
        if (matched.Count == wanted.Count)
        {
            return;
        }

        try
        {
            using var store = new X509Store(storeName, storeLocation);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            foreach (X509Certificate2 cert in store.Certificates)
            {
                string fingerprint = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
                if (wanted.Contains(fingerprint) && !matched.ContainsKey(fingerprint))
                {
                    matched[fingerprint] = X509CertificateLoader.LoadCertificate(cert.RawData);
                }
            }
        }
        catch (CryptographicException)
        {
            // Store unavailable or access denied; caller fails closed if required roots are missing.
        }
        catch (SecurityException)
        {
            // Store access denied; caller fails closed if required roots are missing.
        }
        catch (UnauthorizedAccessException)
        {
            // Store access denied; caller fails closed if required roots are missing.
        }
    }
}
