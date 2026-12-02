namespace SqlTunnel.Core.Security;

using System.Diagnostics;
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

    public static WindowsTrustedRootProvider LocalMachineOnly { get; } = new(includeCurrentUserStore: false);

    private readonly bool? _includeCurrentUserStoreOverride;
    private readonly Func<bool> _isWindowsService;
    private readonly Func<StoreName, StoreLocation, X509Certificate2Collection> _storeCertificateReader;

    public WindowsTrustedRootProvider(
        bool? includeCurrentUserStore = null,
        Func<bool>? isWindowsService = null,
        Func<StoreName, StoreLocation, X509Certificate2Collection>? storeCertificateReader = null)
    {
        _includeCurrentUserStoreOverride = includeCurrentUserStore;
        _isWindowsService = isWindowsService ?? IsRunningAsWindowsService;
        _storeCertificateReader = storeCertificateReader ?? ReadStoreCertificates;
    }

    public bool IncludeCurrentUserStore => _includeCurrentUserStoreOverride ?? !_isWindowsService();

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

        if (wanted.Count == 0)
        {
            return [];
        }

        var matched = new Dictionary<string, X509Certificate2>(StringComparer.Ordinal);
        SearchStore(StoreName.Root, StoreLocation.LocalMachine, wanted, matched);

        if (IncludeCurrentUserStore)
        {
            SearchStore(StoreName.Root, StoreLocation.CurrentUser, wanted, matched);
        }

        return matched.Values.ToArray();
    }

    internal static bool IsRunningAsWindowsService()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        if (Environment.UserInteractive)
        {
            return false;
        }

        try
        {
            using var current = Process.GetCurrentProcess();
            return current.SessionId == 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or PlatformNotSupportedException)
        {
            return !Environment.UserInteractive;
        }
    }

    private static X509Certificate2Collection ReadStoreCertificates(StoreName storeName, StoreLocation storeLocation)
    {
        using var store = new X509Store(storeName, storeLocation);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return store.Certificates;
    }

    private void SearchStore(
        StoreName storeName,
        StoreLocation storeLocation,
        HashSet<string> wanted,
        Dictionary<string, X509Certificate2> matched)
    {
        if (matched.Count == wanted.Count)
        {
            return;
        }

        X509Certificate2Collection? certificates = null;
        try
        {
            certificates = _storeCertificateReader(storeName, storeLocation);

            foreach (X509Certificate2 cert in certificates)
            {
                if (matched.Count < wanted.Count)
                {
                    string fingerprint = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
                    if (wanted.Contains(fingerprint) && !matched.ContainsKey(fingerprint))
                    {
                        matched[fingerprint] = X509CertificateLoader.LoadCertificate(cert.RawData);
                    }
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
        finally
        {
            if (certificates is not null)
            {
                foreach (X509Certificate2 cert in certificates)
                {
                    cert.Dispose();
                }
            }
        }
    }
}
