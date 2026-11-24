namespace SqlTunnel.Core.Security;

using System.Collections.Concurrent;
using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public interface ICertificateStoreReader
{
    IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation);

    X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256);

    bool HasAccessiblePrivateKey(X509Certificate2 certificate);
}

public sealed class WindowsCertificateStoreReader : ICertificateStoreReader
{
    public static WindowsCertificateStoreReader Instance { get; } = new();

    public IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation)
    {
        StoreLocation osLocation = ToStoreLocation(storeLocation);
        try
        {
            using var store = new X509Store(StoreName.My, osLocation);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            List<X509Certificate2> results = new(store.Certificates.Count);
            foreach (X509Certificate2 cert in store.Certificates)
            {
                results.Add(cert);
            }

            return results;
        }
        catch (CryptographicException)
        {
            return [];
        }
        catch (SecurityException)
        {
            return [];
        }
        catch (UnauthorizedAccessException)
        {
            return [];
        }
    }

    public X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256)
    {
        StoreLocation osLocation = ToStoreLocation(storeLocation);
        try
        {
            using var store = new X509Store(StoreName.My, osLocation);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            X509Certificate2? matched = null;
            foreach (X509Certificate2 cert in store.Certificates)
            {
                string fp = cert.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant();
                if (matched is null && string.Equals(fp, normalizedFingerprintSha256, StringComparison.Ordinal))
                {
                    matched = cert;
                }
                else
                {
                    cert.Dispose();
                }
            }

            return matched;
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (SecurityException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    public bool HasAccessiblePrivateKey(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        if (!certificate.HasPrivateKey)
        {
            return false;
        }

        try
        {
            using RSA? rsa = certificate.GetRSAPrivateKey();
            if (rsa is not null)
            {
                return true;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }

        try
        {
            using ECDsa? ecdsa = certificate.GetECDsaPrivateKey();
            if (ecdsa is not null)
            {
                return true;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }

        try
        {
            using DSA? dsa = certificate.GetDSAPrivateKey();
            return dsa is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static StoreLocation ToStoreLocation(CertificateStoreLocation location) =>
        location switch
        {
            CertificateStoreLocation.LocalMachine => StoreLocation.LocalMachine,
            CertificateStoreLocation.CurrentUser => StoreLocation.CurrentUser,
            _ => throw new ArgumentOutOfRangeException(nameof(location), location, "Unsupported certificate store location.")
        };
}

public sealed class WindowsCertificateInventory : ICertificateInventory
{
    public const int DefaultPageLimit = 50;
    public const int MaxPageLimit = 200;

    private readonly ICertificateStoreReader _storeReader;
    private readonly IClock _clock;
    private readonly Func<IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)>> _configuredCertsProvider;
    private readonly string? _requiredEkuOid;

    public WindowsCertificateInventory(
        ICertificateStoreReader? storeReader = null,
        IClock? clock = null,
        Func<IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)>>? configuredCertsProvider = null,
        string? requiredEkuOid = null)
    {
        _storeReader = storeReader ?? WindowsCertificateStoreReader.Instance;
        _clock = clock ?? SystemClock.Instance;
        _configuredCertsProvider = configuredCertsProvider ?? (() => EmptyConfiguredSet);
        _requiredEkuOid = requiredEkuOid;
    }

    private static readonly IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)> EmptyConfiguredSet =
        new HashSet<(CertificateStoreLocation, string)>();

    public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(
        bool includeEligibleLocal,
        int limit = DefaultPageLimit,
        string? cursor = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        int boundedLimit = Math.Clamp(limit, 1, MaxPageLimit);
        int offset = ParseCursor(cursor);

        IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)> configuredRefs = _configuredCertsProvider();
        DateTimeOffset now = _clock.UtcNow;

        List<CertificateMetadata> collected = [];

        foreach (CertificateStoreLocation storeLocation in new[] { CertificateStoreLocation.LocalMachine, CertificateStoreLocation.CurrentUser })
        {
            cancellationToken.ThrowIfCancellationRequested();
            IReadOnlyList<X509Certificate2> certs = _storeReader.ReadMyStore(storeLocation);
            foreach (X509Certificate2 cert in certs)
            {
                try
                {
                    CertificateMetadata metadata = BuildMetadata(cert, storeLocation, configuredRefs, now);
                    if (includeEligibleLocal ? (metadata.Configured == true || metadata.Eligible) : metadata.Configured == true)
                    {
                        collected.Add(metadata);
                    }
                }
                finally
                {
                    cert.Dispose();
                }
            }
        }

        List<CertificateMetadata> ordered = collected
            .OrderByDescending(static c => c.Configured == true)
            .ThenBy(static c => c.Store)
            .ThenBy(static c => c.FingerprintSha256, StringComparer.Ordinal)
            .ToList();

        List<CertificateMetadata> pageItems = ordered
            .Skip(offset)
            .Take(boundedLimit)
            .ToList();

        string? nextCursor = offset + pageItems.Count < ordered.Count
            ? (offset + pageItems.Count).ToString(CultureInfo.InvariantCulture)
            : null;

        return Task.FromResult(new PagedResult<CertificateMetadata>(pageItems, nextCursor));
    }

    public Task<CertificateMetadata?> FindByFingerprintAsync(
        CertificateStoreLocation store,
        string fingerprintSha256,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!TryNormalizeSha256(fingerprintSha256, out string normalized))
        {
            return Task.FromResult<CertificateMetadata?>(null);
        }

        X509Certificate2? cert = _storeReader.FindBySha256Fingerprint(store, normalized);
        if (cert is null)
        {
            return Task.FromResult<CertificateMetadata?>(null);
        }

        using (cert)
        {
            IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)> configuredRefs = _configuredCertsProvider();
            CertificateMetadata metadata = BuildMetadata(cert, store, configuredRefs, _clock.UtcNow);
            return Task.FromResult<CertificateMetadata?>(metadata);
        }
    }

    public X509Certificate2? TryLoadCertificate(CertificateStoreLocation store, string fingerprintSha256)
    {
        if (!TryNormalizeSha256(fingerprintSha256, out string normalized))
        {
            return null;
        }

        return _storeReader.FindBySha256Fingerprint(store, normalized);
    }

    public static CertificateExpiryLevel GetExpiryLevel(DateTimeOffset notAfterUtc, DateTimeOffset observedAtUtc)
    {
        TimeSpan remaining = notAfterUtc.ToUniversalTime() - observedAtUtc.ToUniversalTime();
        if (remaining <= TimeSpan.Zero)
        {
            return CertificateExpiryLevel.Expired;
        }

        if (remaining <= TimeSpan.FromDays(7))
        {
            return CertificateExpiryLevel.Critical;
        }

        if (remaining <= TimeSpan.FromDays(30))
        {
            return CertificateExpiryLevel.Warning;
        }

        return CertificateExpiryLevel.Ok;
    }

    public static int? GetExpiryThresholdDays(DateTimeOffset notAfterUtc, DateTimeOffset observedAtUtc)
    {
        TimeSpan remaining = notAfterUtc.ToUniversalTime() - observedAtUtc.ToUniversalTime();
        if (remaining <= TimeSpan.Zero)
        {
            return 0;
        }

        if (remaining <= TimeSpan.FromDays(7))
        {
            return 7;
        }

        if (remaining <= TimeSpan.FromDays(14))
        {
            return 14;
        }

        if (remaining <= TimeSpan.FromDays(30))
        {
            return 30;
        }

        return null;
    }

    public static bool TryNormalizeSha256(string? fingerprintSha256, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(fingerprintSha256))
        {
            return false;
        }

        string trimmed = fingerprintSha256.Trim();
        if (trimmed.Length != 64)
        {
            return false;
        }

        foreach (char c in trimmed)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }

        normalized = trimmed.ToUpperInvariant();
        return true;
    }

    private CertificateMetadata BuildMetadata(
        X509Certificate2 cert,
        CertificateStoreLocation storeLocation,
        IReadOnlySet<(CertificateStoreLocation Store, string FingerprintSha256)> configuredRefs,
        DateTimeOffset now)
    {
        string fingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(cert);
        var notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        bool hasAccessibleKey = _storeReader.HasAccessiblePrivateKey(cert);

        List<string> ekuList = [];
        List<string> sanList = [];
        bool isCa = false;

        foreach (X509Extension ext in cert.Extensions)
        {
            switch (ext)
            {
                case X509BasicConstraintsExtension basic when basic.CertificateAuthority:
                    isCa = true;
                    break;

                case X509EnhancedKeyUsageExtension ekuExt:
                    foreach (Oid oid in ekuExt.EnhancedKeyUsages)
                    {
                        if (!string.IsNullOrWhiteSpace(oid.Value))
                        {
                            ekuList.Add(oid.Value);
                        }
                    }

                    break;

                case X509SubjectAlternativeNameExtension sanExt:
                    foreach (string dns in sanExt.EnumerateDnsNames())
                    {
                        if (!string.IsNullOrWhiteSpace(dns))
                        {
                            sanList.Add(dns);
                        }
                    }

                    foreach (System.Net.IPAddress ip in sanExt.EnumerateIPAddresses())
                    {
                        sanList.Add(ip.ToString());
                    }

                    break;
            }
        }

        bool hasTunnelEku = _requiredEkuOid is not null
            ? ekuList.Contains(_requiredEkuOid, StringComparer.Ordinal)
            : ekuList.Contains(TunnelCertificateValidator.ServerAuthEkuOid, StringComparer.Ordinal) ||
              ekuList.Contains(TunnelCertificateValidator.ClientAuthEkuOid, StringComparer.Ordinal);

        bool eligible = !isCa &&
                        hasAccessibleKey &&
                        hasTunnelEku &&
                        now >= notBefore &&
                        now <= notAfter;

        bool configured = configuredRefs.Contains((storeLocation, fingerprint));

        return new CertificateMetadata(
            FingerprintSha256: fingerprint,
            Store: storeLocation,
            Subject: cert.Subject ?? string.Empty,
            NotBefore: notBefore,
            NotAfter: notAfter,
            HasAccessibleKey: hasAccessibleKey,
            Eligible: eligible,
            Eku: ekuList,
            San: sanList,
            Configured: configured);
    }

    private static int ParseCursor(string? cursor)
    {
        if (string.IsNullOrWhiteSpace(cursor))
        {
            return 0;
        }

        if (!int.TryParse(cursor, NumberStyles.None, CultureInfo.InvariantCulture, out int offset) || offset < 0)
        {
            throw new ArgumentException("Invalid certificate pagination cursor.", nameof(cursor));
        }

        return offset;
    }
}

public sealed class CertificateExpiryTracker
{
    private readonly ConcurrentDictionary<(string FingerprintSha256, int ThresholdDays), byte> _emitted = new();

    public bool TryGetPendingAlert(
        CertificateMetadata certificate,
        DateTimeOffset observedAtUtc,
        out int thresholdDays,
        out CertificateExpiryLevel level)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        level = WindowsCertificateInventory.GetExpiryLevel(certificate.NotAfter, observedAtUtc);
        int? threshold = WindowsCertificateInventory.GetExpiryThresholdDays(certificate.NotAfter, observedAtUtc);
        if (threshold is null)
        {
            thresholdDays = 0;
            return false;
        }

        thresholdDays = threshold.Value;
        return _emitted.TryAdd((certificate.FingerprintSha256, thresholdDays), 0);
    }

    public void ClearForFingerprint(string fingerprintSha256)
    {
        if (string.IsNullOrWhiteSpace(fingerprintSha256))
        {
            return;
        }

        string normalized = fingerprintSha256.Trim().ToUpperInvariant();
        foreach (var key in _emitted.Keys)
        {
            if (string.Equals(key.FingerprintSha256, normalized, StringComparison.Ordinal))
            {
                _emitted.TryRemove(key, out _);
            }
        }
    }
}
