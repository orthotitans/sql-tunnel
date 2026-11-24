namespace SqlTunnel.Security.Tests.Identity;

using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Security;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class WindowsCertificateInventoryTests : IDisposable
{
    private readonly FakePkiFixture _pki = new();

    public void Dispose() => _pki.Dispose();

    [Fact]
    public async Task ListCertificates_RespectsOperatorVsAdminFiltering_AndExtractsEkuSan()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var storeReader = new FakeCertificateStoreReader(
            machineCerts: [_pki.GatewayServerCert, _pki.RootCa],
            userCerts: [_pki.ClientAuthCert, _pki.ExpiredClientCert, _pki.WrongEkuCert]);

        var configured = new HashSet<(CertificateStoreLocation, string)>
        {
            (CertificateStoreLocation.LocalMachine, _pki.GatewayServerFingerprintSha256)
        };

        var inventory = new WindowsCertificateInventory(
            storeReader,
            clock,
            () => configured);

        // Operator view: configured only.
        PagedResult<CertificateMetadata> operatorPage = await inventory.ListCertificatesAsync(
            includeEligibleLocal: false,
            limit: 50);

        CertificateMetadata serverMeta = Assert.Single(operatorPage.Items);
        Assert.Equal(_pki.GatewayServerFingerprintSha256, serverMeta.FingerprintSha256);
        Assert.Equal(CertificateStoreLocation.LocalMachine, serverMeta.Store);
        Assert.True(serverMeta.Configured);
        Assert.True(serverMeta.HasAccessibleKey);
        Assert.True(serverMeta.Eligible);
        Assert.Contains(TunnelCertificateValidator.ServerAuthEkuOid, serverMeta.Eku!);
        Assert.Contains("gateway.internal.example", serverMeta.San!);
        Assert.Contains("127.0.0.1", serverMeta.San!);

        // Admin view: configured + eligible local (excludes CA, expired, wrong-EKU).
        PagedResult<CertificateMetadata> adminPage = await inventory.ListCertificatesAsync(
            includeEligibleLocal: true,
            limit: 50);

        Assert.Equal(2, adminPage.Items.Count);
        Assert.Contains(adminPage.Items, c => c.FingerprintSha256 == _pki.GatewayServerFingerprintSha256);
        Assert.Contains(adminPage.Items, c => c.FingerprintSha256 == _pki.ClientAuthFingerprintSha256);
    }

    [Fact]
    public async Task ListCertificates_GracefullyHandlesNonAdminMachineStoreAccessDenied()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var storeReader = new FakeCertificateStoreReader(
            machineCerts: [],
            userCerts: [_pki.ClientAuthCert],
            machineStoreAccessDenied: true);

        var inventory = new WindowsCertificateInventory(storeReader, clock);

        PagedResult<CertificateMetadata> result = await inventory.ListCertificatesAsync(includeEligibleLocal: true);

        CertificateMetadata item = Assert.Single(result.Items);
        Assert.Equal(CertificateStoreLocation.CurrentUser, item.Store);
        Assert.Equal(_pki.ClientAuthFingerprintSha256, item.FingerprintSha256);
    }

    [Fact]
    public async Task ListCertificates_PaginatesDeterministically_AndFindsByFingerprint()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var storeReader = new FakeCertificateStoreReader(
            machineCerts: [_pki.GatewayServerCert],
            userCerts: [_pki.ClientAuthCert]);

        var configured = new HashSet<(CertificateStoreLocation, string)>
        {
            (CertificateStoreLocation.LocalMachine, _pki.GatewayServerFingerprintSha256),
            (CertificateStoreLocation.CurrentUser, _pki.ClientAuthFingerprintSha256)
        };

        var inventory = new WindowsCertificateInventory(storeReader, clock, () => configured);

        PagedResult<CertificateMetadata> page1 = await inventory.ListCertificatesAsync(true, limit: 1);
        Assert.Single(page1.Items);
        Assert.NotNull(page1.NextCursor);

        PagedResult<CertificateMetadata> page2 = await inventory.ListCertificatesAsync(true, limit: 1, cursor: page1.NextCursor);
        Assert.Single(page2.Items);
        Assert.Null(page2.NextCursor);
        Assert.NotEqual(page1.Items[0].FingerprintSha256, page2.Items[0].FingerprintSha256);

        CertificateMetadata? found = await inventory.FindByFingerprintAsync(
            CertificateStoreLocation.CurrentUser,
            _pki.ClientAuthFingerprintSha256.ToLowerInvariant());

        Assert.NotNull(found);
        Assert.Equal(_pki.ClientAuthFingerprintSha256, found.FingerprintSha256);
        Assert.True(found.Configured);

        using X509Certificate2? loaded = inventory.TryLoadCertificate(
            CertificateStoreLocation.LocalMachine,
            _pki.GatewayServerFingerprintSha256);
        Assert.NotNull(loaded);
        Assert.True(loaded.HasPrivateKey);
    }

    [Fact]
    public async Task InaccessiblePrivateKey_MarksNotEligible()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var storeReader = new FakeCertificateStoreReader(
            machineCerts: [],
            userCerts: [_pki.ClientAuthCert],
            inaccessibleFingerprints: new HashSet<string>(StringComparer.Ordinal) { _pki.ClientAuthFingerprintSha256 });

        var inventory = new WindowsCertificateInventory(storeReader, clock);
        CertificateMetadata? meta = await inventory.FindByFingerprintAsync(
            CertificateStoreLocation.CurrentUser,
            _pki.ClientAuthFingerprintSha256);

        Assert.NotNull(meta);
        Assert.False(meta.HasAccessibleKey);
        Assert.False(meta.Eligible);
    }

    [Fact]
    public void ExpiryWarningLevels_AndDeduplicatedTracker_CoverAllThresholds()
    {
        DateTimeOffset now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

        Assert.Equal(CertificateExpiryLevel.Ok, WindowsCertificateInventory.GetExpiryLevel(now.AddDays(31), now));
        Assert.Null(WindowsCertificateInventory.GetExpiryThresholdDays(now.AddDays(31), now));

        Assert.Equal(CertificateExpiryLevel.Warning, WindowsCertificateInventory.GetExpiryLevel(now.AddDays(30), now));
        Assert.Equal(30, WindowsCertificateInventory.GetExpiryThresholdDays(now.AddDays(30), now));

        Assert.Equal(CertificateExpiryLevel.Warning, WindowsCertificateInventory.GetExpiryLevel(now.AddDays(14), now));
        Assert.Equal(14, WindowsCertificateInventory.GetExpiryThresholdDays(now.AddDays(14), now));

        Assert.Equal(CertificateExpiryLevel.Critical, WindowsCertificateInventory.GetExpiryLevel(now.AddDays(7), now));
        Assert.Equal(7, WindowsCertificateInventory.GetExpiryThresholdDays(now.AddDays(7), now));

        Assert.Equal(CertificateExpiryLevel.Expired, WindowsCertificateInventory.GetExpiryLevel(now.AddSeconds(-1), now));
        Assert.Equal(0, WindowsCertificateInventory.GetExpiryThresholdDays(now.AddSeconds(-1), now));

        var tracker = new CertificateExpiryTracker();
        var certMeta = new CertificateMetadata(
            _pki.ClientAuthFingerprintSha256,
            CertificateStoreLocation.CurrentUser,
            _pki.ClientAuthCert.Subject,
            now.AddDays(-351),
            now.AddDays(14),
            HasAccessibleKey: true,
            Eligible: true);

        Assert.True(tracker.TryGetPendingAlert(certMeta, now, out int threshold14, out CertificateExpiryLevel level14));
        Assert.Equal(14, threshold14);
        Assert.Equal(CertificateExpiryLevel.Warning, level14);

        // Duplicate check at same 14-day threshold does not re-emit.
        Assert.False(tracker.TryGetPendingAlert(certMeta, now.AddHours(1), out _, out _));

        // Crossing into 7-day critical threshold emits once.
        Assert.True(tracker.TryGetPendingAlert(certMeta, now.AddDays(7), out int threshold7, out CertificateExpiryLevel level7));
        Assert.Equal(7, threshold7);
        Assert.Equal(CertificateExpiryLevel.Critical, level7);
    }

    private sealed class FakeCertificateStoreReader(
        IReadOnlyList<X509Certificate2> machineCerts,
        IReadOnlyList<X509Certificate2> userCerts,
        bool machineStoreAccessDenied = false,
        HashSet<string>? inaccessibleFingerprints = null) : ICertificateStoreReader
    {
        public IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation)
        {
            if (storeLocation == CertificateStoreLocation.LocalMachine)
            {
                if (machineStoreAccessDenied)
                {
                    // Simulate WindowsCertificateStoreReader catching access denied gracefully.
                    return [];
                }

                return machineCerts.Select(static c => X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable)).ToList();
            }

            return userCerts.Select(static c => X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable)).ToList();
        }

        public X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256)
        {
            IReadOnlyList<X509Certificate2> list = ReadMyStore(storeLocation);
            X509Certificate2? match = null;
            foreach (X509Certificate2 cert in list)
            {
                if (match is null && string.Equals(
                    TunnelCertificateValidator.GetNormalizedSha256Fingerprint(cert),
                    normalizedFingerprintSha256,
                    StringComparison.Ordinal))
                {
                    match = cert;
                }
                else
                {
                    cert.Dispose();
                }
            }

            return match;
        }

        public bool HasAccessiblePrivateKey(X509Certificate2 certificate)
        {
            string fp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(certificate);
            if (inaccessibleFingerprints is not null && inaccessibleFingerprints.Contains(fp))
            {
                return false;
            }

            return WindowsCertificateStoreReader.Instance.HasAccessiblePrivateKey(certificate);
        }
    }
}
