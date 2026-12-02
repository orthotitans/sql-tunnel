namespace SqlTunnel.TestFixtures;

using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Security;

public sealed class FakePkiFixture : IDisposable
{
    public static readonly Oid ServerAuthOid = new("1.3.6.1.5.5.7.3.1");
    public static readonly Oid ClientAuthOid = new("1.3.6.1.5.5.7.3.2");
    public static readonly Oid CodeSigningOid = new("1.3.6.1.5.5.7.3.3");

    public X509Certificate2 RootCa { get; }
    public X509Certificate2 UntrustedRootCa { get; }
    public X509Certificate2 GatewayServerCert { get; }
    public X509Certificate2 ClientAuthCert { get; }
    public X509Certificate2 ExpiredClientCert { get; }
    public X509Certificate2 WrongEkuCert { get; }
    public X509Certificate2 UntrustedClientCert { get; }
    public X509Certificate2 RevokedClientCert { get; }
    public byte[] CrlDer { get; }

    public string RootCaFingerprintSha256 => GetSha256Fingerprint(RootCa);
    public string GatewayServerFingerprintSha256 => GetSha256Fingerprint(GatewayServerCert);
    public string ClientAuthFingerprintSha256 => GetSha256Fingerprint(ClientAuthCert);
    public string RevokedClientFingerprintSha256 => GetSha256Fingerprint(RevokedClientCert);

    public FakePkiFixture()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        RootCa = CreateCa("CN=SqlTunnel Test Root CA", now.AddYears(-5), now.AddYears(5));
        UntrustedRootCa = CreateCa("CN=SqlTunnel Untrusted Root CA", now.AddYears(-5), now.AddYears(5));

        GatewayServerCert = CreateLeaf(
            "CN=gateway.internal.example",
            RootCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ServerAuthOid],
            dnsNames: ["gateway.internal.example", "localhost"],
            ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]);

        ClientAuthCert = CreateLeaf(
            "CN=workstation-01.internal.example",
            RootCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ClientAuthOid],
            dnsNames: ["workstation-01.internal.example"],
            ipAddresses: []);

        ExpiredClientCert = CreateLeaf(
            "CN=expired-client.internal.example",
            RootCa,
            now.AddYears(-2),
            now.AddDays(-1),
            [ClientAuthOid],
            dnsNames: ["expired-client.internal.example"],
            ipAddresses: []);

        WrongEkuCert = CreateLeaf(
            "CN=wrong-eku.internal.example",
            RootCa,
            now.AddDays(-1),
            now.AddYears(1),
            [CodeSigningOid],
            dnsNames: ["wrong-eku.internal.example"],
            ipAddresses: []);

        UntrustedClientCert = CreateLeaf(
            "CN=untrusted-client.internal.example",
            UntrustedRootCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ClientAuthOid],
            dnsNames: ["untrusted-client.internal.example"],
            ipAddresses: []);

        RevokedClientCert = CreateLeaf(
            "CN=revoked-client.internal.example",
            RootCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ClientAuthOid],
            dnsNames: ["revoked-client.internal.example"],
            ipAddresses: []);

        CrlDer = BuildCrl(RootCa, [RevokedClientCert], now.AddMinutes(-5), now.AddDays(30));
    }

    public static string GetSha256Fingerprint(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
    }

    public bool IsRevokedInTestCrl(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return string.Equals(
            certificate.SerialNumber,
            RevokedClientCert.SerialNumber,
            StringComparison.OrdinalIgnoreCase);
    }

    public X509Chain CreateCustomTrustChain(bool checkRevocation = false)
    {
        var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(RootCa);
        chain.ChainPolicy.RevocationMode = checkRevocation
            ? X509RevocationMode.Online
            : X509RevocationMode.NoCheck;
        return chain;
    }

    public TunnelCertificateValidator CreateCertificateValidator(
        IClock? clock = null,
        IReadOnlyList<byte[]>? additionalCrls = null)
    {
        IClock effectiveClock = clock ?? new FakeClock(DateTimeOffset.UtcNow);
        byte[][] crls = additionalCrls is { Count: > 0 }
            ? [CrlDer, .. additionalCrls]
            : [CrlDer];
        var revocationChecker = new CrlCertificateRevocationChecker(() => crls, effectiveClock);
        return new TunnelCertificateValidator(effectiveClock, revocationChecker: revocationChecker);
    }

    public IntermediateChainBundle CreateIntermediateChain(bool useUntrustedRoot = false)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        X509Certificate2 anchor = useUntrustedRoot ? UntrustedRootCa : RootCa;
        string prefix = useUntrustedRoot ? "untrusted-chained" : "chained";

        X509Certificate2 intermediateCa = CreateSignedIntermediateCa(
            $"CN=SqlTunnel {prefix} Intermediate CA {Guid.NewGuid():N}",
            anchor,
            now.AddDays(-2),
            now.AddYears(3));

        X509Certificate2 serverCert = CreateLeaf(
            "CN=gateway.internal.example",
            intermediateCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ServerAuthOid],
            dnsNames: ["gateway.internal.example", "localhost"],
            ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]);

        X509Certificate2 clientCert = CreateLeaf(
            $"CN={prefix}-client.internal.example",
            intermediateCa,
            now.AddDays(-1),
            now.AddYears(1),
            [ClientAuthOid],
            dnsNames: [$"{prefix}-client.internal.example"],
            ipAddresses: []);

        byte[] intermediateCrlDer = BuildCrl(intermediateCa, [], now.AddMinutes(-5), now.AddDays(30));
        return new IntermediateChainBundle(intermediateCa, serverCert, clientCert, intermediateCrlDer);
    }

    private static X509Certificate2 CreateSignedIntermediateCa(
        string subjectName,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
        {
            serial[0] = 1;
        }

        using X509Certificate2 signed = request.Create(issuer, notBefore, notAfter, serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            password: null,
            X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateCa(string subjectName, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        using X509Certificate2 ephemeral = request.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(
            ephemeral.Export(X509ContentType.Pfx),
            password: null,
            X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2 CreateLeaf(
        string subjectName,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        Oid[] ekuOids,
        string[] dnsNames,
        IPAddress[] ipAddresses)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: true));

        var oids = new OidCollection();
        foreach (Oid oid in ekuOids)
        {
            oids.Add(oid);
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));

        if (dnsNames.Length > 0 || ipAddresses.Length > 0)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            foreach (string dns in dnsNames)
            {
                sanBuilder.AddDnsName(dns);
            }

            foreach (IPAddress ip in ipAddresses)
            {
                sanBuilder.AddIpAddress(ip);
            }

            request.CertificateExtensions.Add(sanBuilder.Build());
        }

        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
        {
            serial[0] = 1;
        }

        using X509Certificate2 signed = request.Create(issuer, notBefore, notAfter, serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            password: null,
            X509KeyStorageFlags.Exportable);
    }

    private static byte[] BuildCrl(
        X509Certificate2 issuer,
        IReadOnlyList<X509Certificate2> revokedCerts,
        DateTimeOffset thisUpdate,
        DateTimeOffset nextUpdate)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (X509Certificate2 cert in revokedCerts)
        {
            builder.AddEntry(cert, thisUpdate, X509RevocationReason.KeyCompromise);
        }

        return builder.Build(
            issuer,
            crlNumber: BigInteger.One,
            nextUpdate: nextUpdate,
            hashAlgorithm: HashAlgorithmName.SHA256,
            rsaSignaturePadding: RSASignaturePadding.Pkcs1,
            thisUpdate: thisUpdate);
    }

    public void Dispose()
    {
        RootCa.Dispose();
        UntrustedRootCa.Dispose();
        GatewayServerCert.Dispose();
        ClientAuthCert.Dispose();
        ExpiredClientCert.Dispose();
        WrongEkuCert.Dispose();
        UntrustedClientCert.Dispose();
        RevokedClientCert.Dispose();
    }
}

public sealed class IntermediateChainBundle(
    X509Certificate2 intermediateCa,
    X509Certificate2 serverCert,
    X509Certificate2 clientCert,
    byte[] intermediateCrlDer) : IDisposable
{
    public X509Certificate2 IntermediateCa { get; } = intermediateCa;
    public X509Certificate2 ServerCert { get; } = serverCert;
    public X509Certificate2 ClientCert { get; } = clientCert;
    public byte[] IntermediateCrlDer { get; } = intermediateCrlDer;

    public void Dispose()
    {
        IntermediateCa.Dispose();
        ServerCert.Dispose();
        ClientCert.Dispose();
    }
}
