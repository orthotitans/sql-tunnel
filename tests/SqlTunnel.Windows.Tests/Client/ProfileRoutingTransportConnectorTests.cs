namespace SqlTunnel.Windows.Tests.Client;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Tls;
using Xunit;

public sealed class ProfileRoutingTransportConnectorTests
{
    [Fact]
    public void ExtractIntermediateCertificates_DeduplicatesLeafAndPreservesIntermediates()
    {
        using var pki = new FakePkiFixture();
        using IntermediateChainBundle chainBundle = pki.CreateIntermediateChain();

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(pki.RootCa);
        chain.ChainPolicy.ExtraStore.Add(chainBundle.IntermediateCa);
        chain.ChainPolicy.ExtraStore.Add(chainBundle.ServerCert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        Assert.True(chain.Build(chainBundle.ServerCert));

        IReadOnlyList<X509Certificate2>? extracted = ProfileRoutingTransportConnector.ExtractIntermediateCertificates(
            chainBundle.ServerCert,
            chain);

        Assert.NotNull(extracted);
        string intermediateFp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(chainBundle.IntermediateCa);
        string leafFp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(chainBundle.ServerCert);
        Assert.Contains(extracted, c => TunnelCertificateValidator.GetNormalizedSha256Fingerprint(c) == intermediateFp);
        Assert.DoesNotContain(extracted, c => TunnelCertificateValidator.GetNormalizedSha256Fingerprint(c) == leafFp);
    }

    [Fact]
    public void ValidateGatewayCertificate_IntermediateChainViaExtraStore_AcceptsTrustedAndRejectsUntrusted()
    {
        using var pki = new FakePkiFixture();
        using IntermediateChainBundle trustedChain = pki.CreateIntermediateChain(useUntrustedRoot: false);
        using IntermediateChainBundle untrustedChain = pki.CreateIntermediateChain(useUntrustedRoot: true);

        var routes = new RouteRegistry();
        var breakers = new CircuitBreakerRegistry();
        var sessions = new SessionRegistry(10, 5, 5, routeRegistry: routes);
        var policyStore = new PolicyEngine(sessions, routes, breakers);
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var revocationChecker = new CrlCertificateRevocationChecker(
            () => [pki.CrlDer, trustedChain.IntermediateCrlDer, untrustedChain.IntermediateCrlDer],
            clock);
        var rootProvider = new MemoryRootProvider([pki.RootCa]);

        using var connector = new ProfileRoutingTransportConnector(
            policyStore,
            clock,
            new MemoryCertStoreReader([trustedChain.ClientCert]),
            rootProvider,
            revocationChecker);

        var trust = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var context = new PeerCertificateValidationContext(
            IsServerSide: false,
            ExpectedServerName: "gateway.internal.example",
            Trust: trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 7443,
            Transport: TransportKind.TcpTls);

        using var sslSimulatedChain = new X509Chain();
        sslSimulatedChain.ChainPolicy.ExtraStore.Add(trustedChain.IntermediateCa);
        Assert.False(sslSimulatedChain.Build(trustedChain.ServerCert));

        bool accepted = connector.ValidateGatewayCertificate(
            trustedChain.ServerCert,
            sslSimulatedChain,
            SslPolicyErrors.RemoteCertificateChainErrors,
            context);
        Assert.True(accepted);

        using var untrustedSimulatedChain = new X509Chain();
        untrustedSimulatedChain.ChainPolicy.ExtraStore.Add(untrustedChain.IntermediateCa);
        _ = untrustedSimulatedChain.Build(untrustedChain.ServerCert);

        bool rejected = connector.ValidateGatewayCertificate(
            untrustedChain.ServerCert,
            untrustedSimulatedChain,
            SslPolicyErrors.RemoteCertificateChainErrors,
            context);
        Assert.False(rejected);
    }

    [Fact]
    [Trait("Category", "CleanLoopbackTls")]
    public async Task ConnectAsync_IntermediateCaPresentedOverTcpTls_SucceedsEndToEnd()
    {
        using var pki = new FakePkiFixture();
        using IntermediateChainBundle bundle = pki.CreateIntermediateChain(useUntrustedRoot: false);

        var trust = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var crlChecker = new CrlCertificateRevocationChecker(() => [pki.CrlDer, bundle.IntermediateCrlDer], clock);
        var validator = new TunnelCertificateValidator(clock, new MemoryRootProvider([pki.RootCa]), crlChecker);

        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => bundle.ServerCert,
            PeerCertificateValidator = (cert, chain, _, ctx) =>
                validator.Validate(new CertificateValidationRequest(
                    cert,
                    CertificateValidationRole.Client,
                    ctx.Trust,
                    IntermediateCertificates: ProfileRoutingTransportConnector.ExtractIntermediateCertificates(cert, chain))).IsValid
        };

        var listenerConfig = new ListenerConfig(
            "127.0.0.1",
            0,
            TransportKind.TcpTls,
            ["127.0.0.1/32"],
            new CertificateRef(CertificateStoreLocation.CurrentUser, TunnelCertificateValidator.GetNormalizedSha256Fingerprint(bundle.ServerCert)),
            trust);

        await using var listener = new TlsTransportListener("connector-intermediate-e2e", listenerConfig, new LimitsConfig(), serverOptions);
        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        var routes = new RouteRegistry();
        var breakers = new CircuitBreakerRegistry();
        var sessions = new SessionRegistry(10, 5, 5, routeRegistry: routes);
        var policyStore = new PolicyEngine(sessions, routes, breakers);

        using var connector = new ProfileRoutingTransportConnector(
            policyStore,
            clock,
            new MemoryCertStoreReader([bundle.ClientCert]),
            new MemoryRootProvider([pki.RootCa]),
            crlChecker);

        var profile = new ProfileConfig(
            Id: "p-intermediate",
            Label: "Intermediate Gateway",
            Host: "127.0.0.1",
            Port: listener.BoundEndpoint!.Port,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(
                CertificateStoreLocation.CurrentUser,
                TunnelCertificateValidator.GetNormalizedSha256Fingerprint(bundle.ClientCert)),
            Trust: trust);

        await using IAuthenticatedDuplex duplex = await connector.ConnectAsync(profile, IPAddress.Loopback, CancellationToken.None);
        Assert.Equal(TransportKind.TcpTls, duplex.Transport);
    }

    private sealed class MemoryRootProvider(IReadOnlyList<X509Certificate2> roots) : ITrustedRootProvider
    {
        public IReadOnlyList<X509Certificate2> ResolveTrustedRoots(IReadOnlyList<string> trustedRootFingerprintsSha256)
        {
            var requested = new HashSet<string>(trustedRootFingerprintsSha256, StringComparer.OrdinalIgnoreCase);
            return roots
                .Where(r => requested.Contains(TunnelCertificateValidator.GetNormalizedSha256Fingerprint(r)))
                .Select(static r => new X509Certificate2(r))
                .ToArray();
        }
    }

    private sealed class MemoryCertStoreReader(IReadOnlyList<X509Certificate2> certs) : ICertificateStoreReader
    {
        public IReadOnlyList<X509Certificate2> ReadMyStore(CertificateStoreLocation storeLocation) => certs;

        public X509Certificate2? FindBySha256Fingerprint(CertificateStoreLocation storeLocation, string normalizedFingerprintSha256) =>
            certs.FirstOrDefault(c => string.Equals(
                TunnelCertificateValidator.GetNormalizedSha256Fingerprint(c),
                normalizedFingerprintSha256,
                StringComparison.OrdinalIgnoreCase));

        public bool HasAccessiblePrivateKey(X509Certificate2 certificate) => true;
    }
}
