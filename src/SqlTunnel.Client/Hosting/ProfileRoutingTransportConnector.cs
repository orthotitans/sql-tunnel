namespace SqlTunnel.Client.Hosting;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Security;
using SqlTunnel.Transport.Tls;
using SqlTunnel.Transport.Wss;

/// <summary>
/// Routes outbound gateway connections explicitly according to <see cref="ProfileConfig.Transport"/>
/// (<see cref="TransportKind.TcpTls"/> or P1 <see cref="TransportKind.WebSocket"/>) without any fallback.
/// </summary>
public sealed class ProfileRoutingTransportConnector : ITransportConnector, IDisposable
{
    private const int MaxCachedCertificates = 64;

    private readonly IPolicyStore _policyStore;
    private readonly ICertificateStoreReader _storeReader;
    private readonly TunnelCertificateValidator _certificateValidator;
    private readonly Lock _cacheSync = new();
    private readonly Dictionary<(CertificateStoreLocation Store, string Fingerprint), X509Certificate2> _certificateCache = [];
    private bool _disposed;

    public ProfileRoutingTransportConnector(
        IPolicyStore policyStore,
        IClock? clock = null,
        ICertificateStoreReader? storeReader = null,
        ITrustedRootProvider? trustedRootProvider = null,
        ICertificateRevocationChecker? revocationChecker = null)
    {
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _storeReader = storeReader ?? WindowsCertificateStoreReader.Instance;
        _certificateValidator = new TunnelCertificateValidator(
            clock,
            trustedRootProvider,
            revocationChecker);
    }

    public Task<IAuthenticatedDuplex> ConnectAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ObjectDisposedException.ThrowIf(_disposed, this);

        TunnelConfig? config = _policyStore.CurrentConfig;
        LimitsConfig limits = config?.Limits ?? new LimitsConfig();
        FeaturesConfig features = config?.Features ?? FeaturesConfig.DefaultP0;

        var tlsOptions = new TlsTransportClientOptions
        {
            CertificateResolver = ResolveClientCertificate,
            PeerCertificateValidator = ValidateGatewayCertificate,
            HandshakeTimeout = TimeSpan.FromSeconds(limits.HandshakeSeconds),
            ConnectTimeout = TimeSpan.FromSeconds(limits.ClientSetupSeconds),
            UpgradeTimeout = TimeSpan.FromSeconds(limits.RequestSeconds)
        };

        return profile.Transport switch
        {
            TransportKind.TcpTls => new TlsTransportConnector(limits, tlsOptions)
                .ConnectAsync(profile, resolvedGatewayAddress, cancellationToken),
            TransportKind.WebSocket => new WssTransportConnector(limits, features, tlsOptions)
                .ConnectAsync(profile, resolvedGatewayAddress, cancellationToken),
            _ => throw new TransportException(
                ErrorCode.InvalidConfig,
                $"Unsupported client transport '{profile.Transport}'.")
        };
    }

    public void Dispose()
    {
        lock (_cacheSync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (X509Certificate2 cert in _certificateCache.Values)
            {
                cert.Dispose();
            }

            _certificateCache.Clear();
        }
    }

    private X509Certificate2 ResolveClientCertificate(CertificateRef certRef)
    {
        if (!WindowsCertificateInventory.TryNormalizeSha256(certRef.FingerprintSha256, out string normalized))
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                "Configured client certificate fingerprint is invalid.");
        }

        var key = (certRef.Store, normalized);
        lock (_cacheSync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_certificateCache.TryGetValue(key, out X509Certificate2? cached))
            {
                return cached;
            }
        }

        X509Certificate2? cert = _storeReader.FindBySha256Fingerprint(certRef.Store, normalized);
        if (cert is null)
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                $"Configured client certificate '{normalized}' was not found in '{certRef.Store}\\My'.");
        }

        if (!_storeReader.HasAccessiblePrivateKey(cert))
        {
            cert.Dispose();
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                $"Private key for client certificate '{normalized}' in '{certRef.Store}\\My' is inaccessible.");
        }

        lock (_cacheSync)
        {
            if (_disposed)
            {
                cert.Dispose();
                throw new ObjectDisposedException(nameof(ProfileRoutingTransportConnector));
            }

            if (_certificateCache.TryGetValue(key, out X509Certificate2? existing))
            {
                cert.Dispose();
                return existing;
            }

            if (_certificateCache.Count >= MaxCachedCertificates)
            {
                (CertificateStoreLocation Store, string Fingerprint) firstKey = _certificateCache.Keys.First();
                if (_certificateCache.Remove(firstKey, out X509Certificate2? evicted))
                {
                    evicted.Dispose();
                }
            }

            _certificateCache[key] = cert;
            return cert;
        }
    }

    internal bool ValidateGatewayCertificate(
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors,
        PeerCertificateValidationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        _ = sslPolicyErrors;

        IReadOnlyList<X509Certificate2>? intermediates = ExtractIntermediateCertificates(certificate, chain);

        CertificateValidationResult result = _certificateValidator.Validate(new CertificateValidationRequest(
            Certificate: certificate,
            Role: CertificateValidationRole.Server,
            Trust: context.Trust,
            ExpectedServerName: context.ExpectedServerName,
            IntermediateCertificates: intermediates));

        return result.IsValid;
    }

    internal static IReadOnlyList<X509Certificate2>? ExtractIntermediateCertificates(
        X509Certificate2? leafCertificate,
        X509Chain? chain)
    {
        if (leafCertificate is null || chain is null)
        {
            return null;
        }

        string leafFingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(leafCertificate);
        var seenFingerprints = new HashSet<string>(StringComparer.Ordinal) { leafFingerprint };
        List<X509Certificate2>? intermediates = null;

        void TryAdd(X509Certificate2 candidate)
        {
            string fingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(candidate);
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
}
