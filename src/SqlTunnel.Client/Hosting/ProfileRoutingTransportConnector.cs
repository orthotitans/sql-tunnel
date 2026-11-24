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
public sealed class ProfileRoutingTransportConnector : ITransportConnector
{
    private readonly IPolicyStore _policyStore;
    private readonly ICertificateStoreReader _storeReader;
    private readonly TunnelCertificateValidator _certificateValidator;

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

    private X509Certificate2 ResolveClientCertificate(CertificateRef certRef)
    {
        if (!WindowsCertificateInventory.TryNormalizeSha256(certRef.FingerprintSha256, out string normalized))
        {
            throw new TransportException(
                ErrorCode.TlsValidationFailed,
                "Configured client certificate fingerprint is invalid.");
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

        return cert;
    }

    private bool ValidateGatewayCertificate(
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors,
        PeerCertificateValidationContext context)
    {
        _ = chain;
        _ = sslPolicyErrors;

        CertificateValidationResult result = _certificateValidator.Validate(new CertificateValidationRequest(
            Certificate: certificate,
            Role: CertificateValidationRole.Server,
            Trust: context.Trust,
            ExpectedServerName: context.ExpectedServerName));

        return result.IsValid;
    }
}
