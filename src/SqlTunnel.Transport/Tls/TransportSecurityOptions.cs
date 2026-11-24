namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;

public sealed record PeerCertificateValidationContext(
    bool IsServerSide,
    string? ExpectedServerName,
    TrustConfig Trust,
    IPAddress RemoteAddress,
    int RemotePort,
    TransportKind Transport);

public delegate bool PeerCertificateValidationCallback(
    X509Certificate2? certificate,
    X509Chain? chain,
    SslPolicyErrors sslPolicyErrors,
    PeerCertificateValidationContext context);

public sealed class TlsTransportServerOptions
{
    public required Func<CertificateRef, X509Certificate2> CertificateResolver { get; init; }

    public required PeerCertificateValidationCallback PeerCertificateValidator { get; init; }

    public IClock? Clock { get; init; }

    public TimeSpan? HandshakeTimeout { get; init; }

    public TimeSpan? UpgradeTimeout { get; init; }

    public Action<IPAddress>? OnPreTlsRejected { get; init; }

    public Func<IPAddress, IDisposable?>? TryAdmitPendingConnection { get; init; }

    public Action<IPAddress>? OnPendingRejected { get; init; }

    public Func<X509Certificate2, string?>? IdentityResolver { get; init; }
}

public sealed class TlsTransportClientOptions
{
    public required Func<CertificateRef, X509Certificate2> CertificateResolver { get; init; }

    public required PeerCertificateValidationCallback PeerCertificateValidator { get; init; }

    public IClock? Clock { get; init; }

    public TimeSpan? HandshakeTimeout { get; init; }

    public TimeSpan? ConnectTimeout { get; init; }

    public TimeSpan? UpgradeTimeout { get; init; }

    public Func<X509Certificate2, string?>? IdentityResolver { get; init; }
}
