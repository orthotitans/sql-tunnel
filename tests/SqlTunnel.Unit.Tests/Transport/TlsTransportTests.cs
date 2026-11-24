namespace SqlTunnel.Unit.Tests.Transport;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Protocol;
using SqlTunnel.Transport.Tls;
using Xunit;

public sealed class TlsTransportTests
{
    private static readonly LimitsConfig DefaultLimits = new();

    /// <summary>
    /// Requires a host without local TCP loopback TLS MITM inspection (e.g., clean Windows CI runner).
    /// </summary>
    [Fact]
    [Trait("Category", "CleanLoopbackTls")]
    public async Task LoopbackMutualTls_Succeeds_ExposesPeerEvidence_AndSupportsHalfClose()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = CreateTrust(pki);
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);
        var clientOptions = CreateClientOptions(pki, pki.ClientAuthCert);

        ListenerConfig listenerConfig = CreateListenerConfig(pki.GatewayServerFingerprintSha256);
        await using var listener = new TlsTransportListener("tls-main", listenerConfig, DefaultLimits, serverOptions);

        var serverTcs = new TaskCompletionSource<TlsAuthenticatedDuplex>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await listener.StartAsync(async (duplex, ct) =>
        {
            var tlsDuplex = Assert.IsType<TlsAuthenticatedDuplex>(duplex);
            serverTcs.TrySetResult(tlsDuplex);

            Stg1Request req = await Stg1Codec.ReadRequestAsync(tlsDuplex.Stream, TimeSpan.FromSeconds(2), ct);
            Assert.Equal("sql-a", req.RouteId);
            await Stg1Codec.WriteResponseAsync(tlsDuplex.Stream, Stg1Response.Ack, ct);

            // Read until client calls CompleteWritesAsync (half-close EOF)
            byte[] buf = new byte[64];
            int total = 0;
            while (true)
            {
                int read = await tlsDuplex.Stream.ReadAsync(buf.AsMemory(total), ct);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            Assert.Equal("PING-SQL"u8.ToArray(), buf[..total]);

            // Reverse direction must still drain after client half-closed writes.
            await tlsDuplex.Stream.WriteAsync("PONG-SQL"u8.ToArray(), ct);
            await tlsDuplex.Stream.FlushAsync(ct);
            await tlsDuplex.CompleteWritesAsync(ct);
            await tlsDuplex.DisposeAsync();
            serverDone.TrySetResult();
        }, CancellationToken.None);

        Assert.Equal(ListenerState.Bound, listener.State);
        Assert.NotNull(listener.BoundEndpoint);

        ProfileConfig profile = CreateProfileConfig(listener.BoundEndpoint!.Port, pki.ClientAuthFingerprintSha256, trust);
        var connector = new TlsTransportConnector(DefaultLimits, clientOptions);

        await using IAuthenticatedDuplex clientDuplexBase = await connector.ConnectAsync(
            profile,
            IPAddress.Loopback,
            CancellationToken.None);

        var clientDuplex = Assert.IsType<TlsAuthenticatedDuplex>(clientDuplexBase);
        Assert.Equal(TransportKind.TcpTls, clientDuplex.Transport);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, clientDuplex.NegotiatedApplicationProtocol);
        Assert.True(clientDuplex.NegotiatedProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal(pki.GatewayServerFingerprintSha256, clientDuplex.PeerFingerprintSha256);
        Assert.Equal(IPAddress.Loopback, clientDuplex.RemoteAddress);
        Assert.Equal(listener.BoundEndpoint.Port, clientDuplex.RemotePort);

        await Stg1Codec.WriteRequestAsync(clientDuplex.Stream, new Stg1Request("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        Stg1Response resp = await Stg1Codec.ReadResponseAsync(clientDuplex.Stream);
        Assert.True(resp.IsAck);

        await clientDuplex.Stream.WriteAsync("PING-SQL"u8.ToArray());
        await clientDuplex.Stream.FlushAsync();
        await clientDuplex.CompleteWritesAsync(CancellationToken.None);

        byte[] pongBuf = new byte[32];
        int pongTotal = 0;
        while (true)
        {
            int read = await clientDuplex.Stream.ReadAsync(pongBuf.AsMemory(pongTotal));
            if (read == 0)
            {
                break;
            }

            pongTotal += read;
        }

        Assert.Equal("PONG-SQL"u8.ToArray(), pongBuf[..pongTotal]);

        TlsAuthenticatedDuplex acceptedDuplex = await serverTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await serverDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(pki.ClientAuthFingerprintSha256, acceptedDuplex.PeerFingerprintSha256);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, acceptedDuplex.NegotiatedApplicationProtocol);
        Assert.True(acceptedDuplex.NegotiatedProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal(IPAddress.Loopback, acceptedDuplex.RemoteAddress);
    }

    [Fact]
    public async Task Listener_RejectsMissingClientCertificate()
    {
        using var pki = new FakePkiFixture();
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);
        await using var listener = new TlsTransportListener(
            "tls-missing-cert",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);

        var acceptedAny = false;
        await listener.StartAsync((_, _) =>
        {
            acceptedAny = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, listener.BoundEndpoint!.Port);
        await using var ssl = new SslStream(tcp.GetStream(), false, ValidateTestServerCert(pki));

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "gateway.internal.example",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(Stg1Constants.DirectTlsAlpn)]
            });

            // On TLS 1.3, server alert may arrive on first read after handshake finishes.
            byte[] probe = new byte[1];
            int r = await ssl.ReadAsync(probe);
            if (r == 0)
            {
                throw new IOException("Closed by server.");
            }
        });

        Assert.False(acceptedAny);
    }

    [Fact]
    public async Task Listener_RejectsInvalidClientCertificates_Untrusted_Expired_WrongEku_Revoked()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = CreateTrust(pki);
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);
        await using var listener = new TlsTransportListener(
            "tls-bad-certs",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);

        var acceptedAny = false;
        await listener.StartAsync((_, _) =>
        {
            acceptedAny = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        X509Certificate2[] badCerts =
        [
            pki.UntrustedClientCert,
            pki.ExpiredClientCert,
            pki.WrongEkuCert,
            pki.RevokedClientCert
        ];

        foreach (X509Certificate2 badCert in badCerts)
        {
            var connector = new TlsTransportConnector(DefaultLimits, CreateClientOptions(pki, badCert));
            ProfileConfig profile = CreateProfileConfig(listener.BoundEndpoint!.Port, "ignored", trust);

            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using IAuthenticatedDuplex duplex = await connector.ConnectAsync(
                    profile,
                    IPAddress.Loopback,
                    CancellationToken.None);

                byte[] probe = new byte[1];
                int read = await duplex.Stream.ReadAsync(probe);
                if (read == 0)
                {
                    throw new IOException("Server closed connection due to rejected client cert.");
                }
            });
        }

        Assert.False(acceptedAny);
    }

    [Fact]
    public async Task Listener_RejectsWrongOrMissingAlpn()
    {
        using var pki = new FakePkiFixture();
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);
        await using var listener = new TlsTransportListener(
            "tls-alpn",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);

        var acceptedAny = false;
        await listener.StartAsync((_, _) =>
        {
            acceptedAny = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, listener.BoundEndpoint!.Port);
        await using var ssl = new SslStream(tcp.GetStream(), false, ValidateTestServerCert(pki));

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "gateway.internal.example",
                ClientCertificates = new X509CertificateCollection { pki.ClientAuthCert },
                LocalCertificateSelectionCallback = (_, _, _, _, _) => pki.ClientAuthCert,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol("http/1.1")]
            });

            byte[] probe = new byte[1];
            int read = await ssl.ReadAsync(probe);
            if (read == 0)
            {
                throw new IOException("Closed on ALPN mismatch.");
            }
        });

        Assert.False(acceptedAny);
    }

    [Fact]
    public async Task Listener_EnforcesAllowedSourceCidrs_BeforeTlsHandshake()
    {
        using var pki = new FakePkiFixture();
        int validatorCalls = 0;
        var rejectedIps = new List<IPAddress>();

        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = (cert, chain, errors, ctx) =>
            {
                Interlocked.Increment(ref validatorCalls);
                return StrictCertificateValidator.Validate(cert, ctx, [pki.RootCa], c => !pki.IsRevokedInTestCrl(c));
            },
            OnPreTlsRejected = ip => rejectedIps.Add(ip)
        };

        var restrictedConfig = new ListenerConfig(
            BindAddress: "127.0.0.1",
            Port: 0,
            Transport: TransportKind.TcpTls,
            AllowedSourceCidrs: ["10.99.0.0/16"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.GatewayServerFingerprintSha256),
            Trust: CreateTrust(pki));

        await using var listener = new TlsTransportListener("tls-cidr", restrictedConfig, DefaultLimits, serverOptions);
        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        var connector = new TlsTransportConnector(DefaultLimits, CreateClientOptions(pki, pki.ClientAuthCert));
        ProfileConfig profile = CreateProfileConfig(listener.BoundEndpoint!.Port, pki.ClientAuthFingerprintSha256, CreateTrust(pki));

        await Assert.ThrowsAsync<TransportException>(
            () => connector.ConnectAsync(profile, IPAddress.Loopback, CancellationToken.None));

        Assert.Equal(0, validatorCalls);
        Assert.Contains(IPAddress.Loopback, rejectedIps);
    }

    [Fact]
    public async Task Listener_EnforcesHandshakeTimeout_OnStalledTcpClient()
    {
        using var pki = new FakePkiFixture();
        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = StrictCertificateValidator.Create([pki.RootCa]),
            HandshakeTimeout = TimeSpan.FromMilliseconds(150)
        };

        await using var listener = new TlsTransportListener(
            "tls-timeout",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);

        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        using var rawTcp = new TcpClient();
        await rawTcp.ConnectAsync(IPAddress.Loopback, listener.BoundEndpoint!.Port);

        byte[] buf = new byte[1];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            int read = await rawTcp.GetStream().ReadAsync(buf, cts.Token);
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
            // Abortive socket close (RST) on handshake timeout is expected.
        }
    }

    [Fact]
    public void StrictCertificateValidator_ValidatesGatewayAndClientCerts()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = CreateTrust(pki);

        var serverCtx = new PeerCertificateValidationContext(
            IsServerSide: false,
            ExpectedServerName: "gateway.internal.example",
            Trust: trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 7443,
            Transport: TransportKind.TcpTls);

        Assert.True(pki.GatewayServerCert.MatchesHostname("gateway.internal.example", allowWildcards: false, allowCommonName: false));
        Assert.True(StrictCertificateValidator.Validate(
            pki.GatewayServerCert,
            serverCtx,
            [pki.RootCa],
            c => !pki.IsRevokedInTestCrl(c)));

        var clientCtx = new PeerCertificateValidationContext(
            IsServerSide: true,
            ExpectedServerName: null,
            Trust: trust,
            RemoteAddress: IPAddress.Loopback,
            RemotePort: 50000,
            Transport: TransportKind.TcpTls);

        Assert.True(StrictCertificateValidator.Validate(
            pki.ClientAuthCert,
            clientCtx,
            [pki.RootCa],
            c => !pki.IsRevokedInTestCrl(c)));
    }

    [Fact]
    public async Task Connector_RejectsServerHostnameMismatch_AndDoesNotFallback()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = CreateTrust(pki);
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);
        var clientOptions = CreateClientOptions(pki, pki.ClientAuthCert);

        await using var listener = new TlsTransportListener(
            "tls-sni",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);
        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        var badHostnameProfile = new ProfileConfig(
            Id: "p1",
            Label: "Bad SNI",
            Host: "127.0.0.1",
            Port: listener.BoundEndpoint!.Port,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "wrong-host.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
            Trust: trust);

        var connector = new TlsTransportConnector(DefaultLimits, clientOptions);
        TransportException ex = await Assert.ThrowsAsync<TransportException>(
            () => connector.ConnectAsync(badHostnameProfile, IPAddress.Loopback, CancellationToken.None));
        Assert.Equal(ErrorCode.TlsValidationFailed, ex.ErrorCode);

        var wssProfile = badHostnameProfile with { Transport = TransportKind.WebSocket, WebSocketPath = Stg1Constants.WebSocketPath };
        TransportException noFallbackEx = await Assert.ThrowsAsync<TransportException>(
            () => connector.ConnectAsync(wssProfile, IPAddress.Loopback, CancellationToken.None));
        Assert.Equal(ErrorCode.InvalidConfig, noFallbackEx.ErrorCode);
    }

    [Fact]
    public async Task Listener_RejectsWildcardBind_AndReportsOccupiedPortBindFailure()
    {
        using var pki = new FakePkiFixture();
        var serverOptions = CreateServerOptions(pki, pki.GatewayServerCert);

        var wildcardConfig = new ListenerConfig(
            BindAddress: "0.0.0.0",
            Port: 7443,
            Transport: TransportKind.TcpTls,
            AllowedSourceCidrs: ["127.0.0.1/32"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.GatewayServerFingerprintSha256),
            Trust: CreateTrust(pki));

        TransportException wildcardEx = Assert.Throws<TransportException>(
            () => new TlsTransportListener("bad", wildcardConfig, DefaultLimits, serverOptions));
        Assert.Equal(ErrorCode.InvalidConfig, wildcardEx.ErrorCode);

        await using var first = new TlsTransportListener(
            "first",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256),
            DefaultLimits,
            serverOptions);
        await first.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        int occupiedPort = first.BoundEndpoint!.Port;
        await using var second = new TlsTransportListener(
            "second",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, port: occupiedPort),
            DefaultLimits,
            serverOptions);

        TransportException bindEx = await Assert.ThrowsAsync<TransportException>(
            () => second.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None));
        Assert.Equal(ErrorCode.BindFailed, bindEx.ErrorCode);
        Assert.Equal(ListenerState.BindFailed, second.State);
        Assert.Equal(ErrorCode.BindFailed, second.LastError);
        Assert.Equal(ListenerState.Bound, first.State);
    }

    private static TrustConfig CreateTrust(FakePkiFixture pki) =>
        new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

    private static RemoteCertificateValidationCallback ValidateTestServerCert(FakePkiFixture pki) =>
        (_, cert, _, _) =>
        {
            if (cert is null)
            {
                return false;
            }

            using var x509 = new X509Certificate2(cert);
            var ctx = new PeerCertificateValidationContext(
                IsServerSide: false,
                ExpectedServerName: "gateway.internal.example",
                Trust: CreateTrust(pki),
                RemoteAddress: IPAddress.Loopback,
                RemotePort: 0,
                Transport: TransportKind.TcpTls);
            return StrictCertificateValidator.Validate(x509, ctx, [pki.RootCa], c => !pki.IsRevokedInTestCrl(c));
        };

    private static ListenerConfig CreateListenerConfig(string certFingerprint, int port = 0) =>
        new(
            BindAddress: "127.0.0.1",
            Port: port,
            Transport: TransportKind.TcpTls,
            AllowedSourceCidrs: ["127.0.0.1/32"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, certFingerprint),
            Trust: new TrustConfig([], RevocationModeSetting.Online));

    private static ProfileConfig CreateProfileConfig(int port, string certFingerprint, TrustConfig trust) =>
        new(
            Id: "lab-gw",
            Label: "Lab Gateway",
            Host: "gateway.internal.example",
            Port: port,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, certFingerprint),
            Trust: trust);

    private static TlsTransportServerOptions CreateServerOptions(FakePkiFixture pki, X509Certificate2 serverCert) =>
        new()
        {
            CertificateResolver = _ => serverCert,
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
        };

    private static TlsTransportClientOptions CreateClientOptions(FakePkiFixture pki, X509Certificate2 clientCert) =>
        new()
        {
            CertificateResolver = _ => clientCert,
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
        };
}
