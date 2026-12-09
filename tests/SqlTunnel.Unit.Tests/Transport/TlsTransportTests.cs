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
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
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

        ListenerConfig listenerConfig = CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256);
        await using var listener = new TlsTransportListener("tls-main", listenerConfig, DefaultLimits, serverOptions);

        var serverTcs = new TaskCompletionSource<TlsAuthenticatedDuplex>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await listener.StartAsync(async (duplex, ct) =>
        {
            var tlsDuplex = Assert.IsType<TlsAuthenticatedDuplex>(duplex);
            serverTcs.TrySetResult(tlsDuplex);

            Stg1ReadResult req = await Stg1WireCodec.ReadRequestAsync(tlsDuplex.Stream, ct);
            Assert.Equal(Stg1ReadOutcome.Success, req.Outcome);
            Assert.Equal("sql-a", req.Request!.RouteId);
            byte[] ack = new byte[Stg1Constants.ResponseLength];
            Stg1WireCodec.EncodeResponse((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, ack);
            await tlsDuplex.Stream.WriteAsync(ack, ct);
            await tlsDuplex.Stream.FlushAsync(ct);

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

        await clientDuplex.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        await clientDuplex.Stream.FlushAsync();
        (bool respOk, byte respStatus, byte respReason) = await Stg1WireCodec.ReadResponseAsync(clientDuplex.Stream, CancellationToken.None);
        Assert.True(respOk);
        Assert.True(Stg1Constants.IsAck(respStatus, respReason));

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
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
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
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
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
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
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

        PeerCertificateValidationCallback baseValidator = TransportTestCertValidator.CreateCallback(pki);
        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = (cert, chain, errors, ctx) =>
            {
                Interlocked.Increment(ref validatorCalls);
                return baseValidator(cert, chain, errors, ctx);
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
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki),
            HandshakeTimeout = TimeSpan.FromMilliseconds(150)
        };

        await using var listener = new TlsTransportListener(
            "tls-timeout",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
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
    public void TunnelCertificateValidator_ValidatesGatewayAndClientCerts()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = CreateTrust(pki);
        TunnelCertificateValidator validator = pki.CreateCertificateValidator();

        Assert.True(pki.GatewayServerCert.MatchesHostname("gateway.internal.example", allowWildcards: false, allowCommonName: false));
        CertificateValidationResult serverResult = validator.Validate(new CertificateValidationRequest(
            Certificate: pki.GatewayServerCert,
            Role: CertificateValidationRole.Server,
            Trust: trust,
            ExpectedServerName: "gateway.internal.example",
            TrustedRootCertificatesOverride: [pki.RootCa]));
        Assert.True(serverResult.IsValid, serverResult.FailureReason);

        CertificateValidationResult clientResult = validator.Validate(new CertificateValidationRequest(
            Certificate: pki.ClientAuthCert,
            Role: CertificateValidationRole.Client,
            Trust: trust,
            TrustedRootCertificatesOverride: [pki.RootCa]));
        Assert.True(clientResult.IsValid, clientResult.FailureReason);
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
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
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
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            DefaultLimits,
            serverOptions);
        await first.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        int occupiedPort = first.BoundEndpoint!.Port;
        await using var second = new TlsTransportListener(
            "second",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256, port: occupiedPort),
            DefaultLimits,
            serverOptions);

        TransportException bindEx = await Assert.ThrowsAsync<TransportException>(
            () => second.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None));
        Assert.Equal(ErrorCode.BindFailed, bindEx.ErrorCode);
        Assert.Equal(ListenerState.BindFailed, second.State);
        Assert.Equal(ErrorCode.BindFailed, second.LastError);
        Assert.Equal(ListenerState.Bound, first.State);
    }

    [Fact]
    public async Task Listener_EnforcesMaxPendingAndSourceRateLimiter_BeforeTlsHandshake()
    {
        using var pki = new FakePkiFixture();
        var clock = new FakeClock();
        var rateLimiter = new SourceRateLimiter(clock, refillRatePerSecond: 1.0, burstCapacity: 2.0);
        var sessionRegistry = new SessionRegistry(maxSessions: 10, maxPending: 1, maxPerIdentity: 10, clock: clock, rateLimiter: rateLimiter);

        int validatorCalls = 0;
        var pendingRejected = new List<IPAddress>();
        PeerCertificateValidationCallback baseValidator = TransportTestCertValidator.CreateCallback(pki);

        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = (cert, chain, errors, ctx) =>
            {
                Interlocked.Increment(ref validatorCalls);
                return baseValidator(cert, chain, errors, ctx);
            },
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            TryAdmitPendingConnection = ip => sessionRegistry.TryReservePending(ip, out IDisposable? lease) ? lease : null,
            OnPendingRejected = ip => pendingRejected.Add(ip)
        };

        await using var listener = new TlsTransportListener(
            "tls-pending",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            DefaultLimits,
            serverOptions);

        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);
        IPEndPoint endpoint = listener.BoundEndpoint!;

        // 1. Hold 1st TCP connection stalled pre-TLS to occupy the single maxPending slot.
        using (var stalledClient = new TcpClient())
        {
            await stalledClient.ConnectAsync(IPAddress.Loopback, endpoint.Port);

            DateTimeOffset waitDeadline = DateTimeOffset.UtcNow.AddSeconds(2);
            while (sessionRegistry.PendingCount < 1 && DateTimeOffset.UtcNow < waitDeadline)
            {
                await Task.Delay(10);
            }

            Assert.Equal(1, sessionRegistry.PendingCount);

            // 2. 2nd connection hits maxPending (1) and must be closed immediately pre-TLS.
            using var excessClient = new TcpClient();
            await excessClient.ConnectAsync(IPAddress.Loopback, endpoint.Port);
            byte[] probe = new byte[1];
            try
            {
                int read = await excessClient.GetStream().ReadAsync(probe).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(0, read);
            }
            catch (IOException)
            {
            }

            Assert.Equal(0, validatorCalls);
            Assert.Contains(IPAddress.Loopback, pendingRejected);
        }

        // Wait for stalled connection to close and release pending slot.
        DateTimeOffset releaseDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (sessionRegistry.PendingCount > 0 && DateTimeOffset.UtcNow < releaseDeadline)
        {
            await Task.Delay(10);
        }

        Assert.Equal(0, sessionRegistry.PendingCount);

        // 3. Burst capacity is 2 and already consumed above; 3rd connection must be rejected by SourceRateLimiter pre-TLS.
        int countBeforeRateLimit = pendingRejected.Count;
        using var rateLimitedClient = new TcpClient();
        await rateLimitedClient.ConnectAsync(IPAddress.Loopback, endpoint.Port);
        byte[] rlBuf = new byte[1];
        try
        {
            int read = await rateLimitedClient.GetStream().ReadAsync(rlBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
        }

        Assert.Equal(0, validatorCalls);
        Assert.True(pendingRejected.Count > countBeforeRateLimit);
    }

    [Fact]
    public async Task Listener_DisposeAsyncAfterTimedOutStopAsync_DoesNotWaitSecondDrainTimeout()
    {
        using var pki = new FakePkiFixture();
        var limits = new LimitsConfig(StopDrainSeconds: 5, HandshakeSeconds: 5);
        using var enteredAdmission = new ManualResetEventSlim(false);
        using var releaseAdmission = new ManualResetEventSlim(false);
        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki),
            TryAdmitPendingConnection = _ =>
            {
                enteredAdmission.Set();
                releaseAdmission.Wait(TimeSpan.FromSeconds(5));
                return null;
            }
        };

        var listener = new TlsTransportListener(
            "tls-double-drain",
            CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            limits,
            serverOptions);

        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, listener.BoundEndpoint!.Port);
        Assert.True(enteredAdmission.Wait(TimeSpan.FromSeconds(2)));

        using var shortStopCts = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listener.StopAsync(shortStopCts.Token));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await listener.DisposeAsync();
        sw.Stop();

        releaseAdmission.Set();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"DisposeAsync took {sw.Elapsed}, indicating a double-drain wait.");
    }

    [Fact]
    public async Task TlsAuthenticatedDuplex_Abort_PreservesPeerCertificateUntilDisposeAsync()
    {
        using var pki = new FakePkiFixture();
        var certCopy = new X509Certificate2(pki.ClientAuthCert);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var stream = new MemoryStream();
        int pendingDisposed = 0;

        var duplex = new TlsAuthenticatedDuplex(
            Guid.NewGuid(),
            socket,
            stream,
            certCopy,
            "id-1",
            IPAddress.Loopback,
            7443,
            TransportKind.TcpTls,
            SslProtocols.Tls13,
            Stg1Constants.DirectTlsAlpn,
            pendingLease: new CallbackDisposable(() => Interlocked.Increment(ref pendingDisposed)),
            handshakeElapsed: TimeSpan.FromMilliseconds(250));

        Assert.Equal(TimeSpan.FromMilliseconds(250), duplex.HandshakeElapsed);

        duplex.Abort();
        Assert.Equal(1, pendingDisposed);
        // PeerCertificate must still be readable (not disposed) after Abort() so concurrent revalidation never hits ObjectDisposedException.
        Assert.NotNull(duplex.PeerCertificate);
        Assert.Equal(pki.ClientAuthCert.Thumbprint, duplex.PeerCertificate.Thumbprint);

        await duplex.DisposeAsync();
        Assert.Equal(1, pendingDisposed);
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = certCopy.Thumbprint);
    }

    [Fact]
    public async Task TlsAuthenticatedDuplex_ConcurrentAbortDisposeAndActiveRelay_CompletesWithoutDoubleDisposeOrRace()
    {
        using var pki = new FakePkiFixture();

        for (int iteration = 0; iteration < 30; iteration++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task connectTask = clientSocket.ConnectAsync(IPAddress.Loopback, port);
            using Socket serverSocket = await listener.AcceptSocketAsync();
            await connectTask;

            var trackingStream = new DisposalTrackingNetworkStream(serverSocket);
            int pendingDisposed = 0;
            var certCopy = new X509Certificate2(pki.ClientAuthCert);

            var duplex = new TlsAuthenticatedDuplex(
                Guid.NewGuid(),
                serverSocket,
                trackingStream,
                certCopy,
                "id-stress",
                IPAddress.Loopback,
                port,
                TransportKind.TcpTls,
                SslProtocols.Tls13,
                Stg1Constants.DirectTlsAlpn,
                pendingLease: new CallbackDisposable(() => Interlocked.Increment(ref pendingDisposed)));

            using var peerSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var peerListener = new TcpListener(IPAddress.Loopback, 0);
            peerListener.Start();
            Task peerConnect = peerSocket.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)peerListener.LocalEndpoint).Port);
            using Socket targetSocket = await peerListener.AcceptSocketAsync();
            await peerConnect;

            var relay = new BoundedDuplexRelay();
            Task<RelayResult> relayTask = relay.RelayAsync(duplex, targetSocket, cancellationToken: CancellationToken.None);

            // Send active traffic while racing Abort, CompleteWritesAsync, and DisposeAsync across threads.
            await clientSocket.SendAsync("PING"u8.ToArray());

            using var startGate = new ManualResetEventSlim(false);
            Task[] racers =
            [
                Task.Run(() => { startGate.Wait(); duplex.Abort(); }),
                Task.Run(() => { startGate.Wait(); duplex.Abort(); }),
                Task.Run(async () => { startGate.Wait(); await duplex.CompleteWritesAsync(CancellationToken.None); }),
                Task.Run(async () => { startGate.Wait(); await duplex.DisposeAsync(); }),
                Task.Run(async () => { startGate.Wait(); await duplex.DisposeAsync(); })
            ];

            startGate.Set();
            await Task.WhenAll(racers).WaitAsync(TimeSpan.FromSeconds(5));
            await relayTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.Equal(1, trackingStream.DisposeCount);
            Assert.Equal(1, pendingDisposed);
            Assert.Throws<System.Security.Cryptography.CryptographicException>(() => _ = certCopy.Thumbprint);
        }
    }

    [Fact]
    public async Task GatewayForwardingEngine_IncludesTlsHandshakeElapsedInGatewaySetupBudget()
    {
        using var pki = new FakePkiFixture();
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: false, clock: clock);
        var routes = new RouteRegistry(clock, breaker);
        var sessions = new SessionRegistry(clock: clock, routeRegistry: routes);
        var policy = new PolicyEngine(sessions, routes, breaker, clock);

        var gwConfig = new GatewayConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-budget",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admin", "Operator"),
            Limits = new LimitsConfig(GatewaySetupSeconds: 18, RequestSeconds: 10),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            Listener = CreateListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            Routes = [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Test, "127.0.0.1", 1433, ["127.0.0.1/32"], true, false)],
            Identities = [new IdentityConfig("id-1", true, [pki.ClientAuthFingerprintSha256], ["sql-a"])],
            ProbeIntervalSeconds = 60
        };
        policy.Publish(gwConfig, 1);

        var engine = new GatewayForwardingEngine(
            policy,
            sessions,
            routes,
            breaker,
            new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true }),
            new BoundedDuplexRelay(clock),
            clock: clock);

        using var blockingReadStream = new NeverCompletingReadStream();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var duplex = new TlsAuthenticatedDuplex(
            Guid.NewGuid(),
            socket,
            blockingReadStream,
            new X509Certificate2(pki.ClientAuthCert),
            "id-1",
            IPAddress.Loopback,
            50000,
            TransportKind.TcpTls,
            SslProtocols.Tls13,
            Stg1Constants.DirectTlsAlpn,
            handshakeElapsed: TimeSpan.FromSeconds(18));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await engine.HandleConnectionAsync(duplex, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"Expected immediate setup deadline expiry, took {sw.Elapsed}.");
    }

    private sealed class DisposalTrackingNetworkStream(Socket socket) : NetworkStream(socket, ownsSocket: false)
    {
        private int _disposeCount;
        public int DisposeCount => Volatile.Read(ref _disposeCount);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Interlocked.Increment(ref _disposeCount);
            }

            base.Dispose(disposing);
        }
    }

    private sealed class NeverCompletingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private sealed class CallbackDisposable(Action onDispose) : IDisposable
    {
        public void Dispose() => onDispose();
    }

    private static TrustConfig CreateTrust(FakePkiFixture pki) =>
        new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);

    private static RemoteCertificateValidationCallback ValidateTestServerCert(FakePkiFixture pki) =>
        TransportTestCertValidator.CreateRemoteCertificateCallback(pki);

    private static ListenerConfig CreateListenerConfig(string certFingerprint, string rootFingerprint, int port = 0) =>
        new(
            BindAddress: "127.0.0.1",
            Port: port,
            Transport: TransportKind.TcpTls,
            AllowedSourceCidrs: ["127.0.0.1/32"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, certFingerprint),
            Trust: new TrustConfig([rootFingerprint], RevocationModeSetting.Online));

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
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

    private static TlsTransportClientOptions CreateClientOptions(FakePkiFixture pki, X509Certificate2 clientCert) =>
        new()
        {
            CertificateResolver = _ => clientCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };
}

internal static class TransportTestCertValidator
{
    public static PeerCertificateValidationCallback CreateCallback(
        FakePkiFixture pki,
        IReadOnlyList<byte[]>? additionalCrls = null)
    {
        TunnelCertificateValidator validator = pki.CreateCertificateValidator(additionalCrls: additionalCrls);
        return (cert, chain, _, ctx) =>
        {
            IReadOnlyList<X509Certificate2>? intermediates = ExtractIntermediates(cert, chain);
            CertificateValidationResult result = validator.Validate(new CertificateValidationRequest(
                Certificate: cert,
                Role: ctx.IsServerSide ? CertificateValidationRole.Client : CertificateValidationRole.Server,
                Trust: ctx.Trust,
                ExpectedServerName: ctx.ExpectedServerName,
                IntermediateCertificates: intermediates,
                TrustedRootCertificatesOverride: [pki.RootCa]));
            return result.IsValid;
        };
    }

    public static RemoteCertificateValidationCallback CreateRemoteCertificateCallback(
        FakePkiFixture pki,
        TransportKind transport = TransportKind.TcpTls,
        IReadOnlyList<byte[]>? additionalCrls = null,
        bool isServerSide = false)
    {
        PeerCertificateValidationCallback callback = CreateCallback(pki, additionalCrls);
        return (_, cert, chain, errors) =>
        {
            if (cert is null)
            {
                return false;
            }

            using var x509 = new X509Certificate2(cert);
            var ctx = new PeerCertificateValidationContext(
                IsServerSide: isServerSide,
                ExpectedServerName: isServerSide ? null : "gateway.internal.example",
                Trust: new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online),
                RemoteAddress: IPAddress.Loopback,
                RemotePort: 0,
                Transport: transport);
            return callback(x509, chain, errors, ctx);
        };
    }

    private static List<X509Certificate2>? ExtractIntermediates(X509Certificate2? leafCertificate, X509Chain? chain)
    {
        if (leafCertificate is null || chain is null)
        {
            return null;
        }

        string leafFingerprint = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(leafCertificate);
        var seen = new HashSet<string>(StringComparer.Ordinal) { leafFingerprint };
        List<X509Certificate2>? intermediates = null;

        void TryAdd(X509Certificate2 candidate)
        {
            string fp = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(candidate);
            if (seen.Add(fp))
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
