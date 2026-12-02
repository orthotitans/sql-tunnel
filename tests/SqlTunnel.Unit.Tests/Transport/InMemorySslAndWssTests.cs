namespace SqlTunnel.Unit.Tests.Transport;

using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Security;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;
using SqlTunnel.Transport.Wss;
using Xunit;

public sealed class InMemorySslAndWssTests
{
    private static readonly LimitsConfig DefaultLimits = new();

    [Fact]
    public async Task RealSslStreamMutualTls_AlpnStg1AndHalfClose_SucceedsOverDuplexPipe()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

        var clientOptions = new TlsTransportClientOptions
        {
            CertificateResolver = _ => pki.ClientAuthCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

        var profile = new ProfileConfig(
            Id: "lab-gw",
            Label: "Lab",
            Host: "gateway.internal.example",
            Port: 7443,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
            Trust: trust);

        var alpn = new SslApplicationProtocol(Stg1Constants.DirectTlsAlpn);
        var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, 7443);

        Task<TlsHandshakeHelper.TlsSessionResult> serverTask = TlsHandshakeHelper.AuthenticateServerStreamAsync(
            serverPipe,
            remoteEndpoint,
            pki.GatewayServerCert,
            trust,
            DefaultLimits,
            TransportKind.TcpTls,
            alpn,
            serverOptions,
            abortOnTimeout: null,
            CancellationToken.None);

        Task<TlsHandshakeHelper.TlsSessionResult> clientTask = TlsHandshakeHelper.AuthenticateClientStreamAsync(
            clientPipe,
            remoteEndpoint,
            profile,
            pki.ClientAuthCert,
            DefaultLimits,
            TransportKind.TcpTls,
            alpn,
            clientOptions,
            abortOnTimeout: null,
            CancellationToken.None);

        await Task.WhenAll(serverTask, clientTask);
        TlsHandshakeHelper.TlsSessionResult serverSession = await serverTask;
        TlsHandshakeHelper.TlsSessionResult clientSession = await clientTask;

        await using SslStream serverSsl = serverSession.SslStream;
        await using SslStream clientSsl = clientSession.SslStream;

        Assert.Equal(pki.ClientAuthFingerprintSha256, TunnelCertificateValidator.GetNormalizedSha256Fingerprint(serverSession.PeerCertificate));
        Assert.Equal(pki.GatewayServerFingerprintSha256, TunnelCertificateValidator.GetNormalizedSha256Fingerprint(clientSession.PeerCertificate));
        Assert.Equal(Stg1Constants.DirectTlsAlpn, serverSession.NegotiatedApplicationProtocol);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, clientSession.NegotiatedApplicationProtocol);
        Assert.True(serverSession.NegotiatedProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);

        Task serverExchange = Task.Run(async () =>
        {
            Stg1ReadResult req = await Stg1WireCodec.ReadRequestAsync(serverSsl, CancellationToken.None);
            Assert.Equal(Stg1ReadOutcome.Success, req.Outcome);
            Assert.Equal("sql-a", req.Request!.RouteId);
            byte[] ackBytes = new byte[Stg1Constants.ResponseLength];
            Stg1WireCodec.EncodeResponse((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, ackBytes);
            await serverSsl.WriteAsync(ackBytes);
            await serverSsl.FlushAsync();

            byte[] buf = new byte[32];
            int total = 0;
            while (true)
            {
                int r = await serverSsl.ReadAsync(buf.AsMemory(total));
                if (r == 0)
                {
                    break;
                }

                total += r;
            }

            Assert.Equal("PING-SQL"u8.ToArray(), buf[..total]);
            await serverSsl.WriteAsync("PONG-SQL"u8.ToArray());
            await serverSsl.FlushAsync();
            await serverSsl.ShutdownAsync();
        });

        await clientSsl.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        await clientSsl.FlushAsync();
        (bool respOk, byte respStatus, byte respReason) = await Stg1WireCodec.ReadResponseAsync(clientSsl, CancellationToken.None);
        Assert.True(respOk);
        Assert.True(Stg1Constants.IsAck(respStatus, respReason));

        await clientSsl.WriteAsync("PING-SQL"u8.ToArray());
        await clientSsl.FlushAsync();
        await clientSsl.ShutdownAsync();

        byte[] pong = new byte[32];
        int pongRead = 0;
        while (true)
        {
            int r = await clientSsl.ReadAsync(pong.AsMemory(pongRead));
            if (r == 0)
            {
                break;
            }

            pongRead += r;
        }

        Assert.Equal("PONG-SQL"u8.ToArray(), pong[..pongRead]);
        await serverExchange;
    }

    [Fact]
    public async Task RealSslStreamWss_UpgradeBinaryFramingAndHalfClose_SucceedsOverDuplexPipe()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

        var serverOptions = new TlsTransportServerOptions
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

        var clientOptions = new TlsTransportClientOptions
        {
            CertificateResolver = _ => pki.ClientAuthCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

        var profile = new ProfileConfig(
            Id: "lab-wss",
            Label: "Lab WSS",
            Host: "gateway.internal.example",
            Port: 7443,
            Transport: TransportKind.WebSocket,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
            Trust: trust,
            WebSocketPath: Stg1Constants.WebSocketPath);

        var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, 7443);

        Task<TlsHandshakeHelper.TlsSessionResult> serverTlsTask = TlsHandshakeHelper.AuthenticateServerStreamAsync(
            serverPipe,
            remoteEndpoint,
            pki.GatewayServerCert,
            trust,
            DefaultLimits,
            TransportKind.WebSocket,
            requiredAlpn: null,
            serverOptions,
            abortOnTimeout: null,
            CancellationToken.None);

        Task<TlsHandshakeHelper.TlsSessionResult> clientTlsTask = TlsHandshakeHelper.AuthenticateClientStreamAsync(
            clientPipe,
            remoteEndpoint,
            profile,
            pki.ClientAuthCert,
            DefaultLimits,
            TransportKind.WebSocket,
            requiredAlpn: null,
            clientOptions,
            abortOnTimeout: null,
            CancellationToken.None);

        await Task.WhenAll(serverTlsTask, clientTlsTask);
        TlsHandshakeHelper.TlsSessionResult serverSession = await serverTlsTask;
        TlsHandshakeHelper.TlsSessionResult clientSession = await clientTlsTask;

        Task<WebSocket> serverWsTask = WssHttpUpgrade.AcceptServerWebSocketAsync(
            serverSession.SslStream,
            Stg1Constants.WebSocketPath,
            TimeSpan.FromSeconds(3),
            CancellationToken.None);

        Task<WebSocket> clientWsTask = WssHttpUpgrade.ConnectClientWebSocketAsync(
            clientSession.SslStream,
            profile.ExpectedServerName,
            profile.Port,
            Stg1Constants.WebSocketPath,
            TimeSpan.FromSeconds(3),
            CancellationToken.None);

        await Task.WhenAll(serverWsTask, clientWsTask);
        await using var serverFrameStream = new WssBinaryFrameStream(await serverWsTask, serverSession.SslStream);
        await using var clientFrameStream = new WssBinaryFrameStream(await clientWsTask, clientSession.SslStream);

        byte[] largePayload = new byte[100_000];
        Random.Shared.NextBytes(largePayload);
        byte[] reversePayload = "REVERSE-WSS-DRAIN"u8.ToArray();

        Task serverExchange = Task.Run(async () =>
        {
            Stg1ReadResult req = await Stg1WireCodec.ReadRequestAsync(serverFrameStream, CancellationToken.None);
            Assert.Equal(Stg1ReadOutcome.Success, req.Outcome);
            Assert.Equal("sql-a", req.Request!.RouteId);
            byte[] ackBytes = new byte[Stg1Constants.ResponseLength];
            Stg1WireCodec.EncodeResponse((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, ackBytes);
            await serverFrameStream.WriteAsync(ackBytes);
            await serverFrameStream.FlushAsync();

            using var ms = new MemoryStream();
            byte[] buf = new byte[16_384];
            while (true)
            {
                int r = await serverFrameStream.ReadAsync(buf);
                if (r == 0)
                {
                    break;
                }

                ms.Write(buf, 0, r);
            }

            Assert.Equal(largePayload, ms.ToArray());
            await serverFrameStream.WriteAsync(reversePayload);
            await serverFrameStream.CompleteWritesAsync(CancellationToken.None);
        });

        await clientFrameStream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        await clientFrameStream.FlushAsync();
        (bool ackOk, byte ackStatus, byte ackReason) = await Stg1WireCodec.ReadResponseAsync(clientFrameStream, CancellationToken.None);
        Assert.True(ackOk);
        Assert.True(Stg1Constants.IsAck(ackStatus, ackReason));

        await clientFrameStream.WriteAsync(largePayload);
        await clientFrameStream.CompleteWritesAsync(CancellationToken.None);

        using var rev = new MemoryStream();
        byte[] rbuf = new byte[64];
        while (true)
        {
            int r = await clientFrameStream.ReadAsync(rbuf);
            if (r == 0)
            {
                break;
            }

            rev.Write(rbuf, 0, r);
        }

        Assert.Equal(reversePayload, rev.ToArray());
        await serverExchange;
    }

    [Theory]
    [InlineData("/wrong/path", "sqltunnel.v1", null, "404")]
    [InlineData("/tunnel/v1", "wrong.proto", null, "400")]
    [InlineData("/tunnel/v1", "sqltunnel.v1", "https://evil.example", "403")]
    public async Task WssHttpUpgrade_RejectsWrongPath_WrongSubprotocol_AndCrossOrigin_OverDuplexPipe(
        string path,
        string subprotocol,
        string? originHeader,
        string expectedStatus)
    {
        (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

        Task<TransportException> serverTask = Assert.ThrowsAsync<TransportException>(() =>
            WssHttpUpgrade.AcceptServerWebSocketAsync(
                serverPipe,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None));

        string originLine = originHeader is not null ? $"Origin: {originHeader}\r\n" : string.Empty;
        string httpReq =
            $"GET {path} HTTP/1.1\r\n" +
            "Host: gateway.internal.example\r\n" +
            originLine +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            $"Sec-WebSocket-Protocol: {subprotocol}\r\n\r\n";

        await clientPipe.WriteAsync(Encoding.ASCII.GetBytes(httpReq));
        await clientPipe.FlushAsync();

        byte[] respBuf = new byte[512];
        int read = await clientPipe.ReadAsync(respBuf);
        string respText = Encoding.ASCII.GetString(respBuf, 0, read);
        Assert.Contains(expectedStatus, respText, StringComparison.Ordinal);

        await serverTask;
        await clientPipe.DisposeAsync();
        await serverPipe.DisposeAsync();
    }

    [Fact]
    public async Task WssHttpUpgrade_ConnectClientWebSocketAsync_BracketsIpv6LiteralHostHeader()
    {
        (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

        Task<WebSocket> clientTask = WssHttpUpgrade.ConnectClientWebSocketAsync(
            clientPipe,
            "::1",
            7443,
            Stg1Constants.WebSocketPath,
            TimeSpan.FromSeconds(3),
            CancellationToken.None);

        byte[] buf = new byte[2048];
        int total = 0;
        string requestText = string.Empty;
        while (!requestText.Contains("\r\n\r\n", StringComparison.Ordinal))
        {
            int read = await serverPipe.ReadAsync(buf.AsMemory(total));
            Assert.True(read > 0);
            total += read;
            requestText = Encoding.ASCII.GetString(buf, 0, total);
        }

        Assert.Contains("Host: [::1]:7443\r\n", requestText, StringComparison.Ordinal);

        await serverPipe.WriteAsync("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
        await serverPipe.FlushAsync();

        await Assert.ThrowsAsync<TransportException>(() => clientTask);

        await clientPipe.DisposeAsync();
        await serverPipe.DisposeAsync();
    }

    [Fact]
    public async Task RealSslStreamHandshake_ForwardsIntermediateCaChain_AndFailsClosedOnMissingOrUntrustedIntermediate()
    {
        using var pki = new FakePkiFixture();
        using IntermediateChainBundle missingChain = pki.CreateIntermediateChain(useUntrustedRoot: false);
        using IntermediateChainBundle validChain = pki.CreateIntermediateChain(useUntrustedRoot: false);
        using IntermediateChainBundle untrustedChain = pki.CreateIntermediateChain(useUntrustedRoot: true);

        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var profile = new ProfileConfig(
            Id: "lab-chain",
            Label: "Lab Intermediate Chain",
            Host: "gateway.internal.example",
            Port: 7443,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.ClientAuthFingerprintSha256),
            Trust: trust);

        var alpn = new SslApplicationProtocol(Stg1Constants.DirectTlsAlpn);
        var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, 7443);

        var clientOptions = new TlsTransportClientOptions
        {
            CertificateResolver = _ => pki.ClientAuthCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(
                pki,
                [missingChain.IntermediateCrlDer, validChain.IntermediateCrlDer, untrustedChain.IntermediateCrlDer])
        };

        // 1. Missing intermediate CA (never presented in handshake) -> fails closed.
        {
            (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();
            await using var serverSsl = new SslStream(
                serverPipe,
                leaveInnerStreamOpen: false,
                TransportTestCertValidator.CreateRemoteCertificateCallback(pki, isServerSide: true));

            Task serverTask = serverSsl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(
                    missingChain.ServerCert,
                    additionalCertificates: null,
                    offline: true),
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = [alpn]
            });

            ProfileConfig missingProfile = profile with { ExpectedServerName = "localhost" };
            TransportException ex = await Assert.ThrowsAsync<TransportException>(() =>
                TlsHandshakeHelper.AuthenticateClientStreamAsync(
                    clientPipe,
                    remoteEndpoint,
                    missingProfile,
                    pki.ClientAuthCert,
                    DefaultLimits,
                    TransportKind.TcpTls,
                    alpn,
                    clientOptions,
                    abortOnTimeout: null,
                    CancellationToken.None));

            Assert.Equal(ErrorCode.TlsValidationFailed, ex.ErrorCode);
            try
            {
                await serverTask;
            }
            catch (Exception ex2) when (ex2 is AuthenticationException or IOException)
            {
            }
        }

        // 2. Valid intermediate presented during TLS handshake -> succeeds when forwarded via X509Chain.
        {
            (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();
            await using var serverSsl = new SslStream(
                serverPipe,
                leaveInnerStreamOpen: false,
                TransportTestCertValidator.CreateRemoteCertificateCallback(pki, isServerSide: true));

            Task serverTask = serverSsl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(
                    validChain.ServerCert,
                    new X509Certificate2Collection { validChain.IntermediateCa },
                    offline: true),
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = [alpn]
            });

            TlsHandshakeHelper.TlsSessionResult clientSession = await TlsHandshakeHelper.AuthenticateClientStreamAsync(
                clientPipe,
                remoteEndpoint,
                profile,
                pki.ClientAuthCert,
                DefaultLimits,
                TransportKind.TcpTls,
                alpn,
                clientOptions,
                abortOnTimeout: null,
                CancellationToken.None);

            await serverTask;
            await using SslStream clientSsl = clientSession.SslStream;
            Assert.Equal(
                TunnelCertificateValidator.GetNormalizedSha256Fingerprint(validChain.ServerCert),
                TunnelCertificateValidator.GetNormalizedSha256Fingerprint(clientSession.PeerCertificate));
        }

        // 3. Untrusted intermediate CA presented during TLS handshake -> fails closed.
        {
            (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();
            await using var serverSsl = new SslStream(
                serverPipe,
                leaveInnerStreamOpen: false,
                TransportTestCertValidator.CreateRemoteCertificateCallback(pki, isServerSide: true));

            Task serverTask = serverSsl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(
                    untrustedChain.ServerCert,
                    new X509Certificate2Collection { untrustedChain.IntermediateCa },
                    offline: true),
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = [alpn]
            });

            TransportException ex = await Assert.ThrowsAsync<TransportException>(() =>
                TlsHandshakeHelper.AuthenticateClientStreamAsync(
                    clientPipe,
                    remoteEndpoint,
                    profile,
                    pki.ClientAuthCert,
                    DefaultLimits,
                    TransportKind.TcpTls,
                    alpn,
                    clientOptions,
                    abortOnTimeout: null,
                    CancellationToken.None));

            Assert.Equal(ErrorCode.TlsValidationFailed, ex.ErrorCode);
            try
            {
                await serverTask;
            }
            catch (Exception ex2) when (ex2 is AuthenticationException or IOException)
            {
            }
        }
    }

    [Theory]
    [InlineData("Forwarded: for=10.0.0.1;proto=https")]
    [InlineData("X-Forwarded-For: 10.0.0.1")]
    [InlineData("X-Forwarded-Host: evil.internal.example")]
    [InlineData("X-Forwarded-Proto: http")]
    [InlineData("x-forwarded-for: 127.0.0.1")]
    public async Task WssHttpUpgrade_RejectsUntrustedForwardingHeaders(string forwardingHeaderLine)
    {
        (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

        Task<TransportException> serverTask = Assert.ThrowsAsync<TransportException>(() =>
            WssHttpUpgrade.AcceptServerWebSocketAsync(
                serverPipe,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None));

        string httpReq =
            $"GET {Stg1Constants.WebSocketPath} HTTP/1.1\r\n" +
            "Host: gateway.internal.example\r\n" +
            $"{forwardingHeaderLine}\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n";

        await clientPipe.WriteAsync(Encoding.ASCII.GetBytes(httpReq));
        await clientPipe.FlushAsync();

        byte[] respBuf = new byte[512];
        int read = await clientPipe.ReadAsync(respBuf);
        string respText = Encoding.ASCII.GetString(respBuf, 0, read);
        Assert.Contains("400", respText, StringComparison.Ordinal);

        TransportException ex = await serverTask;
        Assert.Equal(ErrorCode.ProtocolInvalid, ex.ErrorCode);

        await clientPipe.DisposeAsync();
        await serverPipe.DisposeAsync();
    }

    [Fact]
    public async Task WssHttpUpgrade_SupportsOneByteFragmentedReads_AndImmediatePipelinedWebSocketFrames()
    {
        // 1. 1-byte fragmented reads on both server and client upgrade headers, plus WebSocket binary round-trip.
        {
            (Stream rawClientPipe, Stream rawServerPipe) = ConnectedDuplexStream.CreatePair();
            await using var clientStream = new FragmentedAndCountingStream(rawClientPipe, maxBytesPerRead: 1);
            await using var serverStream = new FragmentedAndCountingStream(rawServerPipe, maxBytesPerRead: 1);

            Task<WebSocket> serverWsTask = WssHttpUpgrade.AcceptServerWebSocketAsync(
                serverStream,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None);

            Task<WebSocket> clientWsTask = WssHttpUpgrade.ConnectClientWebSocketAsync(
                clientStream,
                "gateway.internal.example",
                7443,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None);

            await Task.WhenAll(serverWsTask, clientWsTask);
            await using var serverFrameStream = new WssBinaryFrameStream(await serverWsTask, serverStream);
            await using var clientFrameStream = new WssBinaryFrameStream(await clientWsTask, clientStream);

            byte[] msg = "FRAGMENTED-OK"u8.ToArray();
            await clientFrameStream.WriteAsync(msg);
            await clientFrameStream.CompleteWritesAsync(CancellationToken.None);

            using var ms = new MemoryStream();
            byte[] buf = new byte[32];
            while (true)
            {
                int r = await serverFrameStream.ReadAsync(buf);
                if (r == 0)
                {
                    break;
                }

                ms.Write(buf, 0, r);
            }

            Assert.Equal(msg, ms.ToArray());
            Assert.True(serverFrameStream.RemoteFinReceived);
            await serverFrameStream.CompleteWritesAsync(CancellationToken.None);
        }

        // 2. Client->Server pipelined: HTTP upgrade + masked WebSocket DATA + FIN frame sent in a SINGLE write.
        {
            (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();
            await using var countingServerPipe = new FragmentedAndCountingStream(serverPipe, maxBytesPerRead: 8192);

            Task<WebSocket> serverWsTask = WssHttpUpgrade.AcceptServerWebSocketAsync(
                countingServerPipe,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None);

            byte[] upgradeBytes = Encoding.ASCII.GetBytes(
                $"GET {Stg1Constants.WebSocketPath} HTTP/1.1\r\n" +
                "Host: gateway.internal.example:7443\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n");

            byte[] payload = "PIPELINED-C2S"u8.ToArray();
            byte[] dataFrame = CreateMaskedClientWebSocketBinaryFrame([Stg1Constants.WssDataFrameType, .. payload]);
            byte[] finFrame = CreateMaskedClientWebSocketBinaryFrame([Stg1Constants.WssFinFrameType]);
            byte[] combined = [.. upgradeBytes, .. dataFrame, .. finFrame];

            await clientPipe.WriteAsync(combined);
            await clientPipe.FlushAsync();

            await using var serverFrameStream = new WssBinaryFrameStream(await serverWsTask, countingServerPipe);

            // Drain 101 response from server on clientPipe.
            byte[] respBuf = new byte[512];
            _ = await clientPipe.ReadAsync(respBuf);

            byte[] readBuf = new byte[64];
            using var received = new MemoryStream();
            while (true)
            {
                int r = await serverFrameStream.ReadAsync(readBuf);
                if (r == 0)
                {
                    break;
                }

                received.Write(readBuf, 0, r);
            }

            Assert.Equal(payload, received.ToArray());
            Assert.True(serverFrameStream.RemoteFinReceived);
            await clientPipe.DisposeAsync();
        }

        // 3. Server->Client pipelined: HTTP 101 + unmasked WebSocket DATA + FIN frame sent in a SINGLE write.
        {
            (Stream clientPipe, Stream serverPipe) = ConnectedDuplexStream.CreatePair();

            Task<WebSocket> clientWsTask = WssHttpUpgrade.ConnectClientWebSocketAsync(
                clientPipe,
                "gateway.internal.example",
                7443,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None);

            byte[] reqBuf = new byte[2048];
            int reqTotal = 0;
            string reqText = string.Empty;
            while (!reqText.Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                int r = await serverPipe.ReadAsync(reqBuf.AsMemory(reqTotal));
                Assert.True(r > 0);
                reqTotal += r;
                reqText = Encoding.ASCII.GetString(reqBuf, 0, reqTotal);
            }

            string secKeyLine = reqText.Split("\r\n")
                .Single(l => l.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase));
            string secKey = secKeyLine[(secKeyLine.IndexOf(':') + 1)..].Trim();
#pragma warning disable CA5350 // RFC 6455 section 1.3 requires SHA-1 for Sec-WebSocket-Accept derivation.
            string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
#pragma warning restore CA5350

            byte[] responseBytes = Encoding.ASCII.GetBytes(
                "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                $"Sec-WebSocket-Accept: {accept}\r\n" +
                $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n");

            byte[] payload = "PIPELINED-S2C"u8.ToArray();
            byte[] dataFrame = CreateUnmaskedServerWebSocketBinaryFrame([Stg1Constants.WssDataFrameType, .. payload]);
            byte[] finFrame = CreateUnmaskedServerWebSocketBinaryFrame([Stg1Constants.WssFinFrameType]);
            byte[] combined = [.. responseBytes, .. dataFrame, .. finFrame];

            await serverPipe.WriteAsync(combined);
            await serverPipe.FlushAsync();

            await using var clientFrameStream = new WssBinaryFrameStream(await clientWsTask, clientPipe);
            byte[] readBuf = new byte[64];
            using var received = new MemoryStream();
            while (true)
            {
                int r = await clientFrameStream.ReadAsync(readBuf);
                if (r == 0)
                {
                    break;
                }

                received.Write(readBuf, 0, r);
            }

            Assert.Equal(payload, received.ToArray());
            Assert.True(clientFrameStream.RemoteFinReceived);
            await serverPipe.DisposeAsync();
        }
    }

    [Fact]
    public async Task WssHttpUpgrade_BufferedHeaderRead_UsesBatchedReads_AndRejectsOversizedHeaders()
    {
        // 1. Batched read count check (O(1) read instead of 1-byte-per-read loop).
        {
            byte[] upgradeBytes = Encoding.ASCII.GetBytes(
                $"GET {Stg1Constants.WebSocketPath} HTTP/1.1\r\n" +
                "Host: gateway.internal.example:7443\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n");

            await using var rawStream = new ReadBufferSinkStream(upgradeBytes);
            await using var countingStream = new FragmentedAndCountingStream(rawStream, maxBytesPerRead: 8192);
            using WebSocket ws = await WssHttpUpgrade.AcceptServerWebSocketAsync(
                countingStream,
                Stg1Constants.WebSocketPath,
                TimeSpan.FromSeconds(3),
                CancellationToken.None);

            Assert.Equal(1, countingStream.ReadCallCount);
            Assert.Equal(Stg1Constants.WebSocketSubprotocol, ws.SubProtocol);
            Assert.Contains("101 Switching Protocols", Encoding.ASCII.GetString(rawStream.WrittenBytes), StringComparison.Ordinal);
        }

        // 2. Oversized HTTP headers (> 8192 bytes without terminator) must fail closed.
        {
            byte[] oversized = new byte[9000];
            Array.Fill(oversized, (byte)'A');
            Encoding.ASCII.GetBytes($"GET {Stg1Constants.WebSocketPath} HTTP/1.1\r\nX-Pad: ").CopyTo(oversized, 0);

            await using var ms = new MemoryStream(oversized);
            TransportException ex = await Assert.ThrowsAsync<TransportException>(() =>
                WssHttpUpgrade.AcceptServerWebSocketAsync(
                    ms,
                    Stg1Constants.WebSocketPath,
                    TimeSpan.FromSeconds(3),
                    CancellationToken.None));

            Assert.Equal(ErrorCode.ProtocolInvalid, ex.ErrorCode);
        }
    }

    private static byte[] CreateMaskedClientWebSocketBinaryFrame(byte[] payload)
    {
        byte[] mask = [0x12, 0x34, 0x56, 0x78];
        byte[] frame = new byte[2 + 4 + payload.Length];
        frame[0] = 0x82; // FIN + Binary
        frame[1] = (byte)(0x80 | payload.Length);
        mask.CopyTo(frame, 2);
        for (int i = 0; i < payload.Length; i++)
        {
            frame[6 + i] = (byte)(payload[i] ^ mask[i % 4]);
        }

        return frame;
    }

    private static byte[] CreateUnmaskedServerWebSocketBinaryFrame(byte[] payload)
    {
        byte[] frame = new byte[2 + payload.Length];
        frame[0] = 0x82; // FIN + Binary
        frame[1] = (byte)payload.Length;
        payload.CopyTo(frame, 2);
        return frame;
    }

    private sealed class ReadBufferSinkStream(byte[] input) : Stream
    {
        private readonly MemoryStream _output = new();
        private int _offset;

        public byte[] WrittenBytes => _output.ToArray();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int remaining = input.Length - _offset;
            if (remaining <= 0 || buffer.IsEmpty)
            {
                return ValueTask.FromResult(0);
            }

            int copy = Math.Min(remaining, buffer.Length);
            input.AsSpan(_offset, copy).CopyTo(buffer.Span);
            _offset += copy;
            return ValueTask.FromResult(copy);
        }

        public override void Write(byte[] buffer, int offset, int count) => _output.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => _output.Write(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _output.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _output.WriteAsync(buffer, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _output.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await _output.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }
    }

    private sealed class FragmentedAndCountingStream(Stream inner, int maxBytesPerRead) : Stream
    {
        private int _readCallCount;
        public int ReadCallCount => Volatile.Read(ref _readCallCount);

        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _readCallCount);
            int capped = Math.Min(buffer.Length, maxBytesPerRead);
            return inner.ReadAsync(buffer[..capped], cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }
    }

    private sealed class ConnectedDuplexStream : Stream
    {
        private readonly PipeReader _reader;
        private readonly PipeWriter _writer;
        private Stream? _readStream;
        private int _disposed;

        private ConnectedDuplexStream(PipeReader reader, PipeWriter writer)
        {
            _reader = reader;
            _writer = writer;
        }

        public static (Stream Client, Stream Server) CreatePair()
        {
            var c2s = new Pipe();
            var s2c = new Pipe();
            return (
                new ConnectedDuplexStream(s2c.Reader, c2s.Writer),
                new ConnectedDuplexStream(c2s.Reader, s2c.Writer));
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => _writer.FlushAsync().AsTask().GetAwaiter().GetResult();
        public override Task FlushAsync(CancellationToken cancellationToken) => _writer.FlushAsync(cancellationToken).AsTask();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _readStream ??= _reader.AsStream(leaveOpen: false);
            return await _readStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _writer.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            await _writer.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _writer.Complete();
                _reader.Complete();
                _readStream?.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                await _writer.CompleteAsync().ConfigureAwait(false);
                await _reader.CompleteAsync().ConfigureAwait(false);
                if (_readStream is not null)
                {
                    await _readStream.DisposeAsync().ConfigureAwait(false);
                }
            }

            await base.DisposeAsync().ConfigureAwait(false);
        }
    }
}
