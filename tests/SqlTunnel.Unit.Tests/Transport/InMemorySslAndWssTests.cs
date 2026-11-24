namespace SqlTunnel.Unit.Tests.Transport;

using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Protocol;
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
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
        };

        var clientOptions = new TlsTransportClientOptions
        {
            CertificateResolver = _ => pki.ClientAuthCert,
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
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

        Assert.Equal(pki.ClientAuthFingerprintSha256, StrictCertificateValidator.GetSha256Fingerprint(serverSession.PeerCertificate));
        Assert.Equal(pki.GatewayServerFingerprintSha256, StrictCertificateValidator.GetSha256Fingerprint(clientSession.PeerCertificate));
        Assert.Equal(Stg1Constants.DirectTlsAlpn, serverSession.NegotiatedApplicationProtocol);
        Assert.Equal(Stg1Constants.DirectTlsAlpn, clientSession.NegotiatedApplicationProtocol);
        Assert.True(serverSession.NegotiatedProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);

        Task serverExchange = Task.Run(async () =>
        {
            Stg1Request req = await Stg1Codec.ReadRequestAsync(serverSsl);
            Assert.Equal("sql-a", req.RouteId);
            await Stg1Codec.WriteResponseAsync(serverSsl, Stg1Response.Ack);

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

        await Stg1Codec.WriteRequestAsync(clientSsl, new Stg1Request("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        Stg1Response resp = await Stg1Codec.ReadResponseAsync(clientSsl);
        Assert.True(resp.IsAck);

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
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
        };

        var clientOptions = new TlsTransportClientOptions
        {
            CertificateResolver = _ => pki.ClientAuthCert,
            PeerCertificateValidator = StrictCertificateValidator.Create(
                [pki.RootCa],
                cert => !pki.IsRevokedInTestCrl(cert))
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
            Stg1Request req = await Stg1Codec.ReadRequestAsync(serverFrameStream);
            Assert.Equal("sql-a", req.RouteId);
            await Stg1Codec.WriteResponseAsync(serverFrameStream, Stg1Response.Ack);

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

        await Stg1Codec.WriteRequestAsync(clientFrameStream, new Stg1Request("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        Stg1Response ack = await Stg1Codec.ReadResponseAsync(clientFrameStream);
        Assert.True(ack.IsAck);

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
