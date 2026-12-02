namespace SqlTunnel.Unit.Tests.Transport;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Protocol;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;
using SqlTunnel.Transport.Wss;
using Xunit;

public sealed class WssTransportTests
{
    private static readonly LimitsConfig DefaultLimits = new();
    private static readonly FeaturesConfig WssEnabledFeatures = new(WebSocket: true);
    private static readonly FeaturesConfig WssDisabledFeatures = FeaturesConfig.DefaultP0;

    [Fact]
    public void WssListenerAndConnector_AreStrictlyFeatureGated()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        ListenerConfig listenerConfig = CreateWssListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256);

        TransportException listenerEx = Assert.Throws<TransportException>(() =>
            new WssTransportListener("wss-disabled", listenerConfig, DefaultLimits, WssDisabledFeatures, CreateServerOptions(pki)));
        Assert.Equal(ErrorCode.FeatureDisabled, listenerEx.ErrorCode);
    }

    [Fact]
    public async Task WssConnector_WhenFeatureDisabled_FailsWithoutFallback()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var connector = new WssTransportConnector(DefaultLimits, WssDisabledFeatures, CreateClientOptions(pki, pki.ClientAuthCert));
        ProfileConfig profile = CreateWssProfileConfig(7443, pki.ClientAuthFingerprintSha256, trust);

        TransportException ex = await Assert.ThrowsAsync<TransportException>(
            () => connector.ConnectAsync(profile, IPAddress.Loopback, CancellationToken.None));
        Assert.Equal(ErrorCode.FeatureDisabled, ex.ErrorCode);
    }

    [Fact]
    public void WssListener_RejectsNonCanonicalPath()
    {
        using var pki = new FakePkiFixture();
        var badPathConfig = new ListenerConfig(
            BindAddress: "127.0.0.1",
            Port: 0,
            Transport: TransportKind.WebSocket,
            AllowedSourceCidrs: ["127.0.0.1/32"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, pki.GatewayServerFingerprintSha256),
            Trust: new TrustConfig([], RevocationModeSetting.Online),
            WebSocketPath: "/other/path");

        TransportException ex = Assert.Throws<TransportException>(() =>
            new WssTransportListener("wss-bad-path", badPathConfig, DefaultLimits, WssEnabledFeatures, CreateServerOptions(pki)));
        Assert.Equal(ErrorCode.InvalidConfig, ex.ErrorCode);
    }

    [Fact]
    public async Task WssListener_EnforcesMaxPendingPreTls_AndSkipsDoubleDrainOnDispose()
    {
        using var pki = new FakePkiFixture();
        var clock = new FakeClock();
        var rateLimiter = new SourceRateLimiter(clock, refillRatePerSecond: 10.0, burstCapacity: 10.0);
        var sessionRegistry = new SessionRegistry(maxSessions: 10, maxPending: 1, maxPerIdentity: 10, clock: clock, rateLimiter: rateLimiter);

        int validatorCalls = 0;
        var pendingRejected = new List<IPAddress>();
        var limits = new LimitsConfig(StopDrainSeconds: 5, HandshakeSeconds: 5);
        using var releaseDrainGate = new ManualResetEventSlim(true);
        using var enteredDrainGate = new ManualResetEventSlim(false);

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
            TryAdmitPendingConnection = ip =>
            {
                if (!releaseDrainGate.IsSet)
                {
                    enteredDrainGate.Set();
                    releaseDrainGate.Wait(TimeSpan.FromSeconds(5));
                    return null;
                }

                return sessionRegistry.TryReservePending(ip, out IDisposable? lease) ? lease : null;
            },
            OnPendingRejected = ip => pendingRejected.Add(ip)
        };

        var listener = new WssTransportListener(
            "wss-pending",
            CreateWssListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            limits,
            WssEnabledFeatures,
            serverOptions);

        await listener.StartAsync((_, _) => Task.CompletedTask, CancellationToken.None);
        IPEndPoint endpoint = listener.BoundEndpoint!;

        using var stalled = new TcpClient();
        await stalled.ConnectAsync(IPAddress.Loopback, endpoint.Port);

        DateTimeOffset waitDeadline = DateTimeOffset.UtcNow.AddSeconds(2);
        while (sessionRegistry.PendingCount < 1 && DateTimeOffset.UtcNow < waitDeadline)
        {
            await Task.Delay(10);
        }

        Assert.Equal(1, sessionRegistry.PendingCount);

        using (var excess = new TcpClient())
        {
            await excess.ConnectAsync(IPAddress.Loopback, endpoint.Port);
            byte[] buf = new byte[1];
            try
            {
                int r = await excess.GetStream().ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(0, r);
            }
            catch (IOException)
            {
            }
        }

        Assert.Equal(0, validatorCalls);
        Assert.Contains(IPAddress.Loopback, pendingRejected);

        stalled.Close();
        DateTimeOffset releaseDeadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (sessionRegistry.PendingCount > 0 && DateTimeOffset.UtcNow < releaseDeadline)
        {
            await Task.Delay(10);
        }

        // Now force StopAsync to time out while AcceptLoop is blocked in TryAdmitPendingConnection, and verify DisposeAsync does not double-wait.
        releaseDrainGate.Reset();
        using var drainStalled = new TcpClient();
        await drainStalled.ConnectAsync(IPAddress.Loopback, endpoint.Port);
        Assert.True(enteredDrainGate.Wait(TimeSpan.FromSeconds(2)));

        using var shortStopCts = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listener.StopAsync(shortStopCts.Token));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await listener.DisposeAsync();
        sw.Stop();

        releaseDrainGate.Set();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"WssTransportListener.DisposeAsync took {sw.Elapsed}.");
    }

    /// <summary>
    /// Requires a host without local TCP loopback TLS MITM inspection (e.g., clean Windows CI runner).
    /// </summary>
    [Fact]
    [Trait("Category", "CleanLoopbackTls")]
    public async Task LoopbackWssMutualTls_RoundTripsMultiChunkPayload_AndHalfClose()
    {
        using var pki = new FakePkiFixture();
        TrustConfig trust = new([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        await using var listener = new WssTransportListener(
            "wss-main",
            CreateWssListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            DefaultLimits,
            WssEnabledFeatures,
            CreateServerOptions(pki));

        byte[] largePayload = new byte[100_000];
        Random.Shared.NextBytes(largePayload);
        byte[] reversePayload = "REVERSE-WSS-DRAIN"u8.ToArray();

        var serverDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await listener.StartAsync(async (duplex, ct) =>
        {
            var tlsDuplex = Assert.IsType<TlsAuthenticatedDuplex>(duplex);
            Assert.Equal(TransportKind.WebSocket, tlsDuplex.Transport);
            Assert.Equal(Stg1Constants.WebSocketSubprotocol, tlsDuplex.NegotiatedApplicationProtocol);
            Assert.Equal(pki.ClientAuthFingerprintSha256, tlsDuplex.PeerFingerprintSha256);

            Stg1ReadResult req = await Stg1WireCodec.ReadRequestAsync(tlsDuplex.Stream, ct);
            Assert.Equal(Stg1ReadOutcome.Success, req.Outcome);
            Assert.Equal("sql-a", req.Request!.RouteId);
            byte[] ack = new byte[Stg1Constants.ResponseLength];
            Stg1WireCodec.EncodeResponse((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, ack);
            await tlsDuplex.Stream.WriteAsync(ack, ct);
            await tlsDuplex.Stream.FlushAsync(ct);

            using var received = new MemoryStream();
            byte[] buf = new byte[16_384];
            while (true)
            {
                int read = await tlsDuplex.Stream.ReadAsync(buf, ct);
                if (read == 0)
                {
                    break;
                }

                received.Write(buf, 0, read);
            }

            Assert.Equal(largePayload, received.ToArray());

            await tlsDuplex.Stream.WriteAsync(reversePayload, ct);
            await tlsDuplex.CompleteWritesAsync(ct);
            await tlsDuplex.DisposeAsync();
            serverDone.TrySetResult();
        }, CancellationToken.None);

        var connector = new WssTransportConnector(DefaultLimits, WssEnabledFeatures, CreateClientOptions(pki, pki.ClientAuthCert));
        ProfileConfig profile = CreateWssProfileConfig(listener.BoundEndpoint!.Port, pki.ClientAuthFingerprintSha256, trust);

        await using IAuthenticatedDuplex clientDuplexBase = await connector.ConnectAsync(
            profile,
            IPAddress.Loopback,
            CancellationToken.None);

        var clientDuplex = Assert.IsType<TlsAuthenticatedDuplex>(clientDuplexBase);
        Assert.Equal(TransportKind.WebSocket, clientDuplex.Transport);
        Assert.Equal(Stg1Constants.WebSocketSubprotocol, clientDuplex.NegotiatedApplicationProtocol);
        Assert.True(clientDuplex.NegotiatedProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
        Assert.Equal(pki.GatewayServerFingerprintSha256, clientDuplex.PeerFingerprintSha256);

        await clientDuplex.Stream.WriteAsync(Stg1WireCodec.EncodeRequest("sql-a", Stg1GoldenVectors.SampleCorrelationId));
        await clientDuplex.Stream.FlushAsync();
        (bool ackOk, byte ackStatus, byte ackReason) = await Stg1WireCodec.ReadResponseAsync(clientDuplex.Stream, CancellationToken.None);
        Assert.True(ackOk);
        Assert.True(Stg1Constants.IsAck(ackStatus, ackReason));

        await clientDuplex.Stream.WriteAsync(largePayload);
        await clientDuplex.CompleteWritesAsync(CancellationToken.None);

        using var reverseReceived = new MemoryStream();
        byte[] rbuf = new byte[64];
        while (true)
        {
            int read = await clientDuplex.Stream.ReadAsync(rbuf);
            if (read == 0)
            {
                break;
            }

            reverseReceived.Write(rbuf, 0, read);
        }

        Assert.Equal(reversePayload, reverseReceived.ToArray());
        await serverDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task WssListener_EnforcesMandatoryMutualTls_RejectsMissingClientCert()
    {
        using var pki = new FakePkiFixture();
        await using var listener = new WssTransportListener(
            "wss-mtls",
            CreateWssListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            DefaultLimits,
            WssEnabledFeatures,
            CreateServerOptions(pki));

        bool acceptedAny = false;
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
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            });

            byte[] req = Encoding.ASCII.GetBytes(
                "GET /tunnel/v1 HTTP/1.1\r\nHost: gateway.internal.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sqltunnel.v1\r\n\r\n");
            await ssl.WriteAsync(req);
            byte[] resp = new byte[128];
            int read = await ssl.ReadAsync(resp);
            if (read == 0)
            {
                throw new IOException("Closed by server.");
            }
        });

        Assert.False(acceptedAny);
    }

    /// <summary>
    /// Requires a host without local TCP loopback TLS MITM inspection (e.g., clean Windows CI runner).
    /// </summary>
    [Theory]
    [Trait("Category", "CleanLoopbackTls")]
    [InlineData("/wrong/path", "sqltunnel.v1", null, "404")]
    [InlineData("/tunnel/v1", "wrong.proto", null, "400")]
    [InlineData("/tunnel/v1", "sqltunnel.v1", "https://evil.example", "403")]
    public async Task WssListener_RejectsWrongPath_WrongSubprotocol_AndCrossOrigin(
        string path,
        string subprotocol,
        string? originHeader,
        string expectedStatus)
    {
        using var pki = new FakePkiFixture();
        await using var listener = new WssTransportListener(
            "wss-upgrade-reject",
            CreateWssListenerConfig(pki.GatewayServerFingerprintSha256, pki.RootCaFingerprintSha256),
            DefaultLimits,
            WssEnabledFeatures,
            CreateServerOptions(pki));

        bool acceptedAny = false;
        await listener.StartAsync((_, _) =>
        {
            acceptedAny = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, listener.BoundEndpoint!.Port);
        await using var ssl = new SslStream(tcp.GetStream(), false, ValidateTestServerCert(pki));
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "gateway.internal.example",
            ClientCertificates = new X509CertificateCollection { pki.ClientAuthCert },
            LocalCertificateSelectionCallback = (_, _, _, _, _) => pki.ClientAuthCert,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
        });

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

        await ssl.WriteAsync(Encoding.ASCII.GetBytes(httpReq));
        await ssl.FlushAsync();

        byte[] respBuf = new byte[512];
        int read = await ssl.ReadAsync(respBuf);
        string respText = Encoding.ASCII.GetString(respBuf, 0, read);
        Assert.Contains(expectedStatus, respText, StringComparison.Ordinal);
        Assert.False(acceptedAny);
    }

    [Fact]
    public async Task WssBinaryFrameStream_ReassemblesFragmentedMessageWithinCap()
    {
        var ws = new FakeReceiveWebSocket();
        byte[] part1 = [Stg1Constants.WssDataFrameType, 0x11, 0x22];
        byte[] part2 = [0x33, 0x44, 0x55];
        ws.EnqueueFragment(WebSocketMessageType.Binary, part1, endOfMessage: false);
        ws.EnqueueFragment(WebSocketMessageType.Binary, part2, endOfMessage: true);
        ws.EnqueueFragment(WebSocketMessageType.Binary, Stg1GoldenVectors.WssFinFrameBytes, endOfMessage: true);

        await using var stream = new WssBinaryFrameStream(ws);
        byte[] output = new byte[16];
        int n1 = await stream.ReadAsync(output);
        Assert.Equal(5, n1);
        Assert.Equal(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55 }, output[..n1]);

        int n2 = await stream.ReadAsync(output);
        Assert.Equal(0, n2);
        Assert.True(stream.RemoteFinReceived);
    }

    [Fact]
    public async Task WssBinaryFrameStream_RejectsInvalidFrames_Oversize_Text_DataAfterFin_AndPrematureClose()
    {
        // 1. Invalid opcode 0x02
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Binary, [0x02, 0x01], endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            Stg1ProtocolException ex = await Assert.ThrowsAsync<Stg1ProtocolException>(
                () => stream.ReadAsync(new byte[16]).AsTask());
            Assert.Equal(ErrorCode.ProtocolInvalid, ex.ErrorCode);
        }

        // 2. Empty DATA frame [0x00]
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Binary, [Stg1Constants.WssDataFrameType], endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            await Assert.ThrowsAsync<Stg1ProtocolException>(() => stream.ReadAsync(new byte[16]).AsTask());
        }

        // 3. Non-empty FIN frame [0x01, 0xAA]
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Binary, [Stg1Constants.WssFinFrameType, 0xAA], endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            await Assert.ThrowsAsync<Stg1ProtocolException>(() => stream.ReadAsync(new byte[16]).AsTask());
        }

        // 4. Oversize > 32768 payload bytes
        {
            var ws = new FakeReceiveWebSocket();
            byte[] oversized = new byte[Stg1Constants.WssMaxFrameLength + 1];
            oversized[0] = Stg1Constants.WssDataFrameType;
            ws.EnqueueFragment(WebSocketMessageType.Binary, oversized, endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            await Assert.ThrowsAsync<Stg1ProtocolException>(() => stream.ReadAsync(new byte[64]).AsTask());
        }

        // 5. Text frame
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Text, "hello"u8.ToArray(), endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            await Assert.ThrowsAsync<Stg1ProtocolException>(() => stream.ReadAsync(new byte[16]).AsTask());
        }

        // 6. Data after FIN
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Binary, Stg1GoldenVectors.WssFinFrameBytes, endOfMessage: true);
            ws.EnqueueFragment(WebSocketMessageType.Binary, Stg1GoldenVectors.CreateWssDataFrame([0x42]), endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            Assert.Equal(0, await stream.ReadAsync(new byte[16]));
            await Assert.ThrowsAsync<Stg1ProtocolException>(() => stream.ReadAsync(new byte[16]).AsTask());
        }

        // 7. WebSocket Close before FIN aborts incomplete SQL stream
        {
            var ws = new FakeReceiveWebSocket();
            ws.EnqueueFragment(WebSocketMessageType.Close, [], endOfMessage: true);
            await using var stream = new WssBinaryFrameStream(ws);
            await Assert.ThrowsAsync<IOException>(() => stream.ReadAsync(new byte[16]).AsTask());
        }
    }

    [Fact]
    public async Task WssBinaryFrameStream_ConcurrentWriteCompleteWritesAndDisposeAsync_NeverThrowsSemaphoreDisposedOrDeadlocks()
    {
        for (int iteration = 0; iteration < 40; iteration++)
        {
            var ws = new SlowBlockingSendWebSocket();
            var stream = new WssBinaryFrameStream(ws);

            byte[] payload = new byte[128];
            Random.Shared.NextBytes(payload);

            using var startGate = new ManualResetEventSlim(false);
            Task writeTask1 = Task.Run(async () =>
            {
                startGate.Wait();
                for (int i = 0; i < 4; i++)
                {
                    try
                    {
                        await stream.WriteAsync(payload);
                    }
                    catch (Exception ex) when (ex is ObjectDisposedException or IOException or OperationCanceledException or WebSocketException or InvalidOperationException)
                    {
                        // Concurrent disposal/abort may reject the stream/socket write itself,
                        // and concurrent CompleteWritesAsync may send FIN before WriteAsync enters the lock,
                        // but must never fail inside SemaphoreSlim disposal.
                        Assert.DoesNotContain("SemaphoreSlim", ex.Message, StringComparison.OrdinalIgnoreCase);
                        if (ex is ObjectDisposedException ode)
                        {
                            Assert.DoesNotContain("Semaphore", ode.ObjectName ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                        }
                        else if (ex is InvalidOperationException ioe)
                        {
                            Assert.Contains("after FIN", ioe.Message, StringComparison.Ordinal);
                        }

                        break;
                    }
                }
            });

            Task writeTask2 = Task.Run(async () =>
            {
                startGate.Wait();
                try
                {
                    await stream.CompleteWritesAsync(CancellationToken.None);
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException or WebSocketException)
                {
                }
            });

            Task readTask = Task.Run(async () =>
            {
                startGate.Wait();
                byte[] buf = new byte[64];
                try
                {
                    _ = await stream.ReadAsync(buf);
                }
                catch (Exception ex) when (ex is ObjectDisposedException or IOException or OperationCanceledException)
                {
                }
            });

            Task disposeTask = Task.Run(async () =>
            {
                startGate.Wait();
                await Task.Delay(iteration % 3);
                if ((iteration & 1) == 0)
                {
                    await stream.DisposeAsync();
                }
                else
                {
                    stream.Dispose();
                }
            });

            startGate.Set();
            await Task.WhenAll(writeTask1, writeTask2, readTask, disposeTask).WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task TlsAuthenticatedDuplex_WithWssBinaryFrameStream_ConcurrentAbortAndDispose_CompletesWithoutRace()
    {
        for (int iteration = 0; iteration < 30; iteration++)
        {
            using var ws = new SlowBlockingSendWebSocket();
            var frameStream = new WssBinaryFrameStream(ws);
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            var duplex = new TlsAuthenticatedDuplex(
                Guid.NewGuid(),
                socket,
                frameStream,
                peerCertificate: null,
                peerIdentityId: "id-wss",
                IPAddress.Loopback,
                7443,
                TransportKind.WebSocket,
                SslProtocols.Tls13,
                Stg1Constants.WebSocketSubprotocol,
                completeWritesOverride: frameStream.CompleteWritesAsync);

            byte[] payload = "WSS-STRESS"u8.ToArray();
            using var startGate = new ManualResetEventSlim(false);

            Task writeTask = Task.Run(async () =>
            {
                startGate.Wait();
                try
                {
                    await duplex.Stream.WriteAsync(payload);
                    await duplex.CompleteWritesAsync(CancellationToken.None);
                }
                catch (Exception ex) when (ex is ObjectDisposedException or IOException or OperationCanceledException or WebSocketException)
                {
                    if (ex is ObjectDisposedException ode)
                    {
                        Assert.DoesNotContain("Semaphore", ode.ObjectName ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                    }
                }
            });

            Task readTask = Task.Run(async () =>
            {
                startGate.Wait();
                byte[] buf = new byte[32];
                try
                {
                    _ = await duplex.Stream.ReadAsync(buf);
                }
                catch (Exception ex) when (ex is ObjectDisposedException or IOException or OperationCanceledException)
                {
                }
            });

            Task abortTask = Task.Run(() =>
            {
                startGate.Wait();
                duplex.Abort();
            });

            Task disposeTask = Task.Run(async () =>
            {
                startGate.Wait();
                await Task.Delay(iteration % 2);
                await duplex.DisposeAsync();
            });

            startGate.Set();
            await Task.WhenAll(writeTask, readTask, abortTask, disposeTask).WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    private static ListenerConfig CreateWssListenerConfig(string certFingerprint, string rootFingerprint) =>
        new(
            BindAddress: "127.0.0.1",
            Port: 0,
            Transport: TransportKind.WebSocket,
            AllowedSourceCidrs: ["127.0.0.1/32"],
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, certFingerprint),
            Trust: new TrustConfig([rootFingerprint], RevocationModeSetting.Online),
            WebSocketPath: Stg1Constants.WebSocketPath);

    private static ProfileConfig CreateWssProfileConfig(int port, string certFingerprint, TrustConfig trust) =>
        new(
            Id: "lab-wss",
            Label: "Lab WSS Gateway",
            Host: "gateway.internal.example",
            Port: port,
            Transport: TransportKind.WebSocket,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, certFingerprint),
            Trust: trust,
            WebSocketPath: Stg1Constants.WebSocketPath);

    private static RemoteCertificateValidationCallback ValidateTestServerCert(FakePkiFixture pki) =>
        TransportTestCertValidator.CreateRemoteCertificateCallback(pki, TransportKind.WebSocket);

    private static TlsTransportServerOptions CreateServerOptions(FakePkiFixture pki) =>
        new()
        {
            CertificateResolver = _ => pki.GatewayServerCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

    private static TlsTransportClientOptions CreateClientOptions(FakePkiFixture pki, X509Certificate2 clientCert) =>
        new()
        {
            CertificateResolver = _ => clientCert,
            PeerCertificateValidator = TransportTestCertValidator.CreateCallback(pki)
        };

    private sealed class SlowBlockingSendWebSocket : WebSocket
    {
        private readonly CancellationTokenSource _abortCts = new();
        private WebSocketState _state = WebSocketState.Open;
        private int _disposed;

        public override WebSocketCloseStatus? CloseStatus => null;
        public override string? CloseStatusDescription => null;
        public override WebSocketState State => _state;
        public override string? SubProtocol => Stg1Constants.WebSocketSubprotocol;

        public override void Abort()
        {
            _state = WebSocketState.Aborted;
            if (Volatile.Read(ref _disposed) == 0)
            {
                try
                {
                    _abortCts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            _state = WebSocketState.Closed;
            Abort();
            return Task.CompletedTask;
        }

        public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            _state = WebSocketState.CloseSent;
            return Task.CompletedTask;
        }

        public override void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _state = WebSocketState.Closed;
                try
                {
                    _abortCts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                _abortCts.Dispose();
            }
        }

        public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override async ValueTask<ValueWebSocketReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _abortCts.Token);
            await Task.Delay(Timeout.Infinite, linked.Token).ConfigureAwait(false);
            return new ValueWebSocketReceiveResult(0, WebSocketMessageType.Close, true);
        }

        public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken) =>
            SendAsync(buffer.AsMemory(), messageType, endOfMessage, cancellationToken).AsTask();

        public override async ValueTask SendAsync(ReadOnlyMemory<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(_state == WebSocketState.Closed, this);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _abortCts.Token);
            await Task.Delay(2, linked.Token).ConfigureAwait(false);
        }
    }

    private sealed class FakeReceiveWebSocket : WebSocket
    {
        private readonly Queue<(WebSocketMessageType Type, byte[] Payload, bool EndOfMessage)> _frames = new();
        private WebSocketState _state = WebSocketState.Open;

        public void EnqueueFragment(WebSocketMessageType type, byte[] payload, bool endOfMessage) =>
            _frames.Enqueue((type, payload, endOfMessage));

        public override WebSocketCloseStatus? CloseStatus => null;
        public override string? CloseStatusDescription => null;
        public override WebSocketState State => _state;
        public override string? SubProtocol => Stg1Constants.WebSocketSubprotocol;

        public override void Abort() => _state = WebSocketState.Aborted;

        public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            _state = WebSocketState.Closed;
            return Task.CompletedTask;
        }

        public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            _state = WebSocketState.CloseSent;
            return Task.CompletedTask;
        }

        public override void Dispose() => _state = WebSocketState.Closed;

        public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override ValueTask<ValueWebSocketReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            if (_frames.Count == 0)
            {
                _state = WebSocketState.CloseReceived;
                return ValueTask.FromResult(new ValueWebSocketReceiveResult(0, WebSocketMessageType.Close, true));
            }

            (WebSocketMessageType type, byte[] payload, bool endOfMessage) = _frames.Dequeue();
            if (type == WebSocketMessageType.Close)
            {
                _state = WebSocketState.CloseReceived;
                return ValueTask.FromResult(new ValueWebSocketReceiveResult(0, WebSocketMessageType.Close, true));
            }

            int toCopy = Math.Min(buffer.Length, payload.Length);
            payload.AsSpan(0, toCopy).CopyTo(buffer.Span);
            return ValueTask.FromResult(new ValueWebSocketReceiveResult(toCopy, type, endOfMessage));
        }

        public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }
}
