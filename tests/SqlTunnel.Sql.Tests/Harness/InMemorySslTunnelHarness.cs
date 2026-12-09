namespace SqlTunnel.Sql.Tests.Harness;

using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;

internal sealed class SqlTunnelLoopbackHarness : IAsyncDisposable
{
    private readonly FakePkiFixture _pki;
    private readonly ConcurrentBag<Task> _gatewayTasks = [];
    private readonly ConcurrentBag<InMemorySslDuplex> _activeClientDuplexes = [];
    private readonly ConcurrentBag<InMemorySslDuplex> _activeGatewayDuplexes = [];
    private readonly List<byte[]> _capturedClientToTargetChunks = [];
    private readonly List<byte[]> _capturedTargetToClientChunks = [];
    private readonly Lock _captureLock = new();
    private readonly bool _captureWireBytes;
    private readonly bool _useInvalidClientCert;

    private int _tunnelConnectionsOpened;
    private int _disposed;

    public SqlTunnelLoopbackHarness(
        int targetPort,
        string routeId = "sql-a",
        string bindAddress = "127.0.0.1",
        int localPort = 0,
        bool captureWireBytes = false,
        bool useInvalidClientCert = false,
        LimitsConfig? limits = null,
        RelayOptions? relayOptions = null)
    {
        _pki = new FakePkiFixture();
        _captureWireBytes = captureWireBytes;
        _useInvalidClientCert = useInvalidClientCert;

        LimitsConfig effectiveLimits = limits ?? new LimitsConfig();
        RouteId = routeId;

        GatewayRoutes = new RouteRegistry();
        GatewayBreakers = new CircuitBreakerRegistry();
        GatewaySessions = new SessionRegistry(
            effectiveLimits.MaxSessions,
            effectiveLimits.MaxPending,
            effectiveLimits.MaxPerIdentity,
            routeRegistry: GatewayRoutes);
        GatewayPolicy = new PolicyEngine(GatewaySessions, GatewayRoutes, GatewayBreakers);
        GatewayLogs = new StructuredLogEventStore();

        ClientRoutes = new RouteRegistry();
        ClientSessions = new SessionRegistry(
            effectiveLimits.MaxSessions,
            effectiveLimits.MaxPending,
            effectiveLimits.MaxPerIdentity,
            routeRegistry: ClientRoutes);
        ClientLogs = new StructuredLogEventStore();

        var trust = new TrustConfig([_pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var route = new RouteConfig(
            routeId,
            $"Route {routeId}",
            RouteEnvironment.Test,
            "127.0.0.1",
            targetPort,
            ["127.0.0.1/32"],
            Enabled: true,
            Protected: false);

        var gatewayConfig = new GatewayConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-sql-lab",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admins", "Operators"),
            Limits = effectiveLimits,
            Logging = new LoggingConfig(),
            Features = new FeaturesConfig(RouteQuota: true, ConnectionStrings: true, MarsQualified: true),
            Listener = new ListenerConfig(
                "127.0.0.1",
                7443,
                TransportKind.TcpTls,
                ["127.0.0.1/32"],
                new CertificateRef(CertificateStoreLocation.CurrentUser, _pki.GatewayServerFingerprintSha256),
                trust),
            Routes = [route],
            Identities =
            [
                new IdentityConfig("id-sql-lab", true, [_pki.ClientAuthFingerprintSha256], [routeId])
            ],
            ProbeIntervalSeconds = 60
        };

        GatewayPolicy.Publish(gatewayConfig, generation: 1);

        var dialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        GatewayEngine = new GatewayForwardingEngine(
            GatewayPolicy,
            GatewaySessions,
            GatewayRoutes,
            GatewayBreakers,
            dialer,
            new BoundedDuplexRelay(),
            logStore: GatewayLogs,
            options: new GatewayForwardingOptions
            {
                RelayOptions = relayOptions
            });

        var profile = new ProfileConfig(
            Id: "gw-sql-lab",
            Label: "SQL Lab Gateway",
            Host: "gateway.internal.example",
            Port: 7443,
            Transport: TransportKind.TcpTls,
            ExpectedServerName: "gateway.internal.example",
            Certificate: new CertificateRef(CertificateStoreLocation.CurrentUser, _pki.ClientAuthFingerprintSha256),
            Trust: trust);

        var mapping = new MappingConfig(
            Id: "map-sql-lab",
            Label: "SQL Lab Mapping",
            Environment: RouteEnvironment.Test,
            ProfileId: profile.Id,
            RouteId: routeId,
            BindAddress: bindAddress,
            LocalPort: localPort,
            Enabled: true,
            SqlExpectedServerName: "sql-a.internal.example");

        ClientConfig = new ClientConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "cl-sql-lab",
            Management = new ManagementConfig(false, "127.0.0.1", 8788, "Admins", "Operators"),
            Limits = effectiveLimits,
            Logging = new LoggingConfig(),
            Features = new FeaturesConfig(Ipv6: bindAddress == "::1", ConnectionStrings: true, MarsQualified: true),
            LocalTrustAccepted = true,
            Profiles = [profile],
            Mappings = [mapping]
        };

        var connector = new InMemoryMutualTlsConnector(this, trust);
        ClientEngine = new ClientForwardingEngine(
            connector,
            ClientRoutes,
            new BoundedDuplexRelay(),
            dnsResolver: new StaticLoopbackDnsResolver(),
            sessionRegistry: ClientSessions,
            logStore: ClientLogs,
            options: new ClientForwardingOptions
            {
                RelayOptions = relayOptions
            });
    }

    public string RouteId { get; }
    public FakePkiFixture Pki => _pki;
    public ClientConfig ClientConfig { get; }
    public PolicyEngine GatewayPolicy { get; }
    public SessionRegistry GatewaySessions { get; }
    public RouteRegistry GatewayRoutes { get; }
    public CircuitBreakerRegistry GatewayBreakers { get; }
    public StructuredLogEventStore GatewayLogs { get; }
    public GatewayForwardingEngine GatewayEngine { get; }
    public SessionRegistry ClientSessions { get; }
    public RouteRegistry ClientRoutes { get; }
    public StructuredLogEventStore ClientLogs { get; }
    public ClientForwardingEngine ClientEngine { get; }

    public int TunnelConnectionsOpened => Volatile.Read(ref _tunnelConnectionsOpened);
    public SslProtocols? LastNegotiatedTlsProtocol { get; private set; }
    public string? LastNegotiatedAlpn { get; private set; }
    public IPEndPoint LocalEndpoint { get; private set; } = new(IPAddress.Loopback, 0);

    public async Task<IPEndPoint> StartAsync(CancellationToken cancellationToken = default)
    {
        await ClientEngine.StartAsync(ClientConfig, cancellationToken);
        IPEndPoint? bound = ClientEngine.GetBoundEndpoint("map-sql-lab");
        LocalEndpoint = bound ?? throw new InvalidOperationException("ClientForwardingEngine did not bind local mapping.");
        return LocalEndpoint;
    }

    public void AbortActiveTunnels()
    {
        foreach (InMemorySslDuplex duplex in _activeClientDuplexes)
        {
            duplex.Abort();
        }

        foreach (InMemorySslDuplex duplex in _activeGatewayDuplexes)
        {
            duplex.Abort();
        }
    }

    public byte[] GetCapturedClientToTargetBytes()
    {
        lock (_captureLock)
        {
            return Concat(_capturedClientToTargetChunks);
        }
    }

    public byte[] GetCapturedTargetToClientBytes()
    {
        lock (_captureLock)
        {
            return Concat(_capturedTargetToClientChunks);
        }
    }

    public async Task WaitForAllSessionsSettledAsync(TimeSpan? timeout = null)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.Add(timeout ?? TimeSpan.FromSeconds(5));
        while ((GatewaySessions.ActiveCount > 0 || ClientSessions.ActiveCount > 0 || ClientEngine.ActiveConnectionCount > 0) &&
               DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(15);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await ClientEngine.DisposeAsync();
        if (!_gatewayTasks.IsEmpty)
        {
            try
            {
                await Task.WhenAll(_gatewayTasks).WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (TimeoutException)
            {
                AbortActiveTunnels();
            }
            catch (OperationCanceledException)
            {
            }
        }

        GatewayLogs.Dispose();
        ClientLogs.Dispose();
        _pki.Dispose();
    }

    private async Task<IAuthenticatedDuplex> ConnectMutualTlsAsync(
        ProfileConfig profile,
        TrustConfig trust,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _tunnelConnectionsOpened);
        (ConnectedDuplexStream clientPipe, ConnectedDuplexStream serverPipe) = ConnectedDuplexStream.CreatePair();

        var tunnelValidator = new TunnelCertificateValidator(
            revocationChecker: new FakePkiRevocationChecker(_pki));

        var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, profile.Port);
        var alpn = new SslApplicationProtocol(Stg1Constants.DirectTlsAlpn);

        var serverSsl = new SslStream(
            serverPipe,
            leaveInnerStreamOpen: false,
            (_, cert, chain, _) =>
            {
                X509Certificate2? typed = cert as X509Certificate2 ?? (cert is not null ? new X509Certificate2(cert) : null);
                try
                {
                    var req = new CertificateValidationRequest(
                        typed,
                        CertificateValidationRole.Client,
                        trust,
                        TrustedRootCertificatesOverride: [_pki.RootCa]);
                    return tunnelValidator.Validate(req).IsValid;
                }
                finally
                {
                    if (typed is not null && !ReferenceEquals(typed, cert))
                    {
                        typed.Dispose();
                    }
                }
            });

        var clientSsl = new SslStream(
            clientPipe,
            leaveInnerStreamOpen: false,
            (_, cert, chain, _) =>
            {
                X509Certificate2? typed = cert as X509Certificate2 ?? (cert is not null ? new X509Certificate2(cert) : null);
                try
                {
                    var req = new CertificateValidationRequest(
                        typed,
                        CertificateValidationRole.Server,
                        trust,
                        ExpectedServerName: profile.ExpectedServerName,
                        TrustedRootCertificatesOverride: [_pki.RootCa]);
                    return tunnelValidator.Validate(req).IsValid;
                }
                finally
                {
                    if (typed is not null && !ReferenceEquals(typed, cert))
                    {
                        typed.Dispose();
                    }
                }
            });

        X509Certificate2 selectedClientCert = _useInvalidClientCert ? _pki.UntrustedClientCert : _pki.ClientAuthCert;

        var serverAuthOptions = new SslServerAuthenticationOptions
        {
            ServerCertificateContext = SslStreamCertificateContext.Create(_pki.GatewayServerCert, null, offline: true),
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck, // Custom CRL check executed in TunnelCertificateValidator
            ApplicationProtocols = [alpn]
        };

        var clientAuthOptions = new SslClientAuthenticationOptions
        {
            TargetHost = profile.ExpectedServerName,
            ClientCertificates = [selectedClientCert],
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck, // Custom CRL check executed in TunnelCertificateValidator
            ApplicationProtocols = [alpn],
            LocalCertificateSelectionCallback = (_, _, _, _, _) => selectedClientCert
        };

        try
        {
            Task serverAuth = serverSsl.AuthenticateAsServerAsync(serverAuthOptions, cancellationToken);
            Task clientAuth = clientSsl.AuthenticateAsClientAsync(clientAuthOptions, cancellationToken);
            await Task.WhenAll(serverAuth, clientAuth);
        }
        catch
        {
            await serverSsl.DisposeAsync();
            await clientSsl.DisposeAsync();
            throw;
        }

        if (!serverSsl.IsMutuallyAuthenticated || serverSsl.RemoteCertificate is null ||
            !clientSsl.IsAuthenticated || clientSsl.RemoteCertificate is null)
        {
            await serverSsl.DisposeAsync();
            await clientSsl.DisposeAsync();
            throw new AuthenticationException("Mutual TLS authentication did not complete.");
        }

        if (serverSsl.NegotiatedApplicationProtocol != alpn || clientSsl.NegotiatedApplicationProtocol != alpn)
        {
            await serverSsl.DisposeAsync();
            await clientSsl.DisposeAsync();
            throw new AuthenticationException("Required ALPN sqltunnel/1 was not negotiated.");
        }

        LastNegotiatedTlsProtocol = clientSsl.SslProtocol;
        LastNegotiatedAlpn = clientSsl.NegotiatedApplicationProtocol.ToString();

        var serverPeerCert = new X509Certificate2(serverSsl.RemoteCertificate);
        var clientPeerCert = new X509Certificate2(clientSsl.RemoteCertificate);

        Stream gwWrappedStream = _captureWireBytes
            ? new WireObservingStream(serverSsl, RecordUp, RecordDown)
            : serverSsl;

        var gatewayDuplex = new InMemorySslDuplex(
            serverSsl,
            gwWrappedStream,
            serverPipe,
            serverPeerCert,
            "id-sql-lab",
            remoteEndpoint,
            serverSsl.SslProtocol);

        var clientDuplex = new InMemorySslDuplex(
            clientSsl,
            clientSsl,
            clientPipe,
            clientPeerCert,
            "gateway",
            remoteEndpoint,
            clientSsl.SslProtocol);

        _activeGatewayDuplexes.Add(gatewayDuplex);
        _activeClientDuplexes.Add(clientDuplex);

        _gatewayTasks.Add(GatewayEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None));
        return clientDuplex;

        void RecordUp(ReadOnlySpan<byte> bytes)
        {
            lock (_captureLock)
            {
                _capturedClientToTargetChunks.Add(bytes.ToArray());
            }
        }

        void RecordDown(ReadOnlySpan<byte> bytes)
        {
            lock (_captureLock)
            {
                _capturedTargetToClientChunks.Add(bytes.ToArray());
            }
        }
    }

    private static byte[] Concat(List<byte[]> chunks)
    {
        int total = 0;
        foreach (byte[] c in chunks)
        {
            total += c.Length;
        }

        byte[] all = new byte[total];
        int pos = 0;
        foreach (byte[] c in chunks)
        {
            Buffer.BlockCopy(c, 0, all, pos, c.Length);
            pos += c.Length;
        }

        return all;
    }

    private sealed class StaticLoopbackDnsResolver : IDnsResolver
    {
        public Task<IPAddress[]> ResolveAsync(string canonicalHost, CancellationToken cancellationToken) =>
            Task.FromResult(new[] { IPAddress.Loopback });
    }

    private sealed class InMemoryMutualTlsConnector(SqlTunnelLoopbackHarness owner, TrustConfig trust) : ITransportConnector
    {
        public Task<IAuthenticatedDuplex> ConnectAsync(
            ProfileConfig profile,
            IPAddress? resolvedGatewayAddress,
            CancellationToken cancellationToken)
        {
            _ = resolvedGatewayAddress;
            return owner.ConnectMutualTlsAsync(profile, trust, cancellationToken);
        }
    }

    private sealed class WireObservingStream(
        SslStream inner,
        Action<ReadOnlySpan<byte>> onInboundFromClient,
        Action<ReadOnlySpan<byte>> onOutboundToClient) : Stream
    {
        private readonly byte[] _stg1HeaderPrefix = new byte[Stg1Constants.MagicLength + 2];
        private int _stg1HeaderBytesSeen;
        private int _stg1RequestRemaining = -1;
        private int _stg1ResponseRemaining = Stg1Constants.ResponseLength;

        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = await inner.ReadAsync(buffer, cancellationToken);
            if (n > 0)
            {
                // Skip initial STG1 request header so captured bytes contain exact SQL/TDS bytes relayed.
                ReadOnlySpan<byte> span = buffer.Span[..n];
                int offset = 0;

                if (_stg1RequestRemaining < 0)
                {
                    int needHeader = _stg1HeaderPrefix.Length - _stg1HeaderBytesSeen;
                    int takeHeader = Math.Min(needHeader, n);
                    span[..takeHeader].CopyTo(_stg1HeaderPrefix.AsSpan(_stg1HeaderBytesSeen));
                    _stg1HeaderBytesSeen += takeHeader;
                    offset += takeHeader;

                    if (_stg1HeaderBytesSeen == _stg1HeaderPrefix.Length)
                    {
                        int routeLen = (_stg1HeaderPrefix[4] << 8) | _stg1HeaderPrefix[5];
                        _stg1RequestRemaining = routeLen + Stg1Constants.CorrelationIdLength;
                    }
                }

                if (_stg1RequestRemaining > 0 && offset < n)
                {
                    int skip = Math.Min(_stg1RequestRemaining, n - offset);
                    _stg1RequestRemaining -= skip;
                    offset += skip;
                }

                if (_stg1RequestRemaining == 0 && offset < n)
                {
                    onInboundFromClient(span[offset..]);
                }
            }

            return n;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await inner.WriteAsync(buffer, cancellationToken);
            ReadOnlySpan<byte> span = buffer.Span;
            if (_stg1ResponseRemaining > 0)
            {
                int skip = Math.Min(_stg1ResponseRemaining, span.Length);
                _stg1ResponseRemaining -= skip;
                if (span.Length > skip)
                {
                    onOutboundToClient(span[skip..]);
                }
            }
            else if (span.Length > 0)
            {
                onOutboundToClient(span);
            }
        }
    }

    internal sealed class InMemorySslDuplex : IAuthenticatedDuplex
    {
        private readonly SslStream _sslStream;
        private readonly Stream _exposedStream;
        private readonly ConnectedDuplexStream _rawStream;
        private readonly X509Certificate2 _peerCert;
        private int _disposed;

        public InMemorySslDuplex(
            SslStream sslStream,
            Stream exposedStream,
            ConnectedDuplexStream rawStream,
            X509Certificate2 peerCert,
            string? peerIdentityId,
            IPEndPoint remoteEndPoint,
            SslProtocols negotiatedProtocol)
        {
            ConnectionId = Guid.NewGuid();
            _sslStream = sslStream;
            _exposedStream = exposedStream;
            _rawStream = rawStream;
            _peerCert = peerCert;
            PeerIdentityId = peerIdentityId;
            PeerFingerprintSha256 = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(peerCert);
            RemoteAddress = remoteEndPoint.Address;
            RemotePort = remoteEndPoint.Port;
            Transport = TransportKind.TcpTls;
            NegotiatedProtocol = negotiatedProtocol;
        }

        public Guid ConnectionId { get; }
        public string? PeerIdentityId { get; }
        public string? PeerFingerprintSha256 { get; }
        public IPAddress RemoteAddress { get; }
        public int RemotePort { get; }
        public TransportKind Transport { get; }
        public SslProtocols NegotiatedProtocol { get; }
        public Stream Stream => _exposedStream;

        public async Task CompleteWritesAsync(CancellationToken cancellationToken)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            try
            {
                await _sslStream.ShutdownAsync().WaitAsync(cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
            }
        }

        public void Abort()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            _rawStream.Abort();
            try
            {
                _sslStream.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            _peerCert.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                await _sslStream.DisposeAsync();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }

            await _rawStream.DisposeAsync();
            _peerCert.Dispose();
        }
    }

    internal sealed class ConnectedDuplexStream : Stream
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

        public static (ConnectedDuplexStream Client, ConnectedDuplexStream Server) CreatePair()
        {
            var options = new PipeOptions(
                pauseWriterThreshold: 256 * 1024,
                resumeWriterThreshold: 128 * 1024,
                useSynchronizationContext: false);

            var c2s = new Pipe(options);
            var s2c = new Pipe(options);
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
            if (Volatile.Read(ref _disposed) != 0)
            {
                return 0;
            }

            _readStream ??= _reader.AsStream(leaveOpen: false);
            return await _readStream.ReadAsync(buffer, cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            FlushResult result = await _writer.WriteAsync(buffer, cancellationToken);
            if (result.IsCanceled || result.IsCompleted)
            {
                throw new IOException("Duplex pipe writer completed.");
            }
        }

        public void Abort()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            _reader.CancelPendingRead();
            _writer.CancelPendingFlush();
            _writer.Complete(new IOException("Transport connection aborted."));
            _reader.Complete(new IOException("Transport connection aborted."));
            _readStream?.Dispose();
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
                await _writer.CompleteAsync();
                await _reader.CompleteAsync();
                if (_readStream is not null)
                {
                    await _readStream.DisposeAsync();
                }
            }

            await base.DisposeAsync();
        }
    }

    private sealed class FakePkiRevocationChecker(FakePkiFixture pki) : ICertificateRevocationChecker
    {
        public RevocationCheckResult CheckRevocation(
            X509Certificate2 leafCertificate,
            IReadOnlyList<X509Certificate2> chainCertificates,
            TrustConfig trustConfig)
        {
            _ = chainCertificates;
            _ = trustConfig;
            return pki.IsRevokedInTestCrl(leafCertificate)
                ? new RevocationCheckResult(RevocationCheckOutcome.Revoked, "Certificate is revoked in fake PKI CRL.")
                : new RevocationCheckResult(RevocationCheckOutcome.Good);
        }
    }
}
