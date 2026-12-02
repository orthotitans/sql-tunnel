namespace SqlTunnel.Performance.Tests;

using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;

internal sealed class PerformanceTunnelHarness : IAsyncDisposable
{
    public const string DefaultRouteId = "sql-perf";
    private static readonly SslApplicationProtocol TunnelAlpn = new(Stg1Constants.DirectTlsAlpn);

    private readonly FakePkiFixture _pki;
    private readonly bool _ownsPki;
    private readonly X509Certificate2[] _clientCerts;
    private readonly string[] _identityIds;
    private readonly string[] _identityFingerprints;
    private readonly SslStreamCertificateContext _serverCertificateContext;
    private readonly TunnelCertificateValidator _certificateValidator;
    private readonly TrustConfig _trustConfig;
    private readonly TcpListener _echoListener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _echoAcceptTask;
    private readonly ConcurrentDictionary<long, Task> _echoClientTasks = new();
    private readonly ConcurrentDictionary<long, Task> _gatewayConnectionTasks = new();
    private long _nextTaskId;
    private long _mtlsHandshakesCompleted;
    private int _disposed;

    private PerformanceTunnelHarness(
        FakePkiFixture pki,
        bool ownsPki,
        X509Certificate2[] clientCerts,
        string[] identityIds,
        string[] identityFingerprints,
        SslStreamCertificateContext serverCertificateContext,
        TunnelCertificateValidator certificateValidator,
        TrustConfig trustConfig,
        TcpListener echoListener,
        IPEndPoint echoEndpoint,
        IReadOnlyList<string> routeIds,
        PolicyEngine policyEngine,
        SessionRegistry sessionRegistry,
        RouteRegistry routeRegistry,
        CircuitBreakerRegistry circuitBreakerRegistry,
        GatewayForwardingEngine gatewayEngine,
        ClientForwardingEngine clientEngine,
        ClientConfig clientConfig,
        IReadOnlyDictionary<string, IPEndPoint> mappingEndpoints)
    {
        _pki = pki;
        _ownsPki = ownsPki;
        _clientCerts = clientCerts;
        _identityIds = identityIds;
        _identityFingerprints = identityFingerprints;
        _serverCertificateContext = serverCertificateContext;
        _certificateValidator = certificateValidator;
        _trustConfig = trustConfig;
        _echoListener = echoListener;
        EchoEndpoint = echoEndpoint;
        RouteIds = routeIds;
        PolicyEngine = policyEngine;
        SessionRegistry = sessionRegistry;
        RouteRegistry = routeRegistry;
        CircuitBreakerRegistry = circuitBreakerRegistry;
        GatewayEngine = gatewayEngine;
        ClientEngine = clientEngine;
        ClientConfig = clientConfig;
        MappingEndpoints = mappingEndpoints;
        _echoAcceptTask = RunEchoAcceptLoopAsync(_cts.Token);
    }

    public IPEndPoint EchoEndpoint { get; }

    public IReadOnlyList<string> RouteIds { get; }

    public PolicyEngine PolicyEngine { get; }

    public SessionRegistry SessionRegistry { get; }

    public RouteRegistry RouteRegistry { get; }

    public CircuitBreakerRegistry CircuitBreakerRegistry { get; }

    public GatewayForwardingEngine GatewayEngine { get; }

    public ClientForwardingEngine ClientEngine { get; }

    public ClientConfig ClientConfig { get; }

    public IReadOnlyDictionary<string, IPEndPoint> MappingEndpoints { get; }

    public SslProtocols? LastNegotiatedTlsProtocol { get; private set; }

    public string? LastNegotiatedAlpn { get; private set; }

    public long MtlsHandshakesCompleted => Volatile.Read(ref _mtlsHandshakesCompleted);

    public int ActiveTrackedGatewayTaskCount => _gatewayConnectionTasks.Count;

    public int ActiveTrackedEchoTaskCount => _echoClientTasks.Count;

    public static async Task<PerformanceTunnelHarness> CreateAsync(
        int maxSessions = 100,
        int maxPending = 200,
        int maxPerIdentity = 20,
        int identityCount = 1,
        int routeCount = 1,
        RelayOptions? relayOptions = null,
        ILogEventStore? logStore = null,
        FakePkiFixture? sharedPki = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(identityCount, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(routeCount, 1);

        bool ownsPki = sharedPki is null;
        FakePkiFixture pki = sharedPki ?? new FakePkiFixture();
        var trustConfig = new TrustConfig([pki.RootCaFingerprintSha256], RevocationModeSetting.Online);
        var serverCertRef = new CertificateRef(CertificateStoreLocation.CurrentUser, pki.GatewayServerFingerprintSha256);
        var serverCertContext = SslStreamCertificateContext.Create(pki.GatewayServerCert, additionalCertificates: null, offline: true);
        var certificateValidator = new TunnelCertificateValidator(
            revocationChecker: new CrlCertificateRevocationChecker(pki.CrlDer));

        var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start(backlog: Math.Max(128, maxSessions + 64));
        var echoEndpoint = (IPEndPoint)echoListener.LocalEndpoint;

        var routeIds = new List<string>(routeCount);
        var gwRoutes = new List<RouteConfig>(routeCount);
        for (int r = 0; r < routeCount; r++)
        {
            string routeId = r == 0 ? DefaultRouteId : $"{DefaultRouteId}-{r + 1}";
            routeIds.Add(routeId);
            gwRoutes.Add(new RouteConfig(
                routeId,
                $"SQL Perf Echo Target {r + 1}",
                RouteEnvironment.Test,
                "127.0.0.1",
                echoEndpoint.Port,
                ["127.0.0.1/32"],
                Enabled: true,
                Protected: false));
        }

        var clientCerts = new X509Certificate2[identityCount];
        var identityIds = new string[identityCount];
        var identityFingerprints = new string[identityCount];
        var identities = new List<IdentityConfig>(identityCount);
        var profiles = new List<ProfileConfig>(identityCount);
        var profileIdentityIndex = new Dictionary<string, int>(StringComparer.Ordinal);

        for (int i = 0; i < identityCount; i++)
        {
            X509Certificate2 clientCert = i == 0
                ? pki.ClientAuthCert
                : CreateAdditionalClientCert(pki.RootCa, $"workstation-{i + 1:D2}.internal.example");

            string identityId = $"id-{i + 1}";
            string fingerprint = FakePkiFixture.GetSha256Fingerprint(clientCert);
            string profileId = $"gw-profile-{i + 1}";

            clientCerts[i] = clientCert;
            identityIds[i] = identityId;
            identityFingerprints[i] = fingerprint;
            profileIdentityIndex[profileId] = i;

            identities.Add(new IdentityConfig(identityId, true, [fingerprint], routeIds));
            profiles.Add(new ProfileConfig(
                profileId,
                $"Gateway Profile {i + 1}",
                "127.0.0.1",
                7443,
                TransportKind.TcpTls,
                "gateway.internal.example",
                new CertificateRef(CertificateStoreLocation.CurrentUser, fingerprint),
                trustConfig));
        }

        int mappingCount = Math.Max(identityCount, routeCount);
        var mappings = new List<MappingConfig>(mappingCount);
        for (int m = 0; m < mappingCount; m++)
        {
            int identityIndex = m % identityCount;
            int routeIndex = m % routeCount;
            mappings.Add(new MappingConfig(
                $"map-{m + 1}",
                $"SQL Perf Mapping {m + 1}",
                RouteEnvironment.Test,
                profiles[identityIndex].Id,
                routeIds[routeIndex],
                "127.0.0.1",
                0,
                true));
        }

        var limits = new LimitsConfig(
            MaxSessions: maxSessions,
            MaxPending: maxPending,
            MaxPerIdentity: maxPerIdentity,
            AcceptBacklog: Math.Max(128, maxSessions + 64),
            HandshakeSeconds: 10,
            RequestSeconds: 5,
            TargetConnectSeconds: 10,
            ClientSetupSeconds: 20,
            GatewaySetupSeconds: 18,
            HalfCloseDrainSeconds: 5,
            StopDrainSeconds: 5);

        var features = new FeaturesConfig(
            MultipleGateways: identityCount > 1);

        var gwConfig = new GatewayConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-perf",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admin", "Operator"),
            Limits = limits,
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig("127.0.0.1", 7443, TransportKind.TcpTls, ["127.0.0.1/32"], serverCertRef, trustConfig),
            Routes = gwRoutes,
            Identities = identities,
            ProbeIntervalSeconds = 60
        };

        var clientConfig = new ClientConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "cl-perf",
            Management = new ManagementConfig(false, "127.0.0.1", 8788, "Admin", "Operator"),
            Limits = limits,
            Logging = new LoggingConfig(),
            Features = features,
            LocalTrustAccepted = true,
            Profiles = profiles,
            Mappings = mappings
        };

        var gwRouteRegistry = new RouteRegistry();
        var gwBreaker = new CircuitBreakerRegistry(enabled: false);
        var gwSessionRegistry = new SessionRegistry(maxSessions: maxSessions, maxPending: maxPending, maxPerIdentity: maxPerIdentity, routeRegistry: gwRouteRegistry);
        var gwPolicyEngine = new PolicyEngine(gwSessionRegistry, gwRouteRegistry, gwBreaker);
        gwPolicyEngine.Publish(gwConfig, generation: 1);

        var gwDialer = new PolicyCheckedTargetDialer(options: new TargetDialOptions { AllowLoopbackTargets = true });
        var gwRelay = new BoundedDuplexRelay();
        var gwOptions = new GatewayForwardingOptions
        {
            RelayOptions = relayOptions,
            CredentialRevalidationInterval = TimeSpan.FromMinutes(10)
        };
        var gwEngine = new GatewayForwardingEngine(
            gwPolicyEngine,
            gwSessionRegistry,
            gwRouteRegistry,
            gwBreaker,
            gwDialer,
            gwRelay,
            logStore: logStore,
            options: gwOptions);

        PerformanceTunnelHarness? harnessRef = null;
        var connector = new LoopbackDuplexConnector(async (profile, _, ct) =>
        {
            PerformanceTunnelHarness owner = harnessRef
                ?? throw new InvalidOperationException("Harness not initialized.");
            int idIndex = profileIdentityIndex[profile.Id];
            (IAuthenticatedDuplex clientDuplex, IAuthenticatedDuplex gatewayDuplex) =
                await owner.CreateMutualTlsPairAsync(idIndex, profile.ExpectedServerName, ct).ConfigureAwait(false);

            owner.TrackTask(
                owner._gatewayConnectionTasks,
                () => gwEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None));

            return clientDuplex;
        });

        var clientRouteRegistry = new RouteRegistry();
        clientRouteRegistry.SyncFromConfig(clientConfig);
        var clientOptions = new ClientForwardingOptions
        {
            RelayOptions = relayOptions
        };
        var clientEngine = new ClientForwardingEngine(
            connector,
            clientRouteRegistry,
            new BoundedDuplexRelay(),
            logStore: logStore,
            options: clientOptions);

        var endpoints = new Dictionary<string, IPEndPoint>(mappingCount, StringComparer.Ordinal);
        harnessRef = new PerformanceTunnelHarness(
            pki,
            ownsPki,
            clientCerts,
            identityIds,
            identityFingerprints,
            serverCertContext,
            certificateValidator,
            trustConfig,
            echoListener,
            echoEndpoint,
            routeIds,
            gwPolicyEngine,
            gwSessionRegistry,
            gwRouteRegistry,
            gwBreaker,
            gwEngine,
            clientEngine,
            clientConfig,
            endpoints);

        await clientEngine.StartAsync(clientConfig, cancellationToken).ConfigureAwait(false);

        foreach (MappingConfig mapping in mappings)
        {
            IPEndPoint? bound = await WaitForBoundEndpointAsync(clientEngine, mapping.Id, cancellationToken).ConfigureAwait(false);
            if (bound is null)
            {
                await harnessRef.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException($"Client mapping '{mapping.Id}' failed to bind within timeout.");
            }

            endpoints[mapping.Id] = bound;
        }

        return harnessRef;
    }

    public IPEndPoint GetMappingEndpoint(int index = 0) => MappingEndpoints[$"map-{index + 1}"];

    public string GetIdentityFingerprint(int identityIndex = 0) => _identityFingerprints[identityIndex];

    public Task<(IAuthenticatedDuplex Client, IAuthenticatedDuplex Gateway)> CreateMutualTlsPairAsync(
        int identityIndex = 0,
        string expectedServerName = "gateway.internal.example",
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(identityIndex);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(identityIndex, _clientCerts.Length);
        return CreateMutualTlsPairCoreAsync(identityIndex, expectedServerName, cancellationToken);
    }

    public static async Task<Socket> ConnectNoDelayAsync(IPEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };
        await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        return socket;
    }

    public static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException($"Unexpected EOF after {offset} of {buffer.Length} bytes.");
            }

            offset += read;
        }
    }

    public static async Task CloseSocketGracefullyAsync(Socket socket, Stream stream, CancellationToken cancellationToken = default)
    {
        try
        {
            socket.Shutdown(SocketShutdown.Send);
            byte[] drain = new byte[256];
            while (true)
            {
                int read = await stream.ReadAsync(drain, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
            }
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async Task WaitForAllSessionsClosedAsync(TimeSpan timeout)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.Add(timeout);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (SessionRegistry.ActiveCount == 0 &&
                ClientEngine.ActiveConnectionCount == 0 &&
                _gatewayConnectionTasks.IsEmpty &&
                _echoClientTasks.IsEmpty)
            {
                return;
            }

            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await ClientEngine.DisposeAsync().ConfigureAwait(false);
        await _cts.CancelAsync().ConfigureAwait(false);

        try
        {
            _echoListener.Stop();
        }
        catch (SocketException)
        {
        }

        try
        {
            await _echoAcceptTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        Task[] gwTasks = [.. _gatewayConnectionTasks.Values];
        if (gwTasks.Length > 0)
        {
            try
            {
                await Task.WhenAll(gwTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        Task[] echoTasks = [.. _echoClientTasks.Values];
        if (echoTasks.Length > 0)
        {
            try
            {
                await Task.WhenAll(echoTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }

        _cts.Dispose();

        for (int i = 1; i < _clientCerts.Length; i++)
        {
            _clientCerts[i].Dispose();
        }

        if (_ownsPki)
        {
            _pki.Dispose();
        }
    }

    private async Task<(IAuthenticatedDuplex Client, IAuthenticatedDuplex Gateway)> CreateMutualTlsPairCoreAsync(
        int identityIndex,
        string expectedServerName,
        CancellationToken cancellationToken)
    {
        (ConnectedDuplexStream clientPipe, ConnectedDuplexStream serverPipe) = ConnectedDuplexStream.CreatePair();
        var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, 7443);

        var serverSsl = new SslStream(
            serverPipe,
            leaveInnerStreamOpen: false,
            (_, cert, chain, _) =>
            {
                X509Certificate2? typed = cert as X509Certificate2 ?? (cert is not null ? new X509Certificate2(cert) : null);
                try
                {
                    if (typed is null)
                    {
                        return false;
                    }

                    CertificateValidationResult result = _certificateValidator.Validate(new CertificateValidationRequest(
                        Certificate: typed,
                        Role: CertificateValidationRole.Client,
                        Trust: _trustConfig,
                        IntermediateCertificates: ExtractIntermediates(chain),
                        TrustedRootCertificatesOverride: [_pki.RootCa]));
                    return result.IsValid;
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
                    if (typed is null)
                    {
                        return false;
                    }

                    CertificateValidationResult result = _certificateValidator.Validate(new CertificateValidationRequest(
                        Certificate: typed,
                        Role: CertificateValidationRole.Server,
                        Trust: _trustConfig,
                        ExpectedServerName: expectedServerName,
                        IntermediateCertificates: ExtractIntermediates(chain),
                        TrustedRootCertificatesOverride: [_pki.RootCa]));
                    return result.IsValid;
                }
                finally
                {
                    if (typed is not null && !ReferenceEquals(typed, cert))
                    {
                        typed.Dispose();
                    }
                }
            });

        X509Certificate2 clientCert = _clientCerts[identityIndex];
        var serverAuthOptions = new SslServerAuthenticationOptions
        {
            ServerCertificateContext = _serverCertificateContext,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = [TunnelAlpn]
        };

        var clientAuthOptions = new SslClientAuthenticationOptions
        {
            TargetHost = expectedServerName,
            ClientCertificates = [clientCert],
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = [TunnelAlpn],
            LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCert
        };

        try
        {
            Task serverAuth = serverSsl.AuthenticateAsServerAsync(serverAuthOptions, cancellationToken);
            Task clientAuth = clientSsl.AuthenticateAsClientAsync(clientAuthOptions, cancellationToken);
            await Task.WhenAll(serverAuth, clientAuth).ConfigureAwait(false);
        }
        catch
        {
            await serverSsl.DisposeAsync().ConfigureAwait(false);
            await clientSsl.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        if (!serverSsl.IsMutuallyAuthenticated || serverSsl.RemoteCertificate is null ||
            !clientSsl.IsAuthenticated || clientSsl.RemoteCertificate is null)
        {
            await serverSsl.DisposeAsync().ConfigureAwait(false);
            await clientSsl.DisposeAsync().ConfigureAwait(false);
            throw new AuthenticationException("Mutual TLS authentication did not complete.");
        }

        if (serverSsl.SslProtocol is not (SslProtocols.Tls12 or SslProtocols.Tls13) ||
            clientSsl.SslProtocol is not (SslProtocols.Tls12 or SslProtocols.Tls13))
        {
            await serverSsl.DisposeAsync().ConfigureAwait(false);
            await clientSsl.DisposeAsync().ConfigureAwait(false);
            throw new AuthenticationException($"Disallowed TLS protocol negotiated: {clientSsl.SslProtocol}.");
        }

        if (serverSsl.NegotiatedApplicationProtocol != TunnelAlpn || clientSsl.NegotiatedApplicationProtocol != TunnelAlpn)
        {
            await serverSsl.DisposeAsync().ConfigureAwait(false);
            await clientSsl.DisposeAsync().ConfigureAwait(false);
            throw new AuthenticationException("Required ALPN sqltunnel/1 was not negotiated.");
        }

        LastNegotiatedTlsProtocol = clientSsl.SslProtocol;
        LastNegotiatedAlpn = clientSsl.NegotiatedApplicationProtocol.ToString();
        Interlocked.Increment(ref _mtlsHandshakesCompleted);

        var serverPeerCert = new X509Certificate2(serverSsl.RemoteCertificate);
        var clientPeerCert = new X509Certificate2(clientSsl.RemoteCertificate);

        var gatewayDuplex = new MtlsDuplex(
            serverSsl,
            serverPipe,
            serverPeerCert,
            _identityIds[identityIndex],
            remoteEndpoint);

        var clientDuplex = new MtlsDuplex(
            clientSsl,
            clientPipe,
            clientPeerCert,
            "gateway",
            remoteEndpoint);

        return (clientDuplex, gatewayDuplex);
    }

    private static List<X509Certificate2>? ExtractIntermediates(X509Chain? chain)
    {
        if (chain is null || chain.ChainElements.Count <= 2)
        {
            return null;
        }

        var intermediates = new List<X509Certificate2>(chain.ChainElements.Count - 2);
        for (int i = 1; i < chain.ChainElements.Count - 1; i++)
        {
            intermediates.Add(chain.ChainElements[i].Certificate);
        }

        return intermediates;
    }

    private void TrackTask(ConcurrentDictionary<long, Task> registry, Func<Task> work)
    {
        long id = Interlocked.Increment(ref _nextTaskId);
        registry.TryAdd(id, Task.CompletedTask);
        Task task = RunTrackedAsync(id, registry, work);
        if (!task.IsCompleted)
        {
            registry.TryUpdate(id, task, Task.CompletedTask);
        }
    }

    private static async Task RunTrackedAsync(
        long id,
        ConcurrentDictionary<long, Task> registry,
        Func<Task> work)
    {
        try
        {
            await work().ConfigureAwait(false);
        }
        finally
        {
            registry.TryRemove(id, out _);
        }
    }

    private static X509Certificate2 CreateAdditionalClientCert(X509Certificate2 issuer, string commonName)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: true));

        var oids = new OidCollection { FakePkiFixture.ClientAuthOid };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(commonName);
        request.CertificateExtensions.Add(sanBuilder.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
        {
            serial[0] = 1;
        }

        using X509Certificate2 signed = request.Create(issuer, now.AddDays(-1), now.AddYears(1), serial);
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(rsa);
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            password: null,
            X509KeyStorageFlags.Exportable);
    }

    private static async Task<IPEndPoint?> WaitForBoundEndpointAsync(
        ClientForwardingEngine engine,
        string mappingId,
        CancellationToken cancellationToken)
    {
        for (int i = 0; i < 200; i++)
        {
            IPEndPoint? ep = engine.GetBoundEndpoint(mappingId);
            if (ep is not null)
            {
                return ep;
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private async Task RunEchoAcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await _echoListener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }

            client.NoDelay = true;
            TrackTask(_echoClientTasks, () => PumpEchoClientAsync(client, cancellationToken));
        }
    }

    private static async Task PumpEchoClientAsync(Socket socket, CancellationToken cancellationToken)
    {
        using (socket)
        {
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            byte[] buffer = ArrayPool<byte>.Shared.Rent(32 * 1024);
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        try
                        {
                            socket.Shutdown(SocketShutdown.Send);
                        }
                        catch (SocketException)
                        {
                        }
                        catch (ObjectDisposedException)
                        {
                        }

                        break;
                    }

                    await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }
}

internal sealed class LoopbackDuplexConnector : ITransportConnector
{
    private readonly Func<ProfileConfig, IPAddress?, CancellationToken, Task<IAuthenticatedDuplex>> _factory;

    public LoopbackDuplexConnector(Func<ProfileConfig, IPAddress?, CancellationToken, Task<IAuthenticatedDuplex>> factory)
    {
        _factory = factory;
    }

    public Task<IAuthenticatedDuplex> ConnectAsync(
        ProfileConfig profile,
        IPAddress? resolvedGatewayAddress,
        CancellationToken cancellationToken) =>
        _factory(profile, resolvedGatewayAddress, cancellationToken);
}

internal sealed class MtlsDuplex : IAuthenticatedDuplex
{
    private readonly SslStream _sslStream;
    private readonly ConnectedDuplexStream _rawStream;
    private readonly X509Certificate2 _peerCert;
    private int _disposed;

    public MtlsDuplex(
        SslStream sslStream,
        ConnectedDuplexStream rawStream,
        X509Certificate2 peerCert,
        string? peerIdentityId,
        IPEndPoint remoteEndPoint)
    {
        ConnectionId = Guid.NewGuid();
        _sslStream = sslStream;
        _rawStream = rawStream;
        _peerCert = peerCert;
        PeerIdentityId = peerIdentityId;
        PeerFingerprintSha256 = TunnelCertificateValidator.GetNormalizedSha256Fingerprint(peerCert);
        RemoteAddress = remoteEndPoint.Address;
        RemotePort = remoteEndPoint.Port;
        Transport = TransportKind.TcpTls;
    }

    public Guid ConnectionId { get; }

    public string? PeerIdentityId { get; }

    public string? PeerFingerprintSha256 { get; }

    public IPAddress RemoteAddress { get; }

    public int RemotePort { get; }

    public TransportKind Transport { get; }

    public Stream Stream => _sslStream;

    public async Task CompleteWritesAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            await _sslStream.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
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
            await _sslStream.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
        }

        await _rawStream.DisposeAsync().ConfigureAwait(false);
        _peerCert.Dispose();
    }
}

internal sealed class ConnectedDuplexStream : Stream
{
    private readonly PipeReader _reader;
    private readonly PipeWriter _writer;
    private int _disposed;
    private int _aborted;

    private ConnectedDuplexStream(PipeReader reader, PipeWriter writer)
    {
        _reader = reader;
        _writer = writer;
    }

    public static (ConnectedDuplexStream Client, ConnectedDuplexStream Server) CreatePair()
    {
        var options = new PipeOptions(
            minimumSegmentSize: 32 * 1024,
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

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ValueTask<FlushResult> vt = _writer.FlushAsync(cancellationToken);
        if (vt.IsCompletedSuccessfully)
        {
            _ = vt.Result;
            return Task.CompletedTask;
        }

        return AwaitFlushTaskAsync(vt);
    }

    private static async Task AwaitFlushTaskAsync(ValueTask<FlushResult> vt) =>
        await vt.ConfigureAwait(false);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return ValueTask.FromResult(0);
        }

        if (buffer.Length == 0)
        {
            return ReadZeroByteAsync(cancellationToken);
        }

        if (_reader.TryRead(out ReadResult syncResult))
        {
            if (TryConsumeReadResult(syncResult, buffer, out int copied))
            {
                return ValueTask.FromResult(copied);
            }
        }

        return ReadSlowAsync(buffer, cancellationToken);
    }

    private async ValueTask<int> ReadZeroByteAsync(CancellationToken cancellationToken)
    {
        ReadResult zeroResult = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        _reader.AdvanceTo(zeroResult.Buffer.Start);
        return 0;
    }

    private bool TryConsumeReadResult(ReadResult result, Memory<byte> buffer, out int copied)
    {
        ReadOnlySequence<byte> seq = result.Buffer;
        if (!seq.IsEmpty)
        {
            int toCopy = (int)Math.Min(buffer.Length, seq.Length);
            seq.Slice(0, toCopy).CopyTo(buffer.Span);
            _reader.AdvanceTo(seq.GetPosition(toCopy));
            if (Volatile.Read(ref _disposed) != 0)
            {
                TryCompleteReader();
            }

            copied = toCopy;
            return true;
        }

        _reader.AdvanceTo(seq.End);

        if (result.IsCanceled)
        {
            if (Volatile.Read(ref _aborted) != 0)
            {
                TryCompleteReader(new IOException("Transport connection aborted."));
                throw new IOException("Transport connection aborted.");
            }

            copied = 0;
            return true;
        }

        if (result.IsCompleted)
        {
            copied = 0;
            return true;
        }

        copied = 0;
        return false;
    }

    private async ValueTask<int> ReadSlowAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        while (true)
        {
            ReadResult result = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (TryConsumeReadResult(result, buffer, out int copied))
            {
                return copied;
            }
        }
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ValueTask<FlushResult> vt = _writer.WriteAsync(buffer, cancellationToken);
        if (vt.IsCompletedSuccessfully)
        {
            FlushResult syncResult = vt.Result;
            if (syncResult.IsCanceled || syncResult.IsCompleted)
            {
                throw new IOException("Duplex pipe writer completed.");
            }

            return ValueTask.CompletedTask;
        }

        return AwaitWriteSlowAsync(vt);
    }

    private static async ValueTask AwaitWriteSlowAsync(ValueTask<FlushResult> vt)
    {
        FlushResult result = await vt.ConfigureAwait(false);
        if (result.IsCanceled || result.IsCompleted)
        {
            throw new IOException("Duplex pipe writer completed.");
        }
    }

    public void Abort()
    {
        Volatile.Write(ref _aborted, 1);
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _reader.CancelPendingRead();
        _writer.CancelPendingFlush();
        TryCompleteWriter(new IOException("Transport connection aborted."));
        TryCompleteReader(new IOException("Transport connection aborted."));
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            TryCompleteWriter();
            TryCompleteReader();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            TryCompleteWriter();
            TryCompleteReader();
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    private void TryCompleteWriter(Exception? exception = null)
    {
        try
        {
            _writer.Complete(exception);
        }
        catch (InvalidOperationException)
        {
        }
    }

    private void TryCompleteReader(Exception? exception = null)
    {
        try
        {
            _reader.Complete(exception);
        }
        catch (InvalidOperationException)
        {
        }
    }
}
