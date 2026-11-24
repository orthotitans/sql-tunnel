namespace SqlTunnel.Performance.Tests;

using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Transport.Relay;

internal sealed class PerformanceTunnelHarness : IAsyncDisposable
{
    public const string DefaultRouteId = "sql-perf";

    private readonly TcpListener _echoListener;
    private readonly IReadOnlyList<TcpListener> _upstreamListeners;
    private readonly IReadOnlyList<SemaphoreSlim> _upstreamGates;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _echoAcceptTask;
    private readonly ConcurrentBag<Task> _echoClientTasks = [];
    private readonly ConcurrentBag<Task> _gatewayConnectionTasks;

    private PerformanceTunnelHarness(
        TcpListener echoListener,
        IPEndPoint echoEndpoint,
        IReadOnlyList<TcpListener> upstreamListeners,
        IReadOnlyList<SemaphoreSlim> upstreamGates,
        PolicyEngine policyEngine,
        SessionRegistry sessionRegistry,
        RouteRegistry routeRegistry,
        CircuitBreakerRegistry circuitBreakerRegistry,
        GatewayForwardingEngine gatewayEngine,
        ClientForwardingEngine clientEngine,
        ClientConfig clientConfig,
        IReadOnlyDictionary<string, IPEndPoint> mappingEndpoints,
        ConcurrentBag<Task> gatewayConnectionTasks)
    {
        _echoListener = echoListener;
        EchoEndpoint = echoEndpoint;
        _upstreamListeners = upstreamListeners;
        _upstreamGates = upstreamGates;
        PolicyEngine = policyEngine;
        SessionRegistry = sessionRegistry;
        RouteRegistry = routeRegistry;
        CircuitBreakerRegistry = circuitBreakerRegistry;
        GatewayEngine = gatewayEngine;
        ClientEngine = clientEngine;
        ClientConfig = clientConfig;
        MappingEndpoints = mappingEndpoints;
        _gatewayConnectionTasks = gatewayConnectionTasks;
        _echoAcceptTask = RunEchoAcceptLoopAsync(_cts.Token);
    }

    public IPEndPoint EchoEndpoint { get; }

    public PolicyEngine PolicyEngine { get; }

    public SessionRegistry SessionRegistry { get; }

    public RouteRegistry RouteRegistry { get; }

    public CircuitBreakerRegistry CircuitBreakerRegistry { get; }

    public GatewayForwardingEngine GatewayEngine { get; }

    public ClientForwardingEngine ClientEngine { get; }

    public ClientConfig ClientConfig { get; }

    public IReadOnlyDictionary<string, IPEndPoint> MappingEndpoints { get; }

    public static async Task<PerformanceTunnelHarness> CreateAsync(
        int maxSessions = 100,
        int maxPending = 200,
        int maxPerIdentity = 20,
        int identityCount = 1,
        RelayOptions? relayOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(identityCount, 1);

        var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start(backlog: Math.Max(128, maxSessions + 64));
        var echoEndpoint = (IPEndPoint)echoListener.LocalEndpoint;

        var identities = new List<IdentityConfig>(identityCount);
        var profiles = new List<ProfileConfig>(identityCount);
        var mappings = new List<MappingConfig>(identityCount);
        var upstreamListeners = new List<TcpListener>(identityCount);
        var upstreamGates = new List<SemaphoreSlim>(identityCount);
        var profileEndpoints = new Dictionary<string, (TcpListener Listener, IPEndPoint Endpoint, SemaphoreSlim Gate, string IdentityId, string Fingerprint)>(StringComparer.Ordinal);

        var trustCertRef = new CertificateRef(CertificateStoreLocation.CurrentUser, new string('A', 64));
        var trustConfig = new TrustConfig([new string('B', 64)], RevocationModeSetting.Online);

        for (int i = 0; i < identityCount; i++)
        {
            string identityId = $"id-{i + 1}";
            string fingerprint = CreateDeterministicFingerprint(i + 1);
            string profileId = $"gw-profile-{i + 1}";
            string mappingId = $"map-{i + 1}";

            var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
            upstreamListener.Start(backlog: Math.Max(128, maxSessions + 64));
            var upstreamEp = (IPEndPoint)upstreamListener.LocalEndpoint;
            upstreamListeners.Add(upstreamListener);

            identities.Add(new IdentityConfig(identityId, true, [fingerprint], [DefaultRouteId]));
            profiles.Add(new ProfileConfig(
                profileId,
                $"Gateway Profile {i + 1}",
                "127.0.0.1",
                upstreamEp.Port,
                TransportKind.TcpTls,
                "gateway.perf.internal",
                trustCertRef,
                trustConfig));
            mappings.Add(new MappingConfig(
                mappingId,
                $"SQL Perf Mapping {i + 1}",
                RouteEnvironment.Test,
                profileId,
                DefaultRouteId,
                "127.0.0.1",
                0,
                true));
            var gate = new SemaphoreSlim(1, 1);
            upstreamGates.Add(gate);
            profileEndpoints[profileId] = (upstreamListener, upstreamEp, gate, identityId, fingerprint);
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

        var gwRoute = new RouteConfig(
            DefaultRouteId,
            "SQL Perf Echo Target",
            RouteEnvironment.Test,
            "127.0.0.1",
            echoEndpoint.Port,
            ["127.0.0.1/32"],
            true,
            false);

        var gwConfig = new GatewayConfig
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-perf",
            Management = new ManagementConfig(false, "127.0.0.1", 8787, "Admin", "Operator"),
            Limits = limits,
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig("127.0.0.1", 7443, TransportKind.TcpTls, ["127.0.0.1/32"], trustCertRef, trustConfig),
            Routes = [gwRoute],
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
            options: gwOptions);

        var gatewayTasks = new ConcurrentBag<Task>();
        var connector = new LoopbackDuplexConnector(async (profile, _, ct) =>
        {
            (TcpListener listener, IPEndPoint ep, SemaphoreSlim gate, string identityId, string fingerprint) = profileEndpoints[profile.Id];
            var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };

            Socket serverSocket;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                Task connectTask = clientSocket.ConnectAsync(ep, ct).AsTask();
                serverSocket = await listener.AcceptSocketAsync(ct).ConfigureAwait(false);
                await connectTask.ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }

            serverSocket.NoDelay = true;

            var clientDuplex = new LoopbackAuthenticatedDuplex(clientSocket, identityId, fingerprint);
            var gatewayDuplex = new LoopbackAuthenticatedDuplex(serverSocket, identityId, fingerprint);

            gatewayTasks.Add(gwEngine.HandleConnectionAsync(gatewayDuplex, CancellationToken.None));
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
            options: clientOptions);

        await clientEngine.StartAsync(clientConfig, cancellationToken).ConfigureAwait(false);

        var endpoints = new Dictionary<string, IPEndPoint>(StringComparer.Ordinal);
        foreach (MappingConfig mapping in mappings)
        {
            IPEndPoint? bound = await WaitForBoundEndpointAsync(clientEngine, mapping.Id, cancellationToken).ConfigureAwait(false);
            if (bound is null)
            {
                throw new InvalidOperationException($"Client mapping '{mapping.Id}' failed to bind within timeout.");
            }

            endpoints[mapping.Id] = bound;
        }

        return new PerformanceTunnelHarness(
            echoListener,
            echoEndpoint,
            upstreamListeners,
            upstreamGates,
            gwPolicyEngine,
            gwSessionRegistry,
            gwRouteRegistry,
            gwBreaker,
            gwEngine,
            clientEngine,
            clientConfig,
            endpoints,
            gatewayTasks);
    }

    public IPEndPoint GetMappingEndpoint(int index = 0) => MappingEndpoints[$"map-{index + 1}"];

    public static string CreateDeterministicFingerprint(int seed)
    {
        Span<byte> input = stackalloc byte[4];
        BitConverter.TryWriteBytes(input, seed);
        byte[] hash = SHA256.HashData(input);
        return Convert.ToHexString(hash);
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

    public static async Task CloseSocketGracefullyAsync(Socket socket, NetworkStream stream, CancellationToken cancellationToken = default)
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
            if (SessionRegistry.ActiveCount == 0 && ClientEngine.ActiveConnectionCount == 0)
            {
                return;
            }

            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await ClientEngine.DisposeAsync().ConfigureAwait(false);
        await _cts.CancelAsync().ConfigureAwait(false);

        foreach (TcpListener upstreamListener in _upstreamListeners)
        {
            try
            {
                upstreamListener.Stop();
            }
            catch (SocketException)
            {
            }
        }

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

        Task[] gwTasks = [.. _gatewayConnectionTasks];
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

        Task[] echoTasks = [.. _echoClientTasks];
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

        foreach (SemaphoreSlim gate in _upstreamGates)
        {
            gate.Dispose();
        }

        _cts.Dispose();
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
            _echoClientTasks.Add(PumpEchoClientAsync(client, cancellationToken));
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

internal sealed class LoopbackAuthenticatedDuplex : IAuthenticatedDuplex
{
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private int _disposed;

    public LoopbackAuthenticatedDuplex(
        Socket socket,
        string? peerIdentityId,
        string? peerFingerprintSha256)
    {
        _socket = socket;
        _stream = new NetworkStream(socket, ownsSocket: true);
        ConnectionId = Guid.NewGuid();
        PeerIdentityId = peerIdentityId;
        PeerFingerprintSha256 = peerFingerprintSha256;
        var remote = socket.RemoteEndPoint as IPEndPoint;
        RemoteAddress = remote?.Address ?? IPAddress.Loopback;
        RemotePort = remote?.Port ?? 0;
        Transport = TransportKind.TcpTls;
    }

    public Guid ConnectionId { get; }

    public string? PeerIdentityId { get; }

    public string? PeerFingerprintSha256 { get; }

    public IPAddress RemoteAddress { get; }

    public int RemotePort { get; }

    public TransportKind Transport { get; }

    public Stream Stream => _stream;

    public Task CompleteWritesAsync(CancellationToken cancellationToken)
    {
        try
        {
            _socket.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        return Task.CompletedTask;
    }

    public void Abort()
    {
        try
        {
            _socket.Close(timeout: 0);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stream.DisposeAsync().ConfigureAwait(false);
    }

    public static async Task<(LoopbackAuthenticatedDuplex Client, LoopbackAuthenticatedDuplex Server)> CreateConnectedPairAsync(
        string peerIdentityId,
        string peerFingerprintSha256,
        CancellationToken cancellationToken = default)
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(4);
        var endpoint = (IPEndPoint)listener.LocalEndPoint!;

        var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };
        Task connectTask = clientSocket.ConnectAsync(endpoint, cancellationToken).AsTask();
        Socket serverSocket = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        await connectTask.ConfigureAwait(false);

        serverSocket.NoDelay = true;

        return (
            new LoopbackAuthenticatedDuplex(clientSocket, peerIdentityId, peerFingerprintSha256),
            new LoopbackAuthenticatedDuplex(serverSocket, peerIdentityId, peerFingerprintSha256));
    }
}
