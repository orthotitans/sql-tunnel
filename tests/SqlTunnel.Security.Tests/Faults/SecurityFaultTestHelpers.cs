namespace SqlTunnel.Security.Tests.Faults;

using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Relay;

internal sealed class FaultTestDnsResolver(Func<string, CancellationToken, Task<IPAddress[]>> resolve) : IDnsResolver
{
    public int CallCount { get; private set; }

    public Task<IPAddress[]> ResolveAsync(string canonicalHost, CancellationToken cancellationToken)
    {
        CallCount++;
        return resolve(canonicalHost, cancellationToken);
    }
}

internal sealed class FaultSocketDuplex : IAuthenticatedDuplex
{
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private int _disposed;

    public FaultSocketDuplex(
        Socket socket,
        string? peerIdentityId,
        string? peerFingerprintSha256,
        TransportKind transport = TransportKind.TcpTls)
    {
        _socket = socket;
        _stream = new NetworkStream(socket, ownsSocket: true);
        ConnectionId = Guid.NewGuid();
        PeerIdentityId = peerIdentityId;
        PeerFingerprintSha256 = peerFingerprintSha256;
        var remote = socket.RemoteEndPoint as IPEndPoint;
        RemoteAddress = remote?.Address ?? IPAddress.Loopback;
        RemotePort = remote?.Port ?? 0;
        Transport = transport;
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
            _socket.Close(0);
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

    public static async Task<(FaultSocketDuplex Client, FaultSocketDuplex Server)> CreateConnectedPairAsync(
        string? peerIdentityId,
        string? peerFingerprintSha256)
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        var endpoint = (IPEndPoint)listener.LocalEndPoint!;

        var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        Task connectTask = clientSocket.ConnectAsync(endpoint);
        Socket serverSocket = await listener.AcceptAsync().ConfigureAwait(false);
        await connectTask.ConfigureAwait(false);

        clientSocket.NoDelay = true;
        serverSocket.NoDelay = true;

        return (
            new FaultSocketDuplex(clientSocket, peerIdentityId, peerFingerprintSha256),
            new FaultSocketDuplex(serverSocket, peerIdentityId, peerFingerprintSha256));
    }
}

internal static class SecurityFaultHelpers
{
    public static int FindFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    public static async Task ReadExactAsync(Stream stream, byte[] buffer)
    {
        int offset = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cts.Token);
            if (read == 0)
            {
                throw new EndOfStreamException($"Expected {buffer.Length} bytes, got {offset}.");
            }

            offset += read;
        }
    }

    public static async Task AssertClosedAsync(Stream stream)
    {
        byte[] buf = new byte[16];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            int read = await stream.ReadAsync(buf, cts.Token);
            if (read != 0)
            {
                throw new InvalidOperationException($"Expected closed stream, read {read} bytes.");
            }
        }
        catch (IOException)
        {
        }
    }

    public static GatewayConfig CreateGatewayConfig(
        string listenerCertFp,
        string trustedRootFp,
        IReadOnlyList<RouteConfig> routes,
        IReadOnlyList<IdentityConfig> identities,
        FeaturesConfig? features = null,
        int mgmtPort = 8787) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "gw-sec-fault",
            Management = new ManagementConfig(true, "127.0.0.1", mgmtPort, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features ?? FeaturesConfig.DefaultP0,
            Listener = new ListenerConfig(
                "10.20.0.10",
                7443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.CurrentUser, listenerCertFp),
                new TrustConfig([trustedRootFp], RevocationModeSetting.Online)),
            Routes = routes,
            Identities = identities,
            ProbeIntervalSeconds = 60
        };

    public static ClientConfig CreateClientConfig(
        string clientCertFp,
        string trustedRootFp,
        FeaturesConfig? features = null,
        int mgmtPort = 8788) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "cli-sec-fault",
            Management = new ManagementConfig(true, "127.0.0.1", mgmtPort, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features ?? FeaturesConfig.DefaultP0,
            LocalTrustAccepted = true,
            Profiles =
            [
                new ProfileConfig(
                    "gw-main",
                    "Gateway Main",
                    "gateway.internal.example",
                    7443,
                    TransportKind.TcpTls,
                    "gateway.internal.example",
                    new CertificateRef(CertificateStoreLocation.CurrentUser, clientCertFp),
                    new TrustConfig([trustedRootFp], RevocationModeSetting.Online))
            ],
            Mappings =
            [
                new MappingConfig("sql-a", "SQL A", RouteEnvironment.Dev, "gw-main", "sql-a", "127.0.0.1", 14331, true, "sql-a.internal.example")
            ]
        };
}
