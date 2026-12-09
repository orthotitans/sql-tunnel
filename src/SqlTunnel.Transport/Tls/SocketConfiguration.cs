namespace SqlTunnel.Transport.Tls;

using System.Net;
using System.Net.Sockets;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

internal static class SocketConfiguration
{
    private const int OptimalSocketBufferBytes = 128 * 1024;

    public static IPAddress ParseExplicitBindAddress(string bindAddress)
    {
        if (string.IsNullOrWhiteSpace(bindAddress) || !IPAddress.TryParse(bindAddress, out IPAddress? ip))
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"Listener bindAddress '{bindAddress}' must be an explicit IP literal.");
        }

        if (IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip))
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"Wildcard bindAddress '{bindAddress}' is not permitted.");
        }

        return ip;
    }

    public static Socket CreateBoundTcpListenerSocket(IPAddress bindAddress, int port, int backlog)
    {
        if (port is < 0 or > 65535)
        {
            throw new TransportException(ErrorCode.InvalidConfig, $"Listener port {port} is out of range 0..65535.");
        }

        if (backlog <= 0)
        {
            throw new TransportException(ErrorCode.InvalidConfig, $"Accept backlog {backlog} must be positive.");
        }

        var socket = new Socket(bindAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (bindAddress.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = false;
            }

            socket.ExclusiveAddressUse = true;
            TryApplySocketBuffers(socket);
            socket.Bind(new IPEndPoint(bindAddress, port));
            socket.Listen(backlog);
            return socket;
        }
        catch (SocketException ex)
        {
            socket.Dispose();
            throw new TransportException(
                ErrorCode.BindFailed,
                $"Failed to bind listener endpoint {bindAddress}:{port}: {ex.Message}",
                ex);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public static void ConfigureTcpOptions(Socket socket, LimitsConfig limits)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(limits);

        socket.NoDelay = true;
        TryApplySocketBuffers(socket);
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);

        try
        {
            if (limits.KeepAliveIdleSeconds > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, limits.KeepAliveIdleSeconds);
            }

            if (limits.KeepAliveIntervalSeconds > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, limits.KeepAliveIntervalSeconds);
            }

            if (limits.KeepAliveProbes > 0)
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, limits.KeepAliveProbes);
            }
        }
        catch (SocketException)
        {
            // KeepAlive=true remains enabled on platforms without granular TCP keepalive tuning.
        }
        catch (PlatformNotSupportedException)
        {
            // KeepAlive=true remains enabled on platforms without granular TCP keepalive tuning.
        }
    }

    public static EndPoint ResolveTargetEndPoint(string host, int port, IPAddress? resolvedGatewayAddress)
    {
        if (port is < 1 or > 65535)
        {
            throw new TransportException(ErrorCode.InvalidConfig, $"Gateway port {port} is out of range 1..65535.");
        }

        if (resolvedGatewayAddress is not null)
        {
            return new IPEndPoint(resolvedGatewayAddress, port);
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            throw new TransportException(ErrorCode.InvalidConfig, "Gateway profile host must not be empty.");
        }

        if (IPAddress.TryParse(host, out IPAddress? literalIp))
        {
            return new IPEndPoint(literalIp, port);
        }

        return new DnsEndPoint(host, port);
    }

    public static Socket CreateClientSocket(EndPoint targetEndPoint)
    {
        Socket socket = targetEndPoint switch
        {
            IPEndPoint ip => CreateClientSocketForFamily(ip.AddressFamily),
            DnsEndPoint => new Socket(SocketType.Stream, ProtocolType.Tcp),
            _ => throw new TransportException(ErrorCode.InvalidConfig, "Unsupported endpoint type.")
        };

        TryApplySocketBuffers(socket);
        return socket;
    }

    private static Socket CreateClientSocketForFamily(AddressFamily family)
    {
        var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
        if (family == AddressFamily.InterNetworkV6)
        {
            socket.DualMode = false;
        }

        return socket;
    }

    private static void TryApplySocketBuffers(Socket socket)
    {
        try
        {
            socket.SendBufferSize = OptimalSocketBufferBytes;
            socket.ReceiveBufferSize = OptimalSocketBufferBytes;
        }
        catch (SocketException)
        {
        }
        catch (PlatformNotSupportedException)
        {
        }
    }

    public static void AbortSocket(Socket socket)
    {
        try
        {
            socket.Close(0);
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException)
        {
            socket.Dispose();
        }
    }
}
