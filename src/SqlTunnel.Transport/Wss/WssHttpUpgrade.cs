namespace SqlTunnel.Transport.Wss;

using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Tls;

internal static class WssHttpUpgrade
{
    private const int MaxHttpHeaderBytes = 8192;
    private const string WebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static readonly TimeSpan KeepAliveInterval = TimeSpan.FromSeconds(30);

    public static async Task<WebSocket> AcceptServerWebSocketAsync(
        Stream tlsStream,
        string configuredPath,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        string headerText;
        try
        {
            headerText = await ReadHttpHeadersAsync(tlsStream, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new TransportException(ErrorCode.ProtocolInvalid, "Timed out reading WSS HTTP upgrade request.", ex);
        }

        string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
        if (lines.Length < 2)
        {
            await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
            throw new TransportException(ErrorCode.ProtocolInvalid, "Malformed HTTP upgrade request.");
        }

        string[] requestLineParts = lines[0].Split(' ');
        if (requestLineParts.Length != 3 ||
            !string.Equals(requestLineParts[0], "GET", StringComparison.Ordinal) ||
            !string.Equals(requestLineParts[2], "HTTP/1.1", StringComparison.Ordinal))
        {
            await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
            throw new TransportException(ErrorCode.ProtocolInvalid, "WSS upgrade requires HTTP/1.1 GET.");
        }

        string requestPath = requestLineParts[1];
        if (!string.Equals(requestPath, configuredPath, StringComparison.Ordinal))
        {
            await SendHttpErrorAsync(tlsStream, "404 Not Found", cancellationToken).ConfigureAwait(false);
            throw new TransportException(
                ErrorCode.ProtocolInvalid,
                $"WSS upgrade path '{requestPath}' does not match '{configuredPath}'.");
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.Length == 0)
            {
                continue;
            }

            int colonIndex = line.IndexOf(':');
            if (colonIndex <= 0)
            {
                await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
                throw new TransportException(ErrorCode.ProtocolInvalid, "Invalid HTTP header line.");
            }

            string name = line[..colonIndex].Trim();
            string value = line[(colonIndex + 1)..].Trim();
            if (headers.TryGetValue(name, out string? existing))
            {
                headers[name] = $"{existing}, {value}";
            }
            else
            {
                headers[name] = value;
            }
        }

        if (headers.ContainsKey("Origin"))
        {
            await SendHttpErrorAsync(tlsStream, "403 Forbidden", cancellationToken).ConfigureAwait(false);
            throw new TransportException(ErrorCode.OriginDenied, "Cross-origin or browser WSS upgrades are forbidden.");
        }

        if (!headers.ContainsKey("Host") ||
            !headers.TryGetValue("Upgrade", out string? upgradeValue) ||
            !string.Equals(upgradeValue, "websocket", StringComparison.OrdinalIgnoreCase) ||
            !headers.TryGetValue("Connection", out string? connectionValue) ||
            !ContainsToken(connectionValue, "Upgrade") ||
            !headers.TryGetValue("Sec-WebSocket-Version", out string? versionValue) ||
            !string.Equals(versionValue, "13", StringComparison.Ordinal) ||
            !headers.TryGetValue("Sec-WebSocket-Key", out string? secKey) ||
            !IsValidWebSocketKey(secKey))
        {
            await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
            throw new TransportException(ErrorCode.ProtocolInvalid, "Invalid WebSocket upgrade headers.");
        }

        if (!headers.TryGetValue("Sec-WebSocket-Protocol", out string? protocolHeader) ||
            !ContainsToken(protocolHeader, Stg1Constants.WebSocketSubprotocol))
        {
            await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
            throw new TransportException(
                ErrorCode.ProtocolUnsupported,
                $"WebSocket subprotocol '{Stg1Constants.WebSocketSubprotocol}' is required.");
        }

        string acceptKey = ComputeAcceptKey(secKey);
        string response =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {acceptKey}\r\n" +
            $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n";

        byte[] responseBytes = Encoding.ASCII.GetBytes(response);
        await tlsStream.WriteAsync(responseBytes, timeoutCts.Token).ConfigureAwait(false);
        await tlsStream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

        return WebSocket.CreateFromStream(
            tlsStream,
            new WebSocketCreationOptions
            {
                IsServer = true,
                SubProtocol = Stg1Constants.WebSocketSubprotocol,
                KeepAliveInterval = KeepAliveInterval
            });
    }

    public static async Task<WebSocket> ConnectClientWebSocketAsync(
        Stream tlsStream,
        string hostHeader,
        int port,
        string path,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        if (!string.Equals(path, Stg1Constants.WebSocketPath, StringComparison.Ordinal))
        {
            throw new TransportException(
                ErrorCode.InvalidConfig,
                $"WSS path must be '{Stg1Constants.WebSocketPath}', got '{path}'.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        Span<byte> randomKey = stackalloc byte[16];
        RandomNumberGenerator.Fill(randomKey);
        string secKey = Convert.ToBase64String(randomKey);
        string expectedAccept = ComputeAcceptKey(secKey);

        string formattedHost = IPAddress.TryParse(hostHeader, out IPAddress? hostIp) &&
                               hostIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
                               !hostHeader.StartsWith('[')
            ? $"[{hostHeader}]"
            : hostHeader;

        string request =
            $"GET {path} HTTP/1.1\r\n" +
            $"Host: {formattedHost}:{port}\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Key: {secKey}\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            $"Sec-WebSocket-Protocol: {Stg1Constants.WebSocketSubprotocol}\r\n\r\n";

        try
        {
            byte[] requestBytes = Encoding.ASCII.GetBytes(request);
            await tlsStream.WriteAsync(requestBytes, timeoutCts.Token).ConfigureAwait(false);
            await tlsStream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            string headerText = await ReadHttpHeadersAsync(tlsStream, timeoutCts.Token).ConfigureAwait(false);
            string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
            if (lines.Length < 2 || !lines[0].StartsWith("HTTP/1.1 101 ", StringComparison.Ordinal))
            {
                throw new TransportException(
                    ErrorCode.ProtocolUnsupported,
                    $"WSS server rejected WebSocket upgrade: {(lines.Length > 0 ? lines[0] : "empty response")}.");
            }

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < lines.Length; i++)
            {
                string line = lines[i];
                if (line.Length == 0)
                {
                    continue;
                }

                int colonIndex = line.IndexOf(':');
                if (colonIndex <= 0)
                {
                    throw new TransportException(ErrorCode.ProtocolInvalid, "Invalid HTTP upgrade response header.");
                }

                string name = line[..colonIndex].Trim();
                string value = line[(colonIndex + 1)..].Trim();
                headers[name] = value;
            }

            if (!headers.TryGetValue("Upgrade", out string? upgrade) ||
                !string.Equals(upgrade, "websocket", StringComparison.OrdinalIgnoreCase) ||
                !headers.TryGetValue("Connection", out string? connection) ||
                !ContainsToken(connection, "Upgrade") ||
                !headers.TryGetValue("Sec-WebSocket-Accept", out string? accept) ||
                !string.Equals(accept, expectedAccept, StringComparison.Ordinal) ||
                !headers.TryGetValue("Sec-WebSocket-Protocol", out string? subprotocol) ||
                !string.Equals(subprotocol, Stg1Constants.WebSocketSubprotocol, StringComparison.Ordinal) ||
                headers.ContainsKey("Sec-WebSocket-Extensions"))
            {
                throw new TransportException(
                    ErrorCode.ProtocolUnsupported,
                    "WSS server upgrade response failed subprotocol or security header verification.");
            }

            return WebSocket.CreateFromStream(
                tlsStream,
                new WebSocketCreationOptions
                {
                    IsServer = false,
                    SubProtocol = Stg1Constants.WebSocketSubprotocol,
                    KeepAliveInterval = KeepAliveInterval
                });
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new TransportException(ErrorCode.ProtocolInvalid, "Timed out waiting for WSS HTTP upgrade response.", ex);
        }
    }

    private static async Task<string> ReadHttpHeadersAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[MaxHttpHeaderBytes];
        int length = 0;

        while (length < MaxHttpHeaderBytes)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(length, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new TransportException(ErrorCode.ProtocolInvalid, "Unexpected EOF during WSS HTTP upgrade.");
            }

            length++;
            if (length >= 4 &&
                buffer[length - 4] == (byte)'\r' &&
                buffer[length - 3] == (byte)'\n' &&
                buffer[length - 2] == (byte)'\r' &&
                buffer[length - 1] == (byte)'\n')
            {
                return Encoding.ASCII.GetString(buffer, 0, length - 4);
            }
        }

        throw new TransportException(ErrorCode.ProtocolInvalid, "WSS HTTP upgrade headers exceeded maximum size.");
    }

    private static async Task SendHttpErrorAsync(Stream stream, string statusLine, CancellationToken cancellationToken)
    {
        try
        {
            byte[] bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {statusLine}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static bool ContainsToken(string headerValue, string expectedToken)
    {
        foreach (string part in headerValue.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(part, expectedToken, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidWebSocketKey(string key)
    {
        try
        {
            byte[] decoded = Convert.FromBase64String(key);
            return decoded.Length == 16;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string ComputeAcceptKey(string secKey)
    {
        byte[] input = Encoding.ASCII.GetBytes(secKey + WebSocketGuid);
#pragma warning disable CA5350 // RFC 6455 section 1.3 requires SHA-1 for Sec-WebSocket-Accept derivation.
        byte[] hash = SHA1.HashData(input);
#pragma warning restore CA5350
        return Convert.ToBase64String(hash);
    }
}
