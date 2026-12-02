namespace SqlTunnel.Transport.Wss;

using System.Buffers;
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
        byte[] trailingBytes;
        try
        {
            (headerText, trailingBytes) = await ReadHttpHeadersAsync(tlsStream, timeoutCts.Token).ConfigureAwait(false);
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

        foreach (string headerName in headers.Keys)
        {
            if (IsUntrustedForwardingHeader(headerName))
            {
                await SendHttpErrorAsync(tlsStream, "400 Bad Request", cancellationToken).ConfigureAwait(false);
                throw new TransportException(
                    ErrorCode.ProtocolInvalid,
                    $"Untrusted client-supplied forwarding header '{headerName}' is not permitted.");
            }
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

        Stream webSocketStream = trailingBytes.Length > 0
            ? new PrefixedReadStream(tlsStream, trailingBytes)
            : tlsStream;

        return WebSocket.CreateFromStream(
            webSocketStream,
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

            (string headerText, byte[] trailingBytes) = await ReadHttpHeadersAsync(tlsStream, timeoutCts.Token).ConfigureAwait(false);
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

            Stream webSocketStream = trailingBytes.Length > 0
                ? new PrefixedReadStream(tlsStream, trailingBytes)
                : tlsStream;

            return WebSocket.CreateFromStream(
                webSocketStream,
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

    private static async Task<(string HeaderText, byte[] TrailingBytes)> ReadHttpHeadersAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxHttpHeaderBytes);
        int totalRead = 0;

        try
        {
            while (totalRead < MaxHttpHeaderBytes)
            {
                int read = await stream.ReadAsync(
                    buffer.AsMemory(totalRead, MaxHttpHeaderBytes - totalRead),
                    cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    throw new TransportException(ErrorCode.ProtocolInvalid, "Unexpected EOF during WSS HTTP upgrade.");
                }

                int scanStart = Math.Max(0, totalRead - 3);
                totalRead += read;

                int terminatorOffset = buffer.AsSpan(scanStart, totalRead - scanStart).IndexOf("\r\n\r\n"u8);
                if (terminatorOffset >= 0)
                {
                    int headerLength = scanStart + terminatorOffset;
                    int bodyStart = headerLength + 4;
                    int trailingLength = totalRead - bodyStart;
                    byte[] trailing = trailingLength > 0
                        ? buffer.AsSpan(bodyStart, trailingLength).ToArray()
                        : [];
                    string headerText = Encoding.ASCII.GetString(buffer, 0, headerLength);
                    return (headerText, trailing);
                }
            }

            throw new TransportException(ErrorCode.ProtocolInvalid, "WSS HTTP upgrade headers exceeded maximum size.");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static bool IsUntrustedForwardingHeader(string headerName) =>
        string.Equals(headerName, "Forwarded", StringComparison.OrdinalIgnoreCase) ||
        headerName.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase);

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

    private sealed class PrefixedReadStream(Stream innerStream, byte[] prefix) : Stream
    {
        private byte[] _prefix = prefix;
        private int _prefixOffset;

        public override bool CanRead => innerStream.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => innerStream.CanWrite;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => innerStream.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            innerStream.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty)
            {
                return 0;
            }

            if (TryConsumePrefix(buffer, out int copied))
            {
                return copied;
            }

            return innerStream.Read(buffer);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ValidateBufferArguments(buffer, offset, count);
            return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            if (buffer.IsEmpty)
            {
                return ValueTask.FromResult(0);
            }

            if (TryConsumePrefix(buffer.Span, out int copied))
            {
                return ValueTask.FromResult(copied);
            }

            return innerStream.ReadAsync(buffer, cancellationToken);
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            innerStream.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) =>
            innerStream.Write(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            innerStream.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            innerStream.WriteAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && _prefix.Length > 0)
            {
                Array.Clear(_prefix);
                _prefix = [];
                _prefixOffset = 0;
            }

            base.Dispose(disposing);
        }

        private bool TryConsumePrefix(Span<byte> destination, out int copied)
        {
            int remaining = _prefix.Length - _prefixOffset;
            if (remaining <= 0)
            {
                copied = 0;
                return false;
            }

            copied = Math.Min(remaining, destination.Length);
            _prefix.AsSpan(_prefixOffset, copied).CopyTo(destination);
            _prefixOffset += copied;
            if (_prefixOffset >= _prefix.Length)
            {
                Array.Clear(_prefix);
                _prefix = [];
                _prefixOffset = 0;
            }

            return true;
        }
    }
}
