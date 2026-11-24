namespace SqlTunnel.Transport.Wss;

using System.Buffers;
using System.Net.WebSockets;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Protocol;

public sealed class WssBinaryFrameStream : Stream
{
    private const int MaxReceiveBufferLength = Stg1Constants.WssMaxFrameLength + 1;

    private readonly WebSocket _webSocket;
    private readonly Stream? _underlyingStream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private byte[]? _receiveBuffer = ArrayPool<byte>.Shared.Rent(MaxReceiveBufferLength);

    private int _readOffset;
    private int _readCount;
    private bool _remoteFinReceived;
    private bool _localFinSent;
    private int _readInProgress;
    private int _disposed;

    public WssBinaryFrameStream(WebSocket webSocket, Stream? underlyingStream = null)
    {
        _webSocket = webSocket ?? throw new ArgumentNullException(nameof(webSocket));
        _underlyingStream = underlyingStream;
    }

    public bool RemoteFinReceived => _remoteFinReceived;

    public bool LocalFinSent => _localFinSent;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        cancellationToken.IsCancellationRequested
            ? Task.FromCanceled(cancellationToken)
            : Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Exchange(ref _readInProgress, 1);
        try
        {
            byte[]? receiveBuffer = Volatile.Read(ref _receiveBuffer);
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0 || receiveBuffer is null, this);
            if (buffer.IsEmpty)
            {
                return 0;
            }

            if (_readCount > 0)
            {
                return CopyBufferedBytes(receiveBuffer, buffer.Span);
            }

            if (_remoteFinReceived &&
                _webSocket.State is WebSocketState.CloseReceived or WebSocketState.Closed or WebSocketState.Aborted)
            {
                return 0;
            }

            int totalReceived = 0;
            while (true)
            {
                int remainingCapacity = MaxReceiveBufferLength - totalReceived;
                if (remainingCapacity <= 0)
                {
                    await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                    throw new Stg1ProtocolException(
                        ErrorCode.ProtocolInvalid,
                        $"WSS frame exceeded maximum allowed size of {Stg1Constants.WssMaxFrameLength} bytes.");
                }

                ValueWebSocketReceiveResult result;
                try
                {
                    result = await _webSocket.ReceiveAsync(
                        receiveBuffer.AsMemory(totalReceived, remainingCapacity),
                        cancellationToken).ConfigureAwait(false);
                }
                catch (WebSocketException ex)
                {
                    throw new IOException($"WebSocket receive failed: {ex.Message}", ex);
                }

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    if (_remoteFinReceived && totalReceived == 0)
                    {
                        return 0;
                    }

                    throw new IOException("WebSocket closed before WSS FIN frame was received.");
                }

                if (result.MessageType != WebSocketMessageType.Binary)
                {
                    await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                    throw new Stg1ProtocolException(
                        ErrorCode.ProtocolInvalid,
                        $"Unexpected WebSocket message type '{result.MessageType}'; only Binary frames are allowed.");
                }

                totalReceived += result.Count;
                if (totalReceived > Stg1Constants.WssMaxFrameLength)
                {
                    await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                    throw new Stg1ProtocolException(
                        ErrorCode.ProtocolInvalid,
                        $"WSS frame exceeded maximum allowed size of {Stg1Constants.WssMaxFrameLength} bytes.");
                }

                if (result.EndOfMessage)
                {
                    break;
                }
            }

            if (_remoteFinReceived)
            {
                await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                throw new Stg1ProtocolException(
                    ErrorCode.ProtocolInvalid,
                    "Received WSS frame after peer FIN frame.");
            }

            if (totalReceived == 0)
            {
                await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                throw new Stg1ProtocolException(
                    ErrorCode.ProtocolInvalid,
                    "Received empty WSS binary message without frame opcode.");
            }

            byte opcode = receiveBuffer[0];
            if (opcode == Stg1Constants.WssFinFrameType)
            {
                if (totalReceived != 1)
                {
                    await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                    throw new Stg1ProtocolException(
                        ErrorCode.ProtocolInvalid,
                        $"WSS FIN frame must have 0 payload bytes, got {totalReceived - 1}.");
                }

                _remoteFinReceived = true;
                return 0;
            }

            if (opcode == Stg1Constants.WssDataFrameType)
            {
                int payloadLength = totalReceived - 1;
                if (payloadLength is < 1 or > Stg1Constants.WssMaxDataPayloadBytes)
                {
                    await AbortOnProtocolViolationAsync().ConfigureAwait(false);
                    throw new Stg1ProtocolException(
                        ErrorCode.ProtocolInvalid,
                        $"WSS DATA frame payload length {payloadLength} must be 1..{Stg1Constants.WssMaxDataPayloadBytes}.");
                }

                _readOffset = 1;
                _readCount = payloadLength;
                return CopyBufferedBytes(receiveBuffer, buffer.Span);
            }

            await AbortOnProtocolViolationAsync().ConfigureAwait(false);
            throw new Stg1ProtocolException(
                ErrorCode.ProtocolInvalid,
                $"Invalid WSS frame opcode 0x{opcode:X2}.");
        }
        finally
        {
            Volatile.Write(ref _readInProgress, 0);
            if (Volatile.Read(ref _disposed) != 0)
            {
                ReturnReceiveBuffer();
            }
        }
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (buffer.IsEmpty)
        {
            return;
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_localFinSent)
            {
                throw new InvalidOperationException("Cannot write WSS DATA after FIN has been sent.");
            }

            int offset = 0;
            byte[] rented = ArrayPool<byte>.Shared.Rent(Stg1Constants.WssMaxFrameLength);
            try
            {
                rented[0] = Stg1Constants.WssDataFrameType;
                while (offset < buffer.Length)
                {
                    int chunkLength = Math.Min(Stg1Constants.WssMaxDataPayloadBytes, buffer.Length - offset);
                    buffer.Span.Slice(offset, chunkLength).CopyTo(rented.AsSpan(1, chunkLength));

                    await _webSocket.SendAsync(
                        rented.AsMemory(0, 1 + chunkLength),
                        WebSocketMessageType.Binary,
                        endOfMessage: true,
                        cancellationToken).ConfigureAwait(false);

                    offset += chunkLength;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented, clearArray: true);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task CompleteWritesAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_localFinSent)
            {
                return;
            }

            _localFinSent = true;
            byte[] finFrame = [Stg1Constants.WssFinFrameType];
            await _webSocket.SendAsync(
                finFrame.AsMemory(),
                WebSocketMessageType.Binary,
                endOfMessage: true,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _webSocket.Dispose();
            _underlyingStream?.Dispose();
            _writeLock.Dispose();
            if (Volatile.Read(ref _readInProgress) == 0)
            {
                ReturnReceiveBuffer();
            }
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _webSocket.Dispose();
            if (_underlyingStream is not null)
            {
                await _underlyingStream.DisposeAsync().ConfigureAwait(false);
            }

            _writeLock.Dispose();
            if (Volatile.Read(ref _readInProgress) == 0)
            {
                ReturnReceiveBuffer();
            }
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    private void ReturnReceiveBuffer()
    {
        byte[]? buf = Interlocked.Exchange(ref _receiveBuffer, null);
        if (buf is not null)
        {
            ArrayPool<byte>.Shared.Return(buf, clearArray: true);
        }
    }

    private int CopyBufferedBytes(byte[] receiveBuffer, Span<byte> destination)
    {
        int toCopy = Math.Min(destination.Length, _readCount);
        receiveBuffer.AsSpan(_readOffset, toCopy).CopyTo(destination);
        _readOffset += toCopy;
        _readCount -= toCopy;
        return toCopy;
    }

    private async Task AbortOnProtocolViolationAsync()
    {
        try
        {
            if (_webSocket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                await _webSocket.CloseOutputAsync(
                    WebSocketCloseStatus.ProtocolError,
                    "WSS framing protocol violation",
                    CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (WebSocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
    }
}
