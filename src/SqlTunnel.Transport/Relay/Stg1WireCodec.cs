namespace SqlTunnel.Transport.Relay;

using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public sealed record Stg1ParsedRequest(string RouteId, Guid CorrelationId);

public enum Stg1ReadOutcome
{
    Success,
    EndOfStream,
    Invalid
}

public sealed record Stg1ReadResult(
    Stg1ReadOutcome Outcome,
    Stg1ParsedRequest? Request,
    byte FailureStatus,
    byte FailureReason,
    ErrorCode? ErrorCode)
{
    public static Stg1ReadResult Ok(Stg1ParsedRequest request) =>
        new(Stg1ReadOutcome.Success, request, (byte)Stg1Status.Ok, (byte)Stg1Reason.Ok, null);

    public static Stg1ReadResult Eof() =>
        new(Stg1ReadOutcome.EndOfStream, null, (byte)Stg1Status.ProtocolError, (byte)Stg1Reason.Malformed, Core.Errors.ErrorCode.ProtocolInvalid);

    public static Stg1ReadResult Fail(Stg1Status status, Stg1Reason reason, ErrorCode errorCode) =>
        new(Stg1ReadOutcome.Invalid, null, (byte)status, (byte)reason, errorCode);
}

public static class Stg1WireCodec
{
    private static readonly SearchValues<char> RouteTailChars =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789_-");

    private static readonly SearchValues<byte> RouteTailBytes =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789_-"u8);

    public static int EncodeRequest(string routeId, Guid correlationId, Span<byte> destination)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!IsValidRouteIdChars(routeId.AsSpan()))
        {
            throw new ArgumentException("Route ID does not satisfy STG1 ASCII constraints.", nameof(routeId));
        }

        if (correlationId == Guid.Empty)
        {
            throw new ArgumentException("Correlation ID must be non-zero.", nameof(correlationId));
        }

        int routeByteCount = Encoding.ASCII.GetByteCount(routeId);
        int totalLength = Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize + routeByteCount + Stg1Constants.CorrelationIdLength;
        if (destination.Length < totalLength)
        {
            throw new ArgumentException($"Destination buffer must be at least {totalLength} bytes.", nameof(destination));
        }

        Stg1Constants.MagicBytes.CopyTo(destination);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize), (ushort)routeByteCount);
        Encoding.ASCII.GetBytes(routeId.AsSpan(), destination.Slice(Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize, routeByteCount));

        Span<byte> correlationSpan = destination.Slice(Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize + routeByteCount, Stg1Constants.CorrelationIdLength);
        if (!correlationId.TryWriteBytes(correlationSpan, bigEndian: true, out int written) || written != Stg1Constants.CorrelationIdLength)
        {
            throw new InvalidOperationException("Failed to serialize big-endian correlation ID.");
        }

        return totalLength;
    }

    public static byte[] EncodeRequest(string routeId, Guid correlationId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);
        int routeByteCount = Encoding.ASCII.GetByteCount(routeId);
        byte[] buffer = new byte[Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize + routeByteCount + Stg1Constants.CorrelationIdLength];
        _ = EncodeRequest(routeId, correlationId, buffer);
        return buffer;
    }

    public static void EncodeResponse(byte status, byte reason, Span<byte> destination)
    {
        if (destination.Length < Stg1Constants.ResponseLength)
        {
            throw new ArgumentException("Destination buffer must be at least 2 bytes.", nameof(destination));
        }

        destination[0] = status;
        destination[1] = reason;
    }

    public static async ValueTask<Stg1ReadResult> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] buffer = ArrayPool<byte>.Shared.Rent(Stg1Constants.MaxRequestLength);
        try
        {
            // 1. Read 4-byte magic first so unsupported versions (e.g. STG2) fail immediately with 4/9.
            int magicRead = await ReadAtMostAsync(stream, buffer.AsMemory(0, Stg1Constants.MagicLength), cancellationToken).ConfigureAwait(false);
            if (magicRead == 0)
            {
                return Stg1ReadResult.Eof();
            }

            if (magicRead < Stg1Constants.MagicLength)
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            if (buffer[0] != (byte)'S' || buffer[1] != (byte)'T' || buffer[2] != (byte)'G')
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            if (buffer[3] != (byte)'1')
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.UnsupportedVersion, ErrorCode.ProtocolUnsupported);
            }

            // 2. Read 2-byte big-endian route ID length.
            int lengthRead = await ReadAtMostAsync(stream, buffer.AsMemory(0, Stg1Constants.RouteIdLengthFieldSize), cancellationToken).ConfigureAwait(false);
            if (lengthRead < Stg1Constants.RouteIdLengthFieldSize)
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            ushort routeIdLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(0, Stg1Constants.RouteIdLengthFieldSize));
            if (routeIdLength is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            // 3. Read exact route ID + 16-byte correlation ID.
            int remainderLength = routeIdLength + Stg1Constants.CorrelationIdLength;
            int remainderRead = await ReadAtMostAsync(stream, buffer.AsMemory(0, remainderLength), cancellationToken).ConfigureAwait(false);
            if (remainderRead < remainderLength)
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            ReadOnlySpan<byte> routeBytes = buffer.AsSpan(0, routeIdLength);
            if (!IsValidRouteIdBytes(routeBytes))
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            ReadOnlySpan<byte> correlationBytes = buffer.AsSpan(routeIdLength, Stg1Constants.CorrelationIdLength);
            if (!correlationBytes.ContainsAnyExcept((byte)0))
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }

            string routeId = Encoding.ASCII.GetString(routeBytes);
            var correlationId = new Guid(correlationBytes, bigEndian: true);
            return Stg1ReadResult.Ok(new Stg1ParsedRequest(routeId, correlationId));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    public static async ValueTask<(bool Success, byte Status, byte Reason)> ReadResponseAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] response = ArrayPool<byte>.Shared.Rent(Stg1Constants.ResponseLength);
        try
        {
            int read = await ReadAtMostAsync(stream, response.AsMemory(0, Stg1Constants.ResponseLength), cancellationToken).ConfigureAwait(false);
            if (read < Stg1Constants.ResponseLength)
            {
                return (false, (byte)Stg1Status.ProtocolError, (byte)Stg1Reason.Malformed);
            }

            return (true, response[0], response[1]);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(response, clearArray: false);
        }
    }

    private static ValueTask<int> ReadAtMostAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (buffer.IsEmpty)
        {
            return ValueTask.FromResult(0);
        }

        ValueTask<int> firstRead = stream.ReadAsync(buffer, cancellationToken);
        if (firstRead.IsCompletedSuccessfully)
        {
            int read = firstRead.Result;
            if (read == 0 || read == buffer.Length)
            {
                return ValueTask.FromResult(read);
            }

            return ReadRemainderAsync(stream, buffer, read, cancellationToken);
        }

        return AwaitFirstAndRemainderAsync(firstRead, stream, buffer, cancellationToken);
    }

    private static async ValueTask<int> AwaitFirstAndRemainderAsync(
        ValueTask<int> firstRead,
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int read = await firstRead.ConfigureAwait(false);
        if (read == 0 || read == buffer.Length)
        {
            return read;
        }

        return await ReadRemainderAsync(stream, buffer, read, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<int> ReadRemainderAsync(
        Stream stream,
        Memory<byte> buffer,
        int totalRead,
        CancellationToken cancellationToken)
    {
        while (totalRead < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.Slice(totalRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
        }

        return totalRead;
    }

    private static bool IsValidRouteIdChars(ReadOnlySpan<char> chars)
    {
        if (chars.Length is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
        {
            return false;
        }

        char first = chars[0];
        if (first is not ((>= 'a' and <= 'z') or (>= '0' and <= '9')))
        {
            return false;
        }

        return chars.Length == 1 || !chars[1..].ContainsAnyExcept(RouteTailChars);
    }

    private static bool IsValidRouteIdBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
        {
            return false;
        }

        byte first = bytes[0];
        if (first is not ((>= (byte)'a' and <= (byte)'z') or (>= (byte)'0' and <= (byte)'9')))
        {
            return false;
        }

        return bytes.Length == 1 || !bytes[1..].ContainsAnyExcept(RouteTailBytes);
    }
}
