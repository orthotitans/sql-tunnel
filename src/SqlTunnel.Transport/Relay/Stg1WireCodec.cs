namespace SqlTunnel.Transport.Relay;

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
    public static int EncodeRequest(string routeId, Guid correlationId, Span<byte> destination)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(routeId);

        if (!Stg1Constants.RouteIdRegex().IsMatch(routeId))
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

        byte[] header = new byte[Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize];
        int headerRead = await ReadAtMostAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (headerRead == 0)
        {
            return Stg1ReadResult.Eof();
        }

        if (headerRead < header.Length)
        {
            // Check if the partial header already indicates an unsupported version (e.g. STG2).
            if (headerRead >= Stg1Constants.MagicLength &&
                header[0] == (byte)'S' &&
                header[1] == (byte)'T' &&
                header[2] == (byte)'G' &&
                header[3] != (byte)'1')
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.UnsupportedVersion, ErrorCode.ProtocolUnsupported);
            }

            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        if (header[0] != (byte)'S' || header[1] != (byte)'T' || header[2] != (byte)'G')
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        if (header[3] != (byte)'1')
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.UnsupportedVersion, ErrorCode.ProtocolUnsupported);
        }

        ushort routeIdLength = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize));
        if (routeIdLength is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        int remainderLength = routeIdLength + Stg1Constants.CorrelationIdLength;
        byte[] remainder = new byte[remainderLength];
        int remainderRead = await ReadAtMostAsync(stream, remainder, cancellationToken).ConfigureAwait(false);
        if (remainderRead < remainderLength)
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        ReadOnlySpan<byte> routeBytes = remainder.AsSpan(0, routeIdLength);
        for (int i = 0; i < routeBytes.Length; i++)
        {
            if (routeBytes[i] > 0x7F)
            {
                return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
            }
        }

        string routeId = Encoding.ASCII.GetString(routeBytes);
        if (!Stg1Constants.RouteIdRegex().IsMatch(routeId))
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        ReadOnlySpan<byte> correlationBytes = remainder.AsSpan(routeIdLength, Stg1Constants.CorrelationIdLength);
        bool allZero = true;
        for (int i = 0; i < correlationBytes.Length; i++)
        {
            if (correlationBytes[i] != 0)
            {
                allZero = false;
                break;
            }
        }

        if (allZero)
        {
            return Stg1ReadResult.Fail(Stg1Status.ProtocolError, Stg1Reason.Malformed, ErrorCode.ProtocolInvalid);
        }

        var correlationId = new Guid(correlationBytes, bigEndian: true);
        return Stg1ReadResult.Ok(new Stg1ParsedRequest(routeId, correlationId));
    }

    public static async ValueTask<(bool Success, byte Status, byte Reason)> ReadResponseAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] response = new byte[Stg1Constants.ResponseLength];
        int read = await ReadAtMostAsync(stream, response, cancellationToken).ConfigureAwait(false);
        if (read < Stg1Constants.ResponseLength)
        {
            return (false, (byte)Stg1Status.ProtocolError, (byte)Stg1Reason.Malformed);
        }

        return (true, response[0], response[1]);
    }

    private static async ValueTask<int> ReadAtMostAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
        }

        return totalRead;
    }
}
