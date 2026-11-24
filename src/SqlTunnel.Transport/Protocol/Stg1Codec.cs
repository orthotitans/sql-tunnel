namespace SqlTunnel.Transport.Protocol;

using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Text;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public sealed record Stg1Request(string RouteId, Guid CorrelationId);

public readonly record struct Stg1Response(byte Status, byte Reason)
{
    public static Stg1Response Ack => new((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok);

    public bool IsAck => Stg1Constants.IsAck(Status, Reason);

    public bool IsKnownPair => Stg1Codec.IsDefinedResponse(Status, Reason);

    public ErrorCode ToErrorCode() => Stg1Constants.MapResponseToErrorCode(Status, Reason);

    public static Stg1Response FromErrorCode(ErrorCode code)
    {
        (byte status, byte reason) = Stg1Constants.MapErrorCodeToResponse(code);
        return new Stg1Response(status, reason);
    }
}

public sealed class Stg1ProtocolException : Exception
{
    public ErrorCode ErrorCode { get; }

    public Stg1ProtocolException(ErrorCode errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public Stg1ProtocolException(ErrorCode errorCode, string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}

public static class Stg1Codec
{
    private static readonly FrozenSet<(byte Status, byte Reason)> DefinedResponses =
    [
        ((byte)Stg1Status.Ok, (byte)Stg1Reason.Ok),
        ((byte)Stg1Status.Denied, (byte)Stg1Reason.Denied),
        ((byte)Stg1Status.TargetError, (byte)Stg1Reason.DnsFailed),
        ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetRefused),
        ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetTimeout),
        ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetUnavailable),
        ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetPolicyFailed),
        ((byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.Busy),
        ((byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.CircuitOpen),
        ((byte)Stg1Status.ProtocolError, (byte)Stg1Reason.Malformed),
        ((byte)Stg1Status.ProtocolError, (byte)Stg1Reason.UnsupportedVersion)
    ];

    public static bool IsDefinedResponse(byte status, byte reason) =>
        DefinedResponses.Contains((status, reason));

    public static bool IsValidRouteId(string? routeId) =>
        !string.IsNullOrEmpty(routeId) &&
        routeId.Length is >= Stg1Constants.MinRouteIdLength and <= Stg1Constants.MaxRouteIdLength &&
        Stg1Constants.RouteIdRegex().IsMatch(routeId);

    public static byte[] EncodeRequest(Stg1Request request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return EncodeRequest(request.RouteId, request.CorrelationId);
    }

    public static byte[] EncodeRequest(string routeId, Guid correlationId)
    {
        ValidateRequestFields(routeId, correlationId);
        int totalLength = Stg1Constants.MagicLength
            + Stg1Constants.RouteIdLengthFieldSize
            + routeId.Length
            + Stg1Constants.CorrelationIdLength;
        byte[] buffer = new byte[totalLength];
        WriteRequest(routeId, correlationId, buffer);
        return buffer;
    }

    public static int WriteRequest(string routeId, Guid correlationId, Span<byte> destination)
    {
        ValidateRequestFields(routeId, correlationId);
        int totalLength = Stg1Constants.MagicLength
            + Stg1Constants.RouteIdLengthFieldSize
            + routeId.Length
            + Stg1Constants.CorrelationIdLength;

        if (destination.Length < totalLength)
        {
            throw new ArgumentException($"Destination buffer must be at least {totalLength} bytes.", nameof(destination));
        }

        Stg1Constants.MagicBytes.CopyTo(destination);
        BinaryPrimitives.WriteUInt16BigEndian(
            destination.Slice(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize),
            (ushort)routeId.Length);

        int routeOffset = Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize;
        Encoding.ASCII.GetBytes(routeId.AsSpan(), destination.Slice(routeOffset, routeId.Length));

        int cidOffset = routeOffset + routeId.Length;
        correlationId.TryWriteBytes(destination.Slice(cidOffset, Stg1Constants.CorrelationIdLength), bigEndian: true, out _);
        return totalLength;
    }

    public static byte[] EncodeResponse(Stg1Response response) => [response.Status, response.Reason];

    public static byte[] EncodeResponse(byte status, byte reason) => [status, reason];

    public static byte[] EncodeErrorResponse(ErrorCode errorCode)
    {
        Stg1Response response = Stg1Response.FromErrorCode(errorCode);
        return [response.Status, response.Reason];
    }

    public static bool TryDecodeRequest(
        ReadOnlySpan<byte> buffer,
        out Stg1Request? request,
        out ErrorCode errorCode,
        out int bytesConsumed)
    {
        request = null;
        bytesConsumed = 0;

        if (buffer.Length < Stg1Constants.MagicLength)
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        ReadOnlySpan<byte> magic = buffer[..Stg1Constants.MagicLength];
        if (!magic.SequenceEqual(Stg1Constants.MagicBytes))
        {
            errorCode = IsStgOtherVersionMagic(magic)
                ? ErrorCode.ProtocolUnsupported
                : ErrorCode.ProtocolInvalid;
            return false;
        }

        const int headerLength = Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize;
        if (buffer.Length < headerLength)
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        ushort routeIdLength = BinaryPrimitives.ReadUInt16BigEndian(
            buffer.Slice(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize));

        if (routeIdLength is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        int totalLength = headerLength + routeIdLength + Stg1Constants.CorrelationIdLength;
        if (buffer.Length < totalLength)
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        ReadOnlySpan<byte> routeBytes = buffer.Slice(headerLength, routeIdLength);
        if (!TryDecodeValidatedRouteId(routeBytes, out string? routeId))
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        ReadOnlySpan<byte> correlationBytes = buffer.Slice(headerLength + routeIdLength, Stg1Constants.CorrelationIdLength);
        var correlationId = new Guid(correlationBytes, bigEndian: true);
        if (correlationId == Guid.Empty)
        {
            errorCode = ErrorCode.ProtocolInvalid;
            return false;
        }

        request = new Stg1Request(routeId!, correlationId);
        errorCode = default;
        bytesConsumed = totalLength;
        return true;
    }

    public static bool TryDecodeResponse(ReadOnlySpan<byte> buffer, out Stg1Response response)
    {
        if (buffer.Length < Stg1Constants.ResponseLength)
        {
            response = default;
            return false;
        }

        response = new Stg1Response(buffer[0], buffer[1]);
        return true;
    }

    public static async ValueTask WriteRequestAsync(
        Stream stream,
        Stg1Request request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(request);

        byte[] payload = EncodeRequest(request);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async ValueTask WriteResponseAsync(
        Stream stream,
        Stg1Response response,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] payload = EncodeResponse(response);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<Stg1Request> ReadRequestAsync(
        Stream stream,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        TimeSpan effectiveTimeout = timeout ?? TimeSpan.FromSeconds(Stg1Constants.DefaultRequestSeconds);
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "Request read timeout must be positive.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);
        CancellationToken ct = timeoutCts.Token;

        byte[] buffer = new byte[Stg1Constants.MaxRequestLength];

        try
        {
            // Read exactly 4 bytes for magic first so unknown/unsupported headers fail immediately
            // and never over-read past the request boundary.
            await ReadExactlyBoundedAsync(
                stream,
                buffer.AsMemory(0, Stg1Constants.MagicLength),
                "Unexpected EOF while reading STG1 magic header.",
                ct).ConfigureAwait(false);

            ReadOnlySpan<byte> magic = buffer.AsSpan(0, Stg1Constants.MagicLength);
            if (!magic.SequenceEqual(Stg1Constants.MagicBytes))
            {
                if (IsStgOtherVersionMagic(magic))
                {
                    throw new Stg1ProtocolException(ErrorCode.ProtocolUnsupported, "Unsupported STG protocol version.");
                }

                throw new Stg1ProtocolException(ErrorCode.ProtocolInvalid, "Invalid STG1 protocol magic.");
            }

            // Read exactly 2 bytes for big-endian uint16 routeIdLength.
            await ReadExactlyBoundedAsync(
                stream,
                buffer.AsMemory(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize),
                "Unexpected EOF while reading STG1 route length.",
                ct).ConfigureAwait(false);

            ushort routeIdLength = BinaryPrimitives.ReadUInt16BigEndian(
                buffer.AsSpan(Stg1Constants.MagicLength, Stg1Constants.RouteIdLengthFieldSize));

            if (routeIdLength is < Stg1Constants.MinRouteIdLength or > Stg1Constants.MaxRouteIdLength)
            {
                throw new Stg1ProtocolException(
                    ErrorCode.ProtocolInvalid,
                    $"STG1 route ID length {routeIdLength} is outside allowed bounds 1..64.");
            }

            const int headerLength = Stg1Constants.MagicLength + Stg1Constants.RouteIdLengthFieldSize;
            int remainingLength = routeIdLength + Stg1Constants.CorrelationIdLength;

            // Read exact remaining length so trailing SQL TDS bytes remain untouched in the stream.
            await ReadExactlyBoundedAsync(
                stream,
                buffer.AsMemory(headerLength, remainingLength),
                "Unexpected EOF while reading STG1 route ID and correlation ID.",
                ct).ConfigureAwait(false);

            if (!TryDecodeValidatedRouteId(buffer.AsSpan(headerLength, routeIdLength), out string? routeId))
            {
                throw new Stg1ProtocolException(ErrorCode.ProtocolInvalid, "STG1 route ID failed format validation.");
            }

            var correlationId = new Guid(
                buffer.AsSpan(headerLength + routeIdLength, Stg1Constants.CorrelationIdLength),
                bigEndian: true);

            if (correlationId == Guid.Empty)
            {
                throw new Stg1ProtocolException(ErrorCode.ProtocolInvalid, "STG1 correlation ID must be non-zero.");
            }

            return new Stg1Request(routeId!, correlationId);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new TimeoutException("Timed out waiting for STG1 request.");
        }
    }

    public static async Task<Stg1Response> ReadResponseAsync(
        Stream stream,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        TimeSpan effectiveTimeout = timeout ?? TimeSpan.FromSeconds(Stg1Constants.DefaultRequestSeconds);
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "Response read timeout must be positive.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);
        CancellationToken ct = timeoutCts.Token;

        byte[] buffer = new byte[Stg1Constants.ResponseLength];
        try
        {
            await ReadExactlyBoundedAsync(
                stream,
                buffer,
                "Unexpected EOF while reading STG1 response.",
                ct).ConfigureAwait(false);

            return new Stg1Response(buffer[0], buffer[1]);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new TimeoutException("Timed out waiting for STG1 response.");
        }
    }

    private static async ValueTask ReadExactlyBoundedAsync(
        Stream stream,
        Memory<byte> buffer,
        string eofMessage,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new Stg1ProtocolException(ErrorCode.ProtocolInvalid, eofMessage);
            }

            offset += read;
        }
    }

    private static void ValidateRequestFields(string routeId, Guid correlationId)
    {
        if (!IsValidRouteId(routeId))
        {
            throw new ArgumentException(
                "Route ID must be 1..64 ASCII characters matching ^[a-z0-9][a-z0-9_-]{0,63}$.",
                nameof(routeId));
        }

        if (correlationId == Guid.Empty)
        {
            throw new ArgumentException("Correlation ID must be a non-zero UUID.", nameof(correlationId));
        }
    }

    private static bool IsStgOtherVersionMagic(ReadOnlySpan<byte> magic) =>
        magic.Length == Stg1Constants.MagicLength &&
        magic[0] == (byte)'S' &&
        magic[1] == (byte)'T' &&
        magic[2] == (byte)'G' &&
        magic[3] != (byte)'1';

    private static bool TryDecodeValidatedRouteId(ReadOnlySpan<byte> routeBytes, out string? routeId)
    {
        foreach (byte b in routeBytes)
        {
            if (b > 0x7F)
            {
                routeId = null;
                return false;
            }
        }

        string candidate = Encoding.ASCII.GetString(routeBytes);
        if (!Stg1Constants.RouteIdRegex().IsMatch(candidate))
        {
            routeId = null;
            return false;
        }

        routeId = candidate;
        return true;
    }
}
