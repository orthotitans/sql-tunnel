namespace SqlTunnel.Core.Observability;

using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SqlTunnel.Core.Errors;

internal sealed record LogCursorState(
    long SnapshotAnchorSequence,
    long LastTimestampUtcTicks,
    long LastSequenceNumber,
    int ReturnedCount,
    DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Produces and verifies HMAC-SHA256 signed, TTL-bounded, filter-bound opaque pagination cursors.
/// </summary>
internal sealed class SignedLogCursorCodec
{
    public const int MaxCursorStringLength = 512;
    private const byte CursorVersion = 1;
    private const int PayloadLength = 1 + 8 + 8 + 8 + 8 + 4 + 32; // 69 bytes
    private const int HmacLength = 32;
    private const int TotalLength = PayloadLength + HmacLength; // 101 bytes

    private readonly byte[] _signingKey;

    public SignedLogCursorCodec(byte[]? signingKey = null)
    {
        if (signingKey is not null)
        {
            if (signingKey.Length < 16)
            {
                throw new ArgumentException("Cursor signing key must be at least 16 bytes.", nameof(signingKey));
            }

            _signingKey = signingKey.ToArray();
        }
        else
        {
            _signingKey = RandomNumberGenerator.GetBytes(32);
        }
    }

    public string Encode(
        LogCursorState state,
        string endpoint,
        string actorSid,
        ExtendedLogQueryFilter filter)
    {
        Span<byte> buffer = stackalloc byte[TotalLength];
        buffer[0] = CursorVersion;
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(1, 8), state.ExpiresAtUtc.ToUniversalTime().UtcTicks);
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(9, 8), state.SnapshotAnchorSequence);
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(17, 8), state.LastTimestampUtcTicks);
        BinaryPrimitives.WriteInt64BigEndian(buffer.Slice(25, 8), state.LastSequenceNumber);
        BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(33, 4), state.ReturnedCount);

        ComputeBindingHash(endpoint, actorSid, filter, buffer.Slice(37, 32));
        HMACSHA256.HashData(_signingKey, buffer[..PayloadLength], buffer.Slice(PayloadLength, HmacLength));

        return Base64Url.EncodeToString(buffer);
    }

    public LogCursorState DecodeAndValidate(
        string cursor,
        string endpoint,
        string actorSid,
        ExtendedLogQueryFilter filter,
        DateTimeOffset nowUtc,
        int maxSnapshotRecords)
    {
        if (string.IsNullOrWhiteSpace(cursor) || cursor.Length > MaxCursorStringLength)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Invalid pagination cursor.");
        }

        Span<byte> decoded = stackalloc byte[TotalLength];
        bool decodedOk;
        int bytesWritten;
        try
        {
            decodedOk = Base64Url.TryDecodeFromChars(cursor, decoded, out bytesWritten);
        }
        catch (FormatException)
        {
            decodedOk = false;
            bytesWritten = 0;
        }

        if (!decodedOk || bytesWritten != TotalLength)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Malformed pagination cursor.");
        }

        if (decoded[0] != CursorVersion)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Unsupported pagination cursor version.");
        }

        Span<byte> expectedHmac = stackalloc byte[HmacLength];
        HMACSHA256.HashData(_signingKey, decoded[..PayloadLength], expectedHmac);
        if (!CryptographicOperations.FixedTimeEquals(decoded.Slice(PayloadLength, HmacLength), expectedHmac))
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Pagination cursor signature is invalid.");
        }

        Span<byte> expectedBindingHash = stackalloc byte[32];
        ComputeBindingHash(endpoint, actorSid, filter, expectedBindingHash);
        if (!CryptographicOperations.FixedTimeEquals(decoded.Slice(37, 32), expectedBindingHash))
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Pagination cursor does not match query context.");
        }

        long expiresTicks = BinaryPrimitives.ReadInt64BigEndian(decoded.Slice(1, 8));
        if (expiresTicks < DateTimeOffset.MinValue.UtcTicks || expiresTicks > DateTimeOffset.MaxValue.UtcTicks)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Pagination cursor expiration is invalid.");
        }

        var expiresAtUtc = new DateTimeOffset(expiresTicks, TimeSpan.Zero);
        if (nowUtc.ToUniversalTime() >= expiresAtUtc)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Pagination cursor has expired.");
        }

        long snapshotAnchorSeq = BinaryPrimitives.ReadInt64BigEndian(decoded.Slice(9, 8));
        long lastTsTicks = BinaryPrimitives.ReadInt64BigEndian(decoded.Slice(17, 8));
        long lastSeq = BinaryPrimitives.ReadInt64BigEndian(decoded.Slice(25, 8));
        int returnedCount = BinaryPrimitives.ReadInt32BigEndian(decoded.Slice(33, 4));

        if (snapshotAnchorSeq < 0 || lastSeq < 0 || returnedCount < 0 || returnedCount > maxSnapshotRecords)
        {
            throw new ObservabilityRequestException(ErrorCode.InvalidRequest, "Pagination cursor state is out of range.");
        }

        return new LogCursorState(snapshotAnchorSeq, lastTsTicks, lastSeq, returnedCount, expiresAtUtc);
    }

    private static void ComputeBindingHash(
        string endpoint,
        string actorSid,
        ExtendedLogQueryFilter filter,
        Span<byte> destination)
    {
        string canonical = string.Join(
            '\0',
            endpoint,
            actorSid,
            filter.Level?.ToString() ?? string.Empty,
            filter.MinimumLevel?.ToString() ?? string.Empty,
            filter.Category?.ToLowerInvariant() ?? string.Empty,
            filter.RouteId?.ToLowerInvariant() ?? string.Empty,
            filter.CorrelationId?.ToString("N") ?? string.Empty,
            filter.SinceUtc?.ToUniversalTime().UtcTicks.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            filter.UntilUtc?.ToUniversalTime().UtcTicks.ToString(CultureInfo.InvariantCulture) ?? string.Empty);

        byte[] utf8 = Encoding.UTF8.GetBytes(canonical);
        SHA256.HashData(utf8, destination);
    }
}
