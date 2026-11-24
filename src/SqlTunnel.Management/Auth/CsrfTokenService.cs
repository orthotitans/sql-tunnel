namespace SqlTunnel.Management.Auth;

using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

public enum CsrfFailureReason
{
    None = 0,
    Missing,
    Malformed,
    InvalidSignatureOrIdentity,
    Expired
}

public sealed record CsrfValidationResult(
    bool IsValid,
    CsrfFailureReason FailureReason)
{
    public static CsrfValidationResult Valid { get; } = new(true, CsrfFailureReason.None);

    public static CsrfValidationResult Fail(CsrfFailureReason reason) => new(false, reason);
}

public sealed class CsrfTokenService
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromMinutes(30);

    private const byte TokenVersion = 1;
    private const int NonceSizeBytes = 16;
    private const int PayloadSizeBytes = 1 + sizeof(long) + sizeof(long) + NonceSizeBytes;
    private const int TagSizeBytes = 32;
    private const int MinTokenLength = 16;
    private const int MaxTokenLength = 512;

    private readonly IClock _clock;
    private readonly TimeSpan _ttl;
    private readonly byte[] _hmacKey;

    public CsrfTokenService(IClock? clock = null, TimeSpan? ttl = null, byte[]? hmacKey = null)
    {
        _clock = clock ?? SystemClock.Instance;
        _ttl = ttl ?? DefaultTtl;
        if (_ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "CSRF token TTL must be positive.");
        }

        if (hmacKey is null)
        {
            _hmacKey = RandomNumberGenerator.GetBytes(32);
        }
        else
        {
            if (hmacKey.Length < 32)
            {
                throw new ArgumentException("CSRF HMAC key must be at least 32 bytes.", nameof(hmacKey));
            }

            _hmacKey = hmacKey.ToArray();
        }
    }

    public TimeSpan TimeToLive => _ttl;

    public string IssueToken(string actorSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        long issuedAtTicks = _clock.UtcNow.UtcTicks;
        long expiresAtTicks = issuedAtTicks + _ttl.Ticks;

        byte[] payload = new byte[PayloadSizeBytes];
        payload[0] = TokenVersion;
        BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(1, sizeof(long)), issuedAtTicks);
        BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(1 + sizeof(long), sizeof(long)), expiresAtTicks);
        RandomNumberGenerator.Fill(payload.AsSpan(1 + sizeof(long) + sizeof(long), NonceSizeBytes));

        byte[] tag = ComputeTag(payload, actorSid);

        string payloadEncoded = Base64Url.EncodeToString(payload);
        string tagEncoded = Base64Url.EncodeToString(tag);
        return $"{payloadEncoded}.{tagEncoded}";
    }

    public CsrfValidationResult ValidateToken(string? token, string? actorSid)
    {
        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(actorSid))
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Missing);
        }

        if (token.Length is < MinTokenLength or > MaxTokenLength)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }

        int separatorIndex = token.IndexOf('.', StringComparison.Ordinal);
        if (separatorIndex <= 0 ||
            separatorIndex >= token.Length - 1 ||
            token.IndexOf('.', separatorIndex + 1) >= 0)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }

        ReadOnlySpan<char> payloadPart = token.AsSpan(0, separatorIndex);
        ReadOnlySpan<char> tagPart = token.AsSpan(separatorIndex + 1);

        byte[] payload = new byte[PayloadSizeBytes];
        byte[] actualTag = new byte[TagSizeBytes];

        try
        {
            if (!Base64Url.TryDecodeFromChars(payloadPart, payload, out int payloadWritten) ||
                payloadWritten != PayloadSizeBytes ||
                !Base64Url.TryDecodeFromChars(tagPart, actualTag, out int tagWritten) ||
                tagWritten != TagSizeBytes)
            {
                return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
            }
        }
        catch (FormatException)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }
        catch (ArgumentException)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }

        if (payload[0] != TokenVersion)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }

        byte[] expectedTag = ComputeTag(payload, actorSid);
        if (!CryptographicOperations.FixedTimeEquals(expectedTag, actualTag))
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.InvalidSignatureOrIdentity);
        }

        long issuedAtTicks = BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1, sizeof(long)));
        long expiresAtTicks = BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1 + sizeof(long), sizeof(long)));

        if (expiresAtTicks <= issuedAtTicks || (expiresAtTicks - issuedAtTicks) != _ttl.Ticks)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Malformed);
        }

        long nowTicks = _clock.UtcNow.UtcTicks;
        if (nowTicks >= expiresAtTicks || issuedAtTicks > nowTicks + TimeSpan.FromMinutes(1).Ticks)
        {
            return CsrfValidationResult.Fail(CsrfFailureReason.Expired);
        }

        return CsrfValidationResult.Valid;
    }

    private byte[] ComputeTag(ReadOnlySpan<byte> payload, string actorSid)
    {
        string normalizedSid = actorSid.Trim().ToUpperInvariant();
        int sidByteCount = Encoding.UTF8.GetByteCount(normalizedSid);
        byte[] input = new byte[payload.Length + sidByteCount];
        payload.CopyTo(input);
        Encoding.UTF8.GetBytes(normalizedSid, input.AsSpan(payload.Length));

        return HMACSHA256.HashData(_hmacKey, input);
    }
}
