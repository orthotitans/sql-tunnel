namespace SqlTunnel.Management.Endpoints;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

public sealed class HmacCsrfTokenIssuer : ICsrfTokenIssuer
{
    private static readonly TimeSpan TokenTtl = TimeSpan.FromMinutes(30);
    private const int NonceSize = 16;
    private const int HmacSize = 32;
    private const int MinTokenLength = 16;
    private const int MaxTokenLength = 512;

    private readonly IClock _clock;
    private readonly byte[] _hmacKey;

    public HmacCsrfTokenIssuer(IClock clock, byte[]? hmacKey = null)
    {
        _clock = clock;
        if (hmacKey is { Length: >= 32 })
        {
            _hmacKey = [.. hmacKey];
        }
        else
        {
            _hmacKey = RandomNumberGenerator.GetBytes(32);
        }
    }

    public string IssueToken(AuthIdentity caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentException.ThrowIfNullOrWhiteSpace(caller.ActorSid);

        long issuedAtTicks = _clock.UtcNow.UtcTicks;
        Span<byte> nonce = stackalloc byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);

        byte[] payload = BuildPayload(caller.ActorSid, issuedAtTicks, nonce);
        byte[] mac = HMACSHA256.HashData(_hmacKey, payload);

        byte[] tokenBytes = new byte[1 + sizeof(long) + NonceSize + HmacSize];
        tokenBytes[0] = 1;
        BinaryPrimitives.WriteInt64LittleEndian(tokenBytes.AsSpan(1, sizeof(long)), issuedAtTicks);
        nonce.CopyTo(tokenBytes.AsSpan(1 + sizeof(long), NonceSize));
        mac.CopyTo(tokenBytes.AsSpan(1 + sizeof(long) + NonceSize, HmacSize));

        return WebEncoders.Base64UrlEncode(tokenBytes);
    }

    public bool ValidateToken(AuthIdentity caller, string? token)
    {
        if (caller is null || string.IsNullOrWhiteSpace(caller.ActorSid))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(token) ||
            token.Length < MinTokenLength ||
            token.Length > MaxTokenLength)
        {
            return false;
        }

        byte[] tokenBytes;
        try
        {
            tokenBytes = WebEncoders.Base64UrlDecode(token);
        }
        catch (FormatException)
        {
            return false;
        }

        const int expectedLength = 1 + sizeof(long) + NonceSize + HmacSize;
        if (tokenBytes.Length != expectedLength || tokenBytes[0] != 1)
        {
            return false;
        }

        long issuedAtTicks = BinaryPrimitives.ReadInt64LittleEndian(tokenBytes.AsSpan(1, sizeof(long)));
        ReadOnlySpan<byte> nonce = tokenBytes.AsSpan(1 + sizeof(long), NonceSize);
        ReadOnlySpan<byte> providedMac = tokenBytes.AsSpan(1 + sizeof(long) + NonceSize, HmacSize);

        DateTimeOffset issuedAt = new(issuedAtTicks, TimeSpan.Zero);
        DateTimeOffset now = _clock.UtcNow;
        if (issuedAt > now.AddMinutes(1) || (now - issuedAt) > TokenTtl)
        {
            return false;
        }

        byte[] payload = BuildPayload(caller.ActorSid, issuedAtTicks, nonce);
        byte[] expectedMac = HMACSHA256.HashData(_hmacKey, payload);

        return CryptographicOperations.FixedTimeEquals(providedMac, expectedMac);
    }

    private static byte[] BuildPayload(string actorSid, long issuedAtTicks, ReadOnlySpan<byte> nonce)
    {
        int sidByteCount = Encoding.UTF8.GetByteCount(actorSid);
        byte[] payload = new byte[1 + sizeof(long) + sizeof(int) + sidByteCount + NonceSize];
        payload[0] = 1;
        BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(1, sizeof(long)), issuedAtTicks);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(1 + sizeof(long), sizeof(int)), sidByteCount);
        Encoding.UTF8.GetBytes(actorSid, payload.AsSpan(1 + sizeof(long) + sizeof(int), sidByteCount));
        nonce.CopyTo(payload.AsSpan(1 + sizeof(long) + sizeof(int) + sidByteCount, NonceSize));
        return payload;
    }
}
