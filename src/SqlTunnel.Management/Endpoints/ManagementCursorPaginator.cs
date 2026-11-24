namespace SqlTunnel.Management.Endpoints;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;

internal sealed class ManagementCursorPaginator
{
    public const int DefaultLimit = 50;
    public const int MaxLimit = 200;
    public const int MaxSnapshotItems = 10_000;
    public const int MaxCursorLength = 512;
    private const int MaxCachedSnapshots = 32;
    private static readonly TimeSpan CursorTtl = TimeSpan.FromMinutes(5);

    private const byte CursorVersion = 1;
    private const int SnapshotIdSize = 16;
    private const int BindingHashSize = 32;
    private const int HmacSize = 32;
    private const int UnsignedPayloadSize = 1 + SnapshotIdSize + sizeof(int) + sizeof(long) + BindingHashSize;
    private const int TotalTokenSize = UnsignedPayloadSize + HmacSize;

    private readonly IClock _clock;
    private readonly byte[] _hmacKey;
    private readonly Lock _cacheLock = new();
    private readonly Dictionary<Guid, CachedSnapshot> _snapshots = new();

    public ManagementCursorPaginator(IClock clock, byte[]? hmacKey = null)
    {
        _clock = clock;
        _hmacKey = hmacKey is { Length: >= 32 }
            ? [.. hmacKey]
            : RandomNumberGenerator.GetBytes(32);
    }

    public PagedResult<T>? Paginate<T>(
        string operation,
        string actorSid,
        string filterSignature,
        int limit,
        string? cursor,
        Func<IReadOnlyList<T>> snapshotFactory,
        out string? errorDetail)
    {
        errorDetail = null;
        if (limit < 1 || limit > MaxLimit)
        {
            errorDetail = $"Parameter 'limit' must be between 1 and {MaxLimit}.";
            return null;
        }

        byte[] bindingHash = ComputeBindingHash(operation, actorSid, filterSignature);
        int offset = 0;
        Guid snapshotId;
        IReadOnlyList<T>? cachedItems = null;

        if (cursor is not null)
        {
            if (!TryDecodeCursor(cursor, bindingHash, out snapshotId, out offset, out errorDetail))
            {
                return null;
            }

            cachedItems = TryGetCachedSnapshot<T>(snapshotId, bindingHash);
        }
        else
        {
            snapshotId = Guid.NewGuid();
        }

        IReadOnlyList<T> items = cachedItems ?? BoundItems(snapshotFactory());
        if (cachedItems is null && items.Count > offset + limit)
        {
            StoreSnapshot(snapshotId, bindingHash, items);
        }

        if (offset >= items.Count)
        {
            return new PagedResult<T>([], null);
        }

        int count = Math.Min(limit, items.Count - offset);
        var slice = new List<T>(count);
        for (int i = 0; i < count; i++)
        {
            slice.Add(items[offset + i]);
        }

        int nextOffset = offset + count;
        string? nextCursor = nextOffset < items.Count
            ? EncodeCursor(snapshotId, nextOffset, bindingHash)
            : null;

        return new PagedResult<T>(slice, nextCursor);
    }

    private static IReadOnlyList<T> BoundItems<T>(IReadOnlyList<T> raw)
    {
        if (raw.Count <= MaxSnapshotItems)
        {
            return raw;
        }

        var bounded = new List<T>(MaxSnapshotItems);
        for (int i = 0; i < MaxSnapshotItems; i++)
        {
            bounded.Add(raw[i]);
        }

        return bounded;
    }

    private IReadOnlyList<T>? TryGetCachedSnapshot<T>(Guid snapshotId, byte[] expectedBindingHash)
    {
        DateTimeOffset now = _clock.UtcNow;
        lock (_cacheLock)
        {
            PruneExpiredLocked(now);
            if (_snapshots.TryGetValue(snapshotId, out CachedSnapshot? entry) &&
                entry.ExpiresAtUtc > now &&
                CryptographicOperations.FixedTimeEquals(entry.BindingHash, expectedBindingHash) &&
                entry.Items is IReadOnlyList<T> typed)
            {
                return typed;
            }

            return null;
        }
    }

    private void StoreSnapshot<T>(Guid snapshotId, byte[] bindingHash, IReadOnlyList<T> items)
    {
        DateTimeOffset now = _clock.UtcNow;
        lock (_cacheLock)
        {
            PruneExpiredLocked(now);
            while (_snapshots.Count >= MaxCachedSnapshots)
            {
                Guid? oldestKey = null;
                DateTimeOffset oldestExpiry = DateTimeOffset.MaxValue;
                foreach (KeyValuePair<Guid, CachedSnapshot> kvp in _snapshots)
                {
                    if (kvp.Value.ExpiresAtUtc < oldestExpiry)
                    {
                        oldestExpiry = kvp.Value.ExpiresAtUtc;
                        oldestKey = kvp.Key;
                    }
                }

                if (oldestKey is null)
                {
                    break;
                }

                _snapshots.Remove(oldestKey.Value);
            }

            _snapshots[snapshotId] = new CachedSnapshot(bindingHash, now + CursorTtl, items);
        }
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        List<Guid>? expired = null;
        foreach (KeyValuePair<Guid, CachedSnapshot> kvp in _snapshots)
        {
            if (kvp.Value.ExpiresAtUtc <= now)
            {
                expired ??= [];
                expired.Add(kvp.Key);
            }
        }

        if (expired is null)
        {
            return;
        }

        foreach (Guid id in expired)
        {
            _snapshots.Remove(id);
        }
    }

    private string EncodeCursor(Guid snapshotId, int offset, ReadOnlySpan<byte> bindingHash)
    {
        DateTimeOffset expiresAt = _clock.UtcNow + CursorTtl;
        byte[] buffer = new byte[TotalTokenSize];
        buffer[0] = CursorVersion;
        snapshotId.TryWriteBytes(buffer.AsSpan(1, SnapshotIdSize));
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(1 + SnapshotIdSize, sizeof(int)), offset);
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(1 + SnapshotIdSize + sizeof(int), sizeof(long)), expiresAt.UtcTicks);
        bindingHash.CopyTo(buffer.AsSpan(1 + SnapshotIdSize + sizeof(int) + sizeof(long), BindingHashSize));

        byte[] mac = HMACSHA256.HashData(_hmacKey, buffer.AsSpan(0, UnsignedPayloadSize));
        mac.CopyTo(buffer.AsSpan(UnsignedPayloadSize, HmacSize));

        return WebEncoders.Base64UrlEncode(buffer);
    }

    private bool TryDecodeCursor(
        string cursor,
        ReadOnlySpan<byte> expectedBindingHash,
        out Guid snapshotId,
        out int offset,
        out string? errorDetail)
    {
        snapshotId = Guid.Empty;
        offset = 0;
        errorDetail = null;

        if (string.IsNullOrWhiteSpace(cursor) || cursor.Length > MaxCursorLength)
        {
            errorDetail = "Invalid pagination cursor.";
            return false;
        }

        byte[] raw;
        try
        {
            raw = WebEncoders.Base64UrlDecode(cursor);
        }
        catch (FormatException)
        {
            errorDetail = "Malformed pagination cursor.";
            return false;
        }

        if (raw.Length != TotalTokenSize || raw[0] != CursorVersion)
        {
            errorDetail = "Malformed pagination cursor.";
            return false;
        }

        ReadOnlySpan<byte> unsignedPayload = raw.AsSpan(0, UnsignedPayloadSize);
        ReadOnlySpan<byte> providedMac = raw.AsSpan(UnsignedPayloadSize, HmacSize);
        byte[] expectedMac = HMACSHA256.HashData(_hmacKey, unsignedPayload);
        if (!CryptographicOperations.FixedTimeEquals(providedMac, expectedMac))
        {
            errorDetail = "Invalid pagination cursor signature.";
            return false;
        }

        snapshotId = new Guid(raw.AsSpan(1, SnapshotIdSize));
        offset = BinaryPrimitives.ReadInt32LittleEndian(raw.AsSpan(1 + SnapshotIdSize, sizeof(int)));
        long expiresAtTicks = BinaryPrimitives.ReadInt64LittleEndian(raw.AsSpan(1 + SnapshotIdSize + sizeof(int), sizeof(long)));
        ReadOnlySpan<byte> tokenBindingHash = raw.AsSpan(1 + SnapshotIdSize + sizeof(int) + sizeof(long), BindingHashSize);

        if (!CryptographicOperations.FixedTimeEquals(tokenBindingHash, expectedBindingHash))
        {
            errorDetail = "Pagination cursor does not match caller, endpoint, or filters.";
            return false;
        }

        if (offset < 0 || offset > MaxSnapshotItems)
        {
            errorDetail = "Pagination cursor offset is out of range.";
            return false;
        }

        DateTimeOffset expiresAt = new(expiresAtTicks, TimeSpan.Zero);
        if (expiresAt <= _clock.UtcNow)
        {
            errorDetail = "Pagination cursor has expired.";
            return false;
        }

        return true;
    }

    private static byte[] ComputeBindingHash(string operation, string actorSid, string filterSignature)
    {
        string canonical = $"{actorSid}\n{operation}\n{filterSignature}";
        return SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
    }

    private sealed record CachedSnapshot(
        byte[] BindingHash,
        DateTimeOffset ExpiresAtUtc,
        object Items);
}
