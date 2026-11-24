namespace SqlTunnel.Core.Policy;

using System.Net;
using System.Net.Sockets;

/// <summary>
/// Canonicalized IPv4 or IPv6 CIDR range supporting IPv4-mapped IPv6 normalization and subset coverage checks.
/// </summary>
public readonly record struct IpCidr
{
    private readonly byte[] _networkBytes;

    private IpCidr(IPAddress networkAddress, byte[] networkBytes, int prefixLength)
    {
        NetworkAddress = networkAddress;
        _networkBytes = networkBytes;
        PrefixLength = prefixLength;
    }

    public IPAddress NetworkAddress { get; }

    public int PrefixLength { get; }

    public AddressFamily Family => NetworkAddress.AddressFamily;

    public int MaxPrefixLength => Family == AddressFamily.InterNetwork ? 32 : 128;

    public static IPAddress NormalizeAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public static IpCidr Parse(string cidr)
    {
        if (!TryParse(cidr, out IpCidr result))
        {
            throw new FormatException($"Invalid CIDR notation '{cidr}'.");
        }

        return result;
    }

    public static bool TryParse(string? cidr, out IpCidr result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        int slashIndex = cidr.IndexOf('/', StringComparison.Ordinal);
        if (slashIndex <= 0 || slashIndex == cidr.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<char> ipSpan = cidr.AsSpan(0, slashIndex);
        ReadOnlySpan<char> prefixSpan = cidr.AsSpan(slashIndex + 1);

        if (!IPAddress.TryParse(ipSpan, out IPAddress? parsedIp))
        {
            return false;
        }

        IPAddress normalized = NormalizeAddress(parsedIp);
        int maxBits = normalized.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;

        if (!int.TryParse(prefixSpan, out int prefixLength) || prefixLength < 0 || prefixLength > maxBits)
        {
            return false;
        }

        byte[] bytes = normalized.GetAddressBytes();
        MaskBytes(bytes, prefixLength);
        IPAddress canonicalNetwork = new(bytes);
        result = new IpCidr(canonicalNetwork, bytes, prefixLength);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (_networkBytes is null)
        {
            return false;
        }

        Span<byte> candidateBytes = stackalloc byte[16];
        if (address.IsIPv4MappedToIPv6)
        {
            if (Family != AddressFamily.InterNetwork ||
                !address.TryWriteBytes(candidateBytes, out int mappedWritten) ||
                mappedWritten != 16)
            {
                return false;
            }

            return BytesMatchPrefix(_networkBytes, candidateBytes.Slice(12, 4), PrefixLength);
        }

        if (address.AddressFamily != Family ||
            !address.TryWriteBytes(candidateBytes, out int written) ||
            written != _networkBytes.Length)
        {
            return false;
        }

        return BytesMatchPrefix(_networkBytes, candidateBytes[..written], PrefixLength);
    }

    public bool IsCoveredBy(IReadOnlyList<IpCidr> candidates)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (_networkBytes is null)
        {
            return false;
        }

        var relevant = new List<IpCidr>();
        foreach (IpCidr candidate in candidates)
        {
            if (candidate._networkBytes is null || candidate.Family != Family)
            {
                continue;
            }

            if (candidate.PrefixLength <= PrefixLength && candidate.Contains(NetworkAddress))
            {
                return true;
            }

            if (candidate.PrefixLength > PrefixLength && Contains(candidate.NetworkAddress))
            {
                relevant.Add(candidate);
            }
        }

        if (relevant.Count == 0 || PrefixLength >= MaxPrefixLength)
        {
            return false;
        }

        return IsCoveredRecursive(_networkBytes, PrefixLength, MaxPrefixLength, relevant);
    }

    public static bool AreCidrsTightened(IReadOnlyList<IpCidr> oldCidrs, IReadOnlyList<IpCidr> newCidrs)
    {
        ArgumentNullException.ThrowIfNull(oldCidrs);
        ArgumentNullException.ThrowIfNull(newCidrs);

        foreach (IpCidr oldCidr in oldCidrs)
        {
            if (!oldCidr.IsCoveredBy(newCidrs))
            {
                return true;
            }
        }

        return false;
    }

    public override string ToString() => $"{NetworkAddress}/{PrefixLength}";

    private static bool IsCoveredRecursive(
        byte[] prefixBytes,
        int prefixLength,
        int maxPrefixLength,
        List<IpCidr> relevantCandidates)
    {
        foreach (IpCidr candidate in relevantCandidates)
        {
            if (candidate.PrefixLength <= prefixLength &&
                BytesMatchPrefix(candidate._networkBytes, prefixBytes, candidate.PrefixLength))
            {
                return true;
            }
        }

        if (prefixLength >= maxPrefixLength)
        {
            return false;
        }

        bool hasMoreSpecific = false;
        foreach (IpCidr candidate in relevantCandidates)
        {
            if (candidate.PrefixLength > prefixLength &&
                BytesMatchPrefix(prefixBytes, candidate._networkBytes, prefixLength))
            {
                hasMoreSpecific = true;
                break;
            }
        }

        if (!hasMoreSpecific)
        {
            return false;
        }

        int nextPrefix = prefixLength + 1;
        int byteIndex = prefixLength / 8;
        byte bitMask = (byte)(0x80 >> (prefixLength % 8));

        byte[] zeroHalf = (byte[])prefixBytes.Clone();
        zeroHalf[byteIndex] &= (byte)~bitMask;
        if (!IsCoveredRecursive(zeroHalf, nextPrefix, maxPrefixLength, relevantCandidates))
        {
            return false;
        }

        byte[] oneHalf = (byte[])prefixBytes.Clone();
        oneHalf[byteIndex] |= bitMask;
        return IsCoveredRecursive(oneHalf, nextPrefix, maxPrefixLength, relevantCandidates);
    }

    private static void MaskBytes(byte[] bytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        if (fullBytes < bytes.Length && remainingBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            bytes[fullBytes] &= mask;
            fullBytes++;
        }

        for (int i = fullBytes; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }
    }

    private static bool BytesMatchPrefix(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        for (int i = 0; i < fullBytes; i++)
        {
            if (left[i] != right[i])
            {
                return false;
            }
        }

        int remainingBits = prefixLength % 8;
        if (remainingBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((left[fullBytes] & mask) != (right[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }
}
