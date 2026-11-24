namespace SqlTunnel.Core.Configuration.Validation;

using System.Net;
using System.Net.Sockets;

internal readonly record struct CanonicalCidr(IPAddress Network, int PrefixLength)
{
    public bool Contains(IPAddress address)
    {
        if (address.AddressFamily != Network.AddressFamily)
        {
            return false;
        }

        return HasMatchingPrefix(Network.GetAddressBytes(), address.GetAddressBytes(), PrefixLength);
    }

    public bool IsSubsetOf(CanonicalCidr supernet)
    {
        if (Network.AddressFamily != supernet.Network.AddressFamily || PrefixLength < supernet.PrefixLength)
        {
            return false;
        }

        return HasMatchingPrefix(supernet.Network.GetAddressBytes(), Network.GetAddressBytes(), supernet.PrefixLength);
    }

    public override string ToString() => $"{Network}/{PrefixLength}";

    private static bool HasMatchingPrefix(byte[] expected, byte[] candidate, int prefixBits)
    {
        int fullBytes = prefixBits / 8;
        for (int i = 0; i < fullBytes; i++)
        {
            if (expected[i] != candidate[i])
            {
                return false;
            }
        }

        int remainingBits = prefixBits % 8;
        if (remainingBits == 0)
        {
            return true;
        }

        byte mask = (byte)(0xFF << (8 - remainingBits));
        return (expected[fullBytes] & mask) == (candidate[fullBytes] & mask);
    }
}

internal static class NetworkAddressValidator
{
    private static readonly CanonicalCidr[] PrivateIpv4Cidrs =
    [
        new(IPAddress.Parse("10.0.0.0"), 8),
        new(IPAddress.Parse("172.16.0.0"), 12),
        new(IPAddress.Parse("192.168.0.0"), 16)
    ];

    private static readonly CanonicalCidr PrivateIpv6UlaCidr = new(IPAddress.Parse("fc00::"), 7);

    private static readonly CanonicalCidr Ipv4LoopbackCidr = new(IPAddress.Parse("127.0.0.0"), 8);
    private static readonly CanonicalCidr Ipv6LoopbackCidr = new(IPAddress.IPv6Loopback, 128);

    private static readonly CanonicalCidr Ipv4UnspecifiedCidr = new(IPAddress.Parse("0.0.0.0"), 8);
    private static readonly CanonicalCidr Ipv4LinkLocalCidr = new(IPAddress.Parse("169.254.0.0"), 16);
    private static readonly CanonicalCidr Ipv4MulticastCidr = new(IPAddress.Parse("224.0.0.0"), 4);
    private static readonly CanonicalCidr Ipv4ReservedHighCidr = new(IPAddress.Parse("240.0.0.0"), 4);

    private static readonly CanonicalCidr Ipv6UnspecifiedCidr = new(IPAddress.IPv6None, 128);
    private static readonly CanonicalCidr Ipv6LinkLocalCidr = new(IPAddress.Parse("fe80::"), 10);
    private static readonly CanonicalCidr Ipv6MulticastCidr = new(IPAddress.Parse("ff00::"), 8);

    public static bool TryParseStrictLiteralIp(string value, out IPAddress address, out string? error)
    {
        address = IPAddress.None;
        error = null;

        if (string.IsNullOrWhiteSpace(value))
        {
            error = "IP address cannot be empty.";
            return false;
        }

        if (value.Contains('%', StringComparison.Ordinal) || value.Any(char.IsWhiteSpace))
        {
            error = $"'{value}' is not a canonical literal IP address.";
            return false;
        }

        if (!IPAddress.TryParse(value, out IPAddress? parsed))
        {
            error = $"'{value}' is not a valid literal IP address.";
            return false;
        }

        if (parsed.IsIPv4MappedToIPv6)
        {
            error = $"IPv4-mapped IPv6 literal '{value}' is not permitted.";
            return false;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetwork &&
            !string.Equals(parsed.ToString(), value, StringComparison.Ordinal))
        {
            error = $"IPv4 address '{value}' must be written in canonical dotted-quad notation.";
            return false;
        }

        address = parsed;
        return true;
    }

    public static bool LooksLikeIpAttempt(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        if (value.Contains(':', StringComparison.Ordinal) &&
            !value.Contains("://", StringComparison.Ordinal))
        {
            return true;
        }

        return value.All(c => char.IsAsciiDigit(c) || c == '.');
    }

    public static bool TryParseCanonicalCidr(string value, out CanonicalCidr cidr, out string? error)
    {
        cidr = default;
        error = null;

        if (string.IsNullOrWhiteSpace(value))
        {
            error = "CIDR cannot be empty.";
            return false;
        }

        int slashIndex = value.IndexOf('/', StringComparison.Ordinal);
        if (slashIndex <= 0 || slashIndex != value.LastIndexOf('/'))
        {
            error = $"'{value}' is not a valid CIDR notation.";
            return false;
        }

        string ipPart = value[..slashIndex];
        string prefixPart = value[(slashIndex + 1)..];

        if (!TryParseStrictLiteralIp(ipPart, out IPAddress ip, out string? ipError))
        {
            error = ipError ?? $"CIDR '{value}' has an invalid IP prefix.";
            return false;
        }

        if (prefixPart.Length == 0 ||
            !prefixPart.All(char.IsAsciiDigit) ||
            (prefixPart.Length > 1 && prefixPart[0] == '0') ||
            !int.TryParse(prefixPart, out int prefixLength))
        {
            error = $"CIDR '{value}' has an invalid prefix length.";
            return false;
        }

        int maxPrefix = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength <= 0 || prefixLength > maxPrefix)
        {
            error = $"CIDR '{value}' prefix length must be between 1 and {maxPrefix} (0/0 and ::/0 are rejected).";
            return false;
        }

        if (!HasZeroHostBits(ip.GetAddressBytes(), prefixLength))
        {
            error = $"CIDR '{value}' has non-zero host bits and is not canonical.";
            return false;
        }

        cidr = new CanonicalCidr(ip, prefixLength);
        return true;
    }

    public static bool IsLoopback(IPAddress ip) =>
        ip.AddressFamily == AddressFamily.InterNetwork
            ? Ipv4LoopbackCidr.Contains(ip)
            : Ipv6LoopbackCidr.Contains(ip);

    public static bool IsPrivateRfc1918Or4193(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return PrivateIpv4Cidrs.Any(c => c.Contains(ip));
        }

        return ip.AddressFamily == AddressFamily.InterNetworkV6 && PrivateIpv6UlaCidr.Contains(ip);
    }

    public static bool IsDisallowedSpecialAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6 || ip.IsIPv6Multicast || ip.IsIPv6LinkLocal)
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return IPAddress.Any.Equals(ip) ||
                   IPAddress.Broadcast.Equals(ip) ||
                   Ipv4UnspecifiedCidr.Contains(ip) ||
                   Ipv4LinkLocalCidr.Contains(ip) ||
                   Ipv4MulticastCidr.Contains(ip) ||
                   Ipv4ReservedHighCidr.Contains(ip);
        }

        return IPAddress.IPv6None.Equals(ip) ||
               IPAddress.IPv6Any.Equals(ip) ||
               Ipv6UnspecifiedCidr.Contains(ip) ||
               Ipv6LinkLocalCidr.Contains(ip) ||
               Ipv6MulticastCidr.Contains(ip);
    }

    public static bool IsPrivateTargetCidr(CanonicalCidr cidr)
    {
        if (cidr.Network.AddressFamily == AddressFamily.InterNetwork)
        {
            return PrivateIpv4Cidrs.Any(cidr.IsSubsetOf);
        }

        return cidr.Network.AddressFamily == AddressFamily.InterNetworkV6 &&
               cidr.IsSubsetOf(PrivateIpv6UlaCidr);
    }

    public static bool IsDisallowedSourceCidr(CanonicalCidr cidr)
    {
        if (cidr.Network.AddressFamily == AddressFamily.InterNetwork)
        {
            return Overlaps(cidr, Ipv4UnspecifiedCidr) ||
                   Overlaps(cidr, Ipv4LinkLocalCidr) ||
                   Overlaps(cidr, Ipv4MulticastCidr) ||
                   Overlaps(cidr, Ipv4ReservedHighCidr);
        }

        return Overlaps(cidr, Ipv6UnspecifiedCidr) ||
               Overlaps(cidr, Ipv6LinkLocalCidr) ||
               Overlaps(cidr, Ipv6MulticastCidr);
    }

    public static bool TryValidateDnsHost(
        string host,
        bool requireLowercase,
        out string? error,
        bool allowUnqualified = false)
    {
        error = null;

        if (string.IsNullOrWhiteSpace(host) || host.Length > 253)
        {
            error = "Host must be between 1 and 253 characters.";
            return false;
        }

        if (host.Contains("://", StringComparison.Ordinal) ||
            host.Contains('@', StringComparison.Ordinal) ||
            host.Contains('/', StringComparison.Ordinal) ||
            host.Contains('\\', StringComparison.Ordinal) ||
            host.Contains('?', StringComparison.Ordinal) ||
            host.Contains('#', StringComparison.Ordinal) ||
            host.Contains('*', StringComparison.Ordinal) ||
            host.Contains(':', StringComparison.Ordinal) ||
            host.Any(char.IsWhiteSpace))
        {
            error = $"Host '{host}' must be a valid DNS name or literal IP without URL scheme, port, wildcard, path, or userinfo.";
            return false;
        }

        if (requireLowercase && !string.Equals(host, host.ToLowerInvariant(), StringComparison.Ordinal))
        {
            error = $"DNS host '{host}' must be lowercase.";
            return false;
        }

        string lower = host.ToLowerInvariant();
        if (lower.StartsWith('.') || lower.EndsWith('.'))
        {
            error = $"DNS host '{host}' cannot start or end with a dot.";
            return false;
        }

        string[] labels = lower.Split('.');
        if (!allowUnqualified && labels.Length < 2)
        {
            error = $"DNS host '{host}' must be a fully qualified domain name containing at least one '.'.";
            return false;
        }

        foreach (string label in labels)
        {
            if (label.Length is < 1 or > 63)
            {
                error = $"DNS host '{host}' contains an invalid label.";
                return false;
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                error = $"DNS host '{host}' labels cannot begin or end with '-'.";
                return false;
            }

            foreach (char ch in label)
            {
                if (!char.IsAsciiLetterLower(ch) && !char.IsAsciiDigit(ch) && ch != '-')
                {
                    error = $"DNS host '{host}' contains unsupported character '{ch}'.";
                    return false;
                }
            }
        }

        return true;
    }

    private static bool Overlaps(CanonicalCidr a, CanonicalCidr b) =>
        a.IsSubsetOf(b) || b.IsSubsetOf(a);

    private static bool HasZeroHostBits(byte[] bytes, int prefixLength)
    {
        int totalBits = bytes.Length * 8;
        for (int bitIndex = prefixLength; bitIndex < totalBits; bitIndex++)
        {
            int byteIndex = bitIndex / 8;
            int bitOffsetInByte = 7 - (bitIndex % 8);
            if ((bytes[byteIndex] & (1 << bitOffsetInByte)) != 0)
            {
                return false;
            }
        }

        return true;
    }
}
