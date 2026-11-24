namespace SqlTunnel.Transport.Tls;

using System.Net;
using SqlTunnel.Core.Errors;

public sealed class SourceCidrFilter
{
    private readonly IPNetwork[] _networks;

    private SourceCidrFilter(IPNetwork[] networks)
    {
        _networks = networks;
    }

    public IReadOnlyList<IPNetwork> Networks => _networks;

    public static SourceCidrFilter Parse(IReadOnlyList<string> cidrs)
    {
        ArgumentNullException.ThrowIfNull(cidrs);
        if (cidrs.Count == 0)
        {
            throw new TransportException(ErrorCode.InvalidConfig, "allowedSourceCidrs must contain at least one CIDR.");
        }

        var parsed = new IPNetwork[cidrs.Count];
        for (int i = 0; i < cidrs.Count; i++)
        {
            string raw = cidrs[i];
            if (string.IsNullOrWhiteSpace(raw) || !IPNetwork.TryParse(raw, out IPNetwork network))
            {
                throw new TransportException(ErrorCode.InvalidConfig, $"Invalid CIDR entry '{raw}'.");
            }

            if (network.PrefixLength == 0)
            {
                throw new TransportException(
                    ErrorCode.InvalidConfig,
                    $"Overly broad CIDR '{raw}' (prefix length 0) is not permitted.");
            }

            parsed[i] = network;
        }

        return new SourceCidrFilter(parsed);
    }

    public static IPAddress NormalizeAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public bool IsAllowed(IPAddress remoteAddress)
    {
        IPAddress normalized = NormalizeAddress(remoteAddress);
        foreach (IPNetwork network in _networks)
        {
            if (network.Contains(normalized))
            {
                return true;
            }
        }

        return false;
    }
}
