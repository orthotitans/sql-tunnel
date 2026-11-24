namespace SqlTunnel.Unit.Tests.Policy;

using System.Net;
using SqlTunnel.Core.Policy;
using Xunit;

public sealed class IpCidrTests
{
    [Fact]
    public void TryParse_NormalizesHostBitsAndIpv4MappedIpv6()
    {
        Assert.True(IpCidr.TryParse("10.20.1.55/24", out IpCidr v4));
        Assert.Equal("10.20.1.0/24", v4.ToString());
        Assert.True(v4.Contains(IPAddress.Parse("10.20.1.99")));
        Assert.True(v4.Contains(IPAddress.Parse("::ffff:10.20.1.99")));
        Assert.False(v4.Contains(IPAddress.Parse("10.20.2.1")));

        Assert.True(IpCidr.TryParse("::ffff:10.30.0.5/24", out IpCidr mapped));
        Assert.Equal("10.30.0.0/24", mapped.ToString());
        Assert.True(mapped.Contains(IPAddress.Parse("10.30.0.200")));

        Assert.True(IpCidr.TryParse("fd00:10::1/64", out IpCidr v6));
        Assert.Equal("fd00:10::/64", v6.ToString());
        Assert.True(v6.Contains(IPAddress.Parse("fd00:10::abcd")));
        Assert.False(v6.Contains(IPAddress.Parse("fd00:11::1")));
        Assert.False(v6.Contains(IPAddress.Parse("10.20.1.99")));
        Assert.False(v6.Contains(IPAddress.Parse("::ffff:10.20.1.99")));
    }

    [Fact]
    public void AreCidrsTightened_DetectsNarrowingAndAllowsEquivalentSplits()
    {
        IpCidr[] oldBroad = [IpCidr.Parse("10.20.0.0/24")];
        IpCidr[] newNarrow = [IpCidr.Parse("10.20.0.0/25")];
        IpCidr[] newEquivalentSplit = [IpCidr.Parse("10.20.0.0/25"), IpCidr.Parse("10.20.0.128/25")];
        IpCidr[] newBroader = [IpCidr.Parse("10.20.0.0/16")];

        Assert.True(IpCidr.AreCidrsTightened(oldBroad, newNarrow));
        Assert.False(IpCidr.AreCidrsTightened(oldBroad, newEquivalentSplit));
        Assert.False(IpCidr.AreCidrsTightened(oldBroad, newBroader));
    }
}
