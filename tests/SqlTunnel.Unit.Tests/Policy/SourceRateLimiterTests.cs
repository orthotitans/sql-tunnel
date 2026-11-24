namespace SqlTunnel.Unit.Tests.Policy;

using System.Net;
using SqlTunnel.Core.Policy;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SourceRateLimiterTests
{
    [Fact]
    public void TryAcquire_EnforcesBurstAndRefillRateViaClock()
    {
        var clock = new FakeClock();
        var limiter = new SourceRateLimiter(clock, maxBuckets: 1024, refillRatePerSecond: 10.0, burstCapacity: 20.0);
        IPAddress clientIp = IPAddress.Parse("10.30.0.10");

        for (int i = 0; i < 20; i++)
        {
            Assert.True(limiter.TryAcquire(clientIp));
        }

        Assert.False(limiter.TryAcquire(clientIp));

        clock.Advance(TimeSpan.FromMilliseconds(100));
        Assert.True(limiter.TryAcquire(clientIp));
        Assert.False(limiter.TryAcquire(clientIp));

        clock.Advance(TimeSpan.FromSeconds(5));
        for (int i = 0; i < 20; i++)
        {
            Assert.True(limiter.TryAcquire(clientIp));
        }

        Assert.False(limiter.TryAcquire(clientIp));
    }

    [Fact]
    public void TryAcquire_NormalizesIpv4MappedIpv6ToSameBucket()
    {
        var clock = new FakeClock();
        var limiter = new SourceRateLimiter(clock, maxBuckets: 1024, refillRatePerSecond: 10.0, burstCapacity: 2.0);

        Assert.True(limiter.TryAcquire(IPAddress.Parse("10.30.0.5")));
        Assert.True(limiter.TryAcquire(IPAddress.Parse("::ffff:10.30.0.5")));
        Assert.False(limiter.TryAcquire(IPAddress.Parse("10.30.0.5")));
        Assert.Equal(1, limiter.CurrentBucketCount);
    }

    [Fact]
    public void TryAcquire_EvictsLeastRecentlyUsedBucketsAbove1024()
    {
        var clock = new FakeClock();
        var limiter = new SourceRateLimiter(clock, maxBuckets: 1024, refillRatePerSecond: 10.0, burstCapacity: 20.0);

        IPAddress firstIp = IPAddress.Parse("10.0.0.0");
        for (int i = 0; i < 20; i++)
        {
            Assert.True(limiter.TryAcquire(firstIp));
        }

        // First IP's bucket is now exhausted.
        Assert.False(limiter.TryAcquire(firstIp));

        // Insert 1024 more distinct IPs so total exceeds 1024 and firstIp is evicted as LRU.
        for (int i = 1; i <= 1024; i++)
        {
            byte third = (byte)(i >> 8);
            byte fourth = (byte)(i & 0xFF);
            var ip = new IPAddress([10, 0, third, fourth]);
            Assert.True(limiter.TryAcquire(ip));
        }

        Assert.Equal(1024, limiter.CurrentBucketCount);

        // Because firstIp was evicted, acquiring again creates a fresh bucket without exceeding 1024.
        Assert.True(limiter.TryAcquire(firstIp));
        Assert.Equal(1024, limiter.CurrentBucketCount);
    }
}
