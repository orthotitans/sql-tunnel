namespace SqlTunnel.Performance.Tests;

using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class PerformanceFixtureSmokeTests
{
    [Fact]
    public void FakeClock_AdvancesDeterministically()
    {
        var clock = new FakeClock();
        long start = clock.GetTimestamp();
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(TimeSpan.FromSeconds(5), clock.GetElapsedTime(start));
        Assert.Equal(32768, Stg1Constants.RelayBufferSizeBytes);
    }
}
