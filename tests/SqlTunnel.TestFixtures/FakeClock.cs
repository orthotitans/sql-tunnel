namespace SqlTunnel.TestFixtures;

using SqlTunnel.Core.Abstractions;

public sealed class FakeClock : IClock
{
    private DateTimeOffset _utcNow;
    private long _ticks;

    public FakeClock(DateTimeOffset? initialUtcNow = null)
    {
        _utcNow = initialUtcNow ?? new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
        _ticks = 0;
    }

    public DateTimeOffset UtcNow => _utcNow;

    public long GetTimestamp() => _ticks;

    public TimeSpan GetElapsedTime(long startingTimestamp) =>
        TimeSpan.FromTicks(_ticks - startingTimestamp);

    public void Advance(TimeSpan delta)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(delta, TimeSpan.Zero);
        _utcNow = _utcNow.Add(delta);
        _ticks += delta.Ticks;
    }

    public void SetUtcNow(DateTimeOffset utcNow)
    {
        _utcNow = utcNow.ToUniversalTime();
    }
}
