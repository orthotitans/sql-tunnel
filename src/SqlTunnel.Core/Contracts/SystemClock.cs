namespace SqlTunnel.Core.Contracts;

using SqlTunnel.Core.Abstractions;

public sealed class SystemClock : IClock
{
    public static SystemClock Instance { get; } = new();

    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

    public long GetTimestamp() => TimeProvider.System.GetTimestamp();

    public TimeSpan GetElapsedTime(long startingTimestamp) => TimeProvider.System.GetElapsedTime(startingTimestamp);
}
