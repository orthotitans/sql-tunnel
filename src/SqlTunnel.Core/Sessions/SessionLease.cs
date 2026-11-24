namespace SqlTunnel.Core.Sessions;

using System.Net;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Policy;

/// <summary>
/// Represents an active or connecting tunnel session reservation with atomic byte counters and cancellation lifecycle.
/// </summary>
public sealed class SessionLease : ISessionLease
{
    public const long MaxSafeCounterValue = 9_007_199_254_740_991L;

    private readonly SessionRegistry _registry;
    private readonly Lock _ctsSync = new();
    private readonly CancellationTokenSource _cts = new();
    private int _state = (int)SessionState.Connecting;
    private long _bytesUp;
    private long _bytesDown;
    private int _disposed;
    private bool _ctsDisposed;

    internal SessionLease(
        SessionRegistry registry,
        Guid sessionId,
        Guid correlationId,
        string routeId,
        string? identityId,
        string? fingerprintSha256,
        IPAddress? sourceIp,
        string? targetEndpoint,
        long policyGeneration,
        DateTimeOffset startedAtUtc)
    {
        _registry = registry;
        SessionId = sessionId;
        CorrelationId = correlationId;
        RouteId = routeId;
        IdentityId = identityId;
        FingerprintSha256 = fingerprintSha256 is null ? null : PolicyEngine.NormalizeFingerprint(fingerprintSha256);
        SourceIp = sourceIp is null ? null : IpCidr.NormalizeAddress(sourceIp);
        TargetEndpoint = targetEndpoint;
        PolicyGeneration = policyGeneration;
        StartedAtUtc = startedAtUtc.ToUniversalTime();
    }

    public Guid SessionId { get; }

    public Guid CorrelationId { get; }

    public string RouteId { get; }

    public string? IdentityId { get; }

    public string? FingerprintSha256 { get; }

    public IPAddress? SourceIp { get; }

    public string? TargetEndpoint { get; }

    public long PolicyGeneration { get; }

    public DateTimeOffset StartedAtUtc { get; }

    public SessionState State => (SessionState)Volatile.Read(ref _state);

    public long BytesUp => Volatile.Read(ref _bytesUp);

    public long BytesDown => Volatile.Read(ref _bytesDown);

    public CancellationToken SessionToken => _cts.Token;

    public bool IsCancellationRequested => _cts.IsCancellationRequested;

    public void TransitionToForwarding()
    {
        Interlocked.CompareExchange(ref _state, (int)SessionState.Forwarding, (int)SessionState.Connecting);
    }

    public void TransitionToClosing()
    {
        while (true)
        {
            int current = Volatile.Read(ref _state);
            if (current == (int)SessionState.Closing)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _state, (int)SessionState.Closing, current) == current)
            {
                return;
            }
        }
    }

    public void RecordBytesUp(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        if (bytes == 0)
        {
            return;
        }

        SaturatingAdd(ref _bytesUp, bytes);
        _registry.RecordBytesUp(bytes);
    }

    public void RecordBytesDown(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        if (bytes == 0)
        {
            return;
        }

        SaturatingAdd(ref _bytesDown, bytes);
        _registry.RecordBytesDown(bytes);
    }

    internal void Cancel()
    {
        TransitionToClosing();
        lock (_ctsSync)
        {
            if (!_ctsDisposed)
            {
                _cts.Cancel();
            }
        }
    }

    internal SessionSnapshot ToSnapshot() =>
        new(
            SessionId,
            CorrelationId,
            RouteId,
            IdentityId,
            State,
            StartedAtUtc,
            BytesUp,
            BytesDown);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return ValueTask.CompletedTask;
        }

        TransitionToClosing();
        _registry.ReleaseSession(this);

        lock (_ctsSync)
        {
            _ctsDisposed = true;
            _cts.Cancel();
            _cts.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    internal static void SaturatingAdd(ref long location, long delta)
    {
        while (true)
        {
            long current = Volatile.Read(ref location);
            long next = current >= MaxSafeCounterValue - delta
                ? MaxSafeCounterValue
                : current + delta;

            if (Interlocked.CompareExchange(ref location, next, current) == current)
            {
                return;
            }
        }
    }
}
