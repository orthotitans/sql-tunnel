namespace SqlTunnel.Transport.Relay;

using System.Buffers;
using System.Net.Security;
using System.Net.Sockets;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Wss;

public sealed record RelayOptions
{
    public TimeSpan HalfCloseDrainTimeout { get; init; } = TimeSpan.FromSeconds(Stg1Constants.DefaultHalfCloseDrainSeconds);

    public TimeSpan StopDrainTimeout { get; init; } = TimeSpan.FromSeconds(Stg1Constants.DefaultStopDrainSeconds);

    public TimeSpan? IdleTimeout { get; init; }

    public TimeSpan? MaxSessionLifetime { get; init; }
}

public enum RelayTerminationReason
{
    CompletedCleanly,
    HalfCloseDrainTimedOut,
    GracefulStopTimedOut,
    LeaseCancelled,
    IdleTimedOut,
    MaxLifetimeExpired,
    Faulted
}

public sealed record RelayResult(
    long BytesUp,
    long BytesDown,
    RelayTerminationReason TerminationReason,
    Exception? Fault = null);

public sealed class RelayEndpoint : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly Func<CancellationToken, Task> _completeWritesAsync;
    private readonly Action _abort;
    private readonly bool _ownsStream;
    private int _disposed;

    private RelayEndpoint(
        Stream stream,
        Func<CancellationToken, Task> completeWritesAsync,
        Action abort,
        bool ownsStream)
    {
        _stream = stream;
        _completeWritesAsync = completeWritesAsync;
        _abort = abort;
        _ownsStream = ownsStream;
    }

    public Stream Stream => _stream;

    public static RelayEndpoint FromSocket(Socket socket, bool ownsSocket = false)
    {
        ArgumentNullException.ThrowIfNull(socket);

        var stream = new NetworkStream(socket, ownsSocket);
        return new RelayEndpoint(
            stream,
            completeWritesAsync: _ =>
            {
                try
                {
                    socket.Shutdown(SocketShutdown.Send);
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }

                return Task.CompletedTask;
            },
            abort: () =>
            {
                try
                {
                    socket.Close(timeout: 0);
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            },
            ownsStream: true);
    }

    public static RelayEndpoint FromDuplex(IAuthenticatedDuplex duplex, bool ownsDuplex = false)
    {
        ArgumentNullException.ThrowIfNull(duplex);

        return new RelayEndpoint(
            duplex.Stream,
            completeWritesAsync: duplex.CompleteWritesAsync,
            abort: duplex.Abort,
            ownsStream: ownsDuplex);
    }

    public static RelayEndpoint FromStream(
        Stream stream,
        Func<CancellationToken, Task>? completeWritesAsync = null,
        Action? abort = null,
        bool ownsStream = false)
    {
        ArgumentNullException.ThrowIfNull(stream);

        return new RelayEndpoint(
            stream,
            completeWritesAsync: completeWritesAsync ?? (_ => Task.CompletedTask),
            abort: abort ?? (() => stream.Dispose()),
            ownsStream: ownsStream);
    }

    public Task CompleteWritesAsync(CancellationToken cancellationToken) =>
        _completeWritesAsync(cancellationToken);

    public void Abort() => _abort();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownsStream)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
    }
}

public sealed class BoundedDuplexRelay
{
    private readonly IClock _clock;

    public BoundedDuplexRelay(IClock? clock = null)
    {
        _clock = clock ?? SystemClock.Instance;
    }

    public Task<RelayResult> RelayAsync(
        RelayEndpoint clientSide,
        RelayEndpoint serverSide,
        ISessionLease? sessionLease = null,
        RelayOptions? options = null,
        CancellationToken cancellationToken = default) =>
        RunRelayAsync(clientSide, serverSide, sessionLease, options ?? new RelayOptions(), cancellationToken);

    public async Task<RelayResult> RelayAsync(
        Socket localSocket,
        IAuthenticatedDuplex upstreamDuplex,
        ISessionLease? sessionLease = null,
        RelayOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        await using RelayEndpoint localEndpoint = RelayEndpoint.FromSocket(localSocket, ownsSocket: false);
        await using RelayEndpoint upstreamEndpoint = RelayEndpoint.FromDuplex(upstreamDuplex, ownsDuplex: false);
        return await RunRelayAsync(localEndpoint, upstreamEndpoint, sessionLease, options ?? new RelayOptions(), cancellationToken).ConfigureAwait(false);
    }

    public async Task<RelayResult> RelayAsync(
        IAuthenticatedDuplex downstreamDuplex,
        Socket targetSocket,
        ISessionLease? sessionLease = null,
        RelayOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        await using RelayEndpoint downstreamEndpoint = RelayEndpoint.FromDuplex(downstreamDuplex, ownsDuplex: false);
        await using RelayEndpoint targetEndpoint = RelayEndpoint.FromSocket(targetSocket, ownsSocket: false);
        return await RunRelayAsync(downstreamEndpoint, targetEndpoint, sessionLease, options ?? new RelayOptions(), cancellationToken).ConfigureAwait(false);
    }

    private async Task<RelayResult> RunRelayAsync(
        RelayEndpoint clientSide,
        RelayEndpoint serverSide,
        ISessionLease? sessionLease,
        RelayOptions options,
        CancellationToken stopToken)
    {
        ArgumentNullException.ThrowIfNull(clientSide);
        ArgumentNullException.ThrowIfNull(serverSide);

        CancellationToken leaseToken = sessionLease?.SessionToken ?? CancellationToken.None;
        if (leaseToken.IsCancellationRequested)
        {
            clientSide.Abort();
            serverSide.Abort();
            return new RelayResult(0, 0, RelayTerminationReason.LeaseCancelled);
        }

        using var pumpCts = new CancellationTokenSource();
        using var monitorCts = CancellationTokenSource.CreateLinkedTokenSource(pumpCts.Token);

        int terminationReasonCode = (int)RelayTerminationReason.CompletedCleanly;
        Exception? firstFault = null;
        long bytesUp = 0;
        long bytesDown = 0;
        long lastActivityTimestamp = _clock.GetTimestamp();
        var timerGate = new Lock();
        bool timersClosed = false;
        Task? stopDrainTask = null;
        Task? halfCloseDrainTask = null;

        void TrySetReason(RelayTerminationReason reason)
        {
            Interlocked.CompareExchange(
                ref terminationReasonCode,
                (int)reason,
                (int)RelayTerminationReason.CompletedCleanly);
        }

        void AbortBoth()
        {
            try
            {
                pumpCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            clientSide.Abort();
            serverSide.Abort();
        }

        async Task RunDrainTimerAsync(TimeSpan timeout, RelayTerminationReason reason, CancellationToken cancelToken)
        {
            try
            {
                await Task.Delay(timeout, cancelToken).ConfigureAwait(false);
                TrySetReason(reason);
                AbortBoth();
            }
            catch (OperationCanceledException)
            {
            }
        }

        using CancellationTokenRegistration leaseReg = leaseToken.CanBeCanceled
            ? leaseToken.Register(() =>
            {
                TrySetReason(RelayTerminationReason.LeaseCancelled);
                AbortBoth();
            })
            : default;

        using CancellationTokenRegistration stopReg = stopToken.CanBeCanceled
            ? stopToken.Register(() =>
            {
                sessionLease?.TransitionToClosing();
                bool fireImmediate = false;
                lock (timerGate)
                {
                    if (timersClosed || stopDrainTask is not null)
                    {
                        return;
                    }

                    if (options.StopDrainTimeout > TimeSpan.Zero)
                    {
                        stopDrainTask = RunDrainTimerAsync(
                            options.StopDrainTimeout,
                            RelayTerminationReason.GracefulStopTimedOut,
                            monitorCts.Token);
                    }
                    else
                    {
                        stopDrainTask = Task.CompletedTask;
                        fireImmediate = true;
                    }
                }

                if (fireImmediate)
                {
                    TrySetReason(RelayTerminationReason.GracefulStopTimedOut);
                    AbortBoth();
                }
            })
            : default;

        Task? lifetimeTask = null;
        if (options.MaxSessionLifetime is { } maxLifetime &&
            maxLifetime != Timeout.InfiniteTimeSpan &&
            maxLifetime > TimeSpan.Zero)
        {
            lifetimeTask = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(maxLifetime, monitorCts.Token).ConfigureAwait(false);
                    TrySetReason(RelayTerminationReason.MaxLifetimeExpired);
                    AbortBoth();
                }
                catch (OperationCanceledException)
                {
                }
            }, CancellationToken.None);
        }

        Task? idleTask = null;
        if (options.IdleTimeout is { } idleTimeout &&
            idleTimeout != Timeout.InfiniteTimeSpan &&
            idleTimeout > TimeSpan.Zero)
        {
            idleTask = Task.Run(async () =>
            {
                try
                {
                    while (!monitorCts.IsCancellationRequested)
                    {
                        long lastTs = Volatile.Read(ref lastActivityTimestamp);
                        TimeSpan elapsed = _clock.GetElapsedTime(lastTs);
                        if (elapsed >= idleTimeout)
                        {
                            TrySetReason(RelayTerminationReason.IdleTimedOut);
                            AbortBoth();
                            break;
                        }

                        TimeSpan remaining = idleTimeout - elapsed;
                        TimeSpan delay = remaining < TimeSpan.FromMilliseconds(15)
                            ? TimeSpan.FromMilliseconds(15)
                            : remaining;
                        await Task.Delay(delay, monitorCts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                }
            }, CancellationToken.None);
        }

        void ArmHalfCloseDrain()
        {
            bool fireImmediate = false;
            lock (timerGate)
            {
                if (timersClosed || halfCloseDrainTask is not null)
                {
                    return;
                }

                if (options.HalfCloseDrainTimeout > TimeSpan.Zero)
                {
                    halfCloseDrainTask = RunDrainTimerAsync(
                        options.HalfCloseDrainTimeout,
                        RelayTerminationReason.HalfCloseDrainTimedOut,
                        monitorCts.Token);
                }
                else
                {
                    halfCloseDrainTask = Task.CompletedTask;
                    fireImmediate = true;
                }
            }

            if (fireImmediate)
            {
                TrySetReason(RelayTerminationReason.HalfCloseDrainTimedOut);
                AbortBoth();
            }
        }

        bool trackActivity = idleTask is not null;

        async Task PumpAsync(RelayEndpoint source, RelayEndpoint destination, bool isUpDirection)
        {
            // Stay below the 85,000-byte .NET LOH threshold so pooled buffers remain in SOH and never retain LOH memory.
            const int RelayBufferBytes = 64 * 1024;
            const long LeaseFlushThresholdBytes = 256 * 1024;

            bool shouldFlush = destination.Stream is not NetworkStream and not WssBinaryFrameStream and not SslStream;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferBytes);
            long localBytes = 0;
            long pendingLeaseBytes = 0;

            void FlushPendingLeaseBytes()
            {
                if (pendingLeaseBytes <= 0 || sessionLease is null)
                {
                    return;
                }

                if (isUpDirection)
                {
                    sessionLease.RecordBytesUp(pendingLeaseBytes);
                }
                else
                {
                    sessionLease.RecordBytesDown(pendingLeaseBytes);
                }

                pendingLeaseBytes = 0;
            }

            try
            {
                while (!pumpCts.IsCancellationRequested)
                {
                    ValueTask<int> readVt = source.Stream.ReadAsync(buffer.AsMemory(0, RelayBufferBytes), pumpCts.Token);
                    int read = readVt.IsCompletedSuccessfully
                        ? readVt.Result
                        : await readVt.ConfigureAwait(false);

                    if (read == 0)
                    {
                        await destination.CompleteWritesAsync(pumpCts.Token).ConfigureAwait(false);
                        ArmHalfCloseDrain();
                        break;
                    }

                    if (trackActivity)
                    {
                        Volatile.Write(ref lastActivityTimestamp, _clock.GetTimestamp());
                    }

                    ValueTask writeVt = destination.Stream.WriteAsync(buffer.AsMemory(0, read), pumpCts.Token);
                    if (writeVt.IsCompletedSuccessfully)
                    {
                        writeVt.GetAwaiter().GetResult();
                    }
                    else
                    {
                        await writeVt.ConfigureAwait(false);
                    }

                    if (shouldFlush)
                    {
                        Task flushTask = destination.Stream.FlushAsync(pumpCts.Token);
                        if (!flushTask.IsCompletedSuccessfully)
                        {
                            await flushTask.ConfigureAwait(false);
                        }
                    }

                    if (trackActivity)
                    {
                        Volatile.Write(ref lastActivityTimestamp, _clock.GetTimestamp());
                    }

                    localBytes += read;
                    pendingLeaseBytes += read;
                    if (pendingLeaseBytes >= LeaseFlushThresholdBytes)
                    {
                        FlushPendingLeaseBytes();
                    }
                }
            }
            catch (OperationCanceledException) when (pumpCts.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
                Interlocked.CompareExchange(ref firstFault, ex, null);
                TrySetReason(RelayTerminationReason.Faulted);
                AbortBoth();
            }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref firstFault, ex, null);
                TrySetReason(RelayTerminationReason.Faulted);
                AbortBoth();
            }
            finally
            {
                FlushPendingLeaseBytes();
                if (isUpDirection)
                {
                    Volatile.Write(ref bytesUp, localBytes);
                }
                else
                {
                    Volatile.Write(ref bytesDown, localBytes);
                }

                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }

        Task upTask = PumpAsync(clientSide, serverSide, isUpDirection: true);
        Task downTask = PumpAsync(serverSide, clientSide, isUpDirection: false);

        await Task.WhenAll(upTask, downTask).ConfigureAwait(false);

        sessionLease?.TransitionToClosing();
        await stopReg.DisposeAsync().ConfigureAwait(false);
        await leaseReg.DisposeAsync().ConfigureAwait(false);

        Task? pendingStopDrain;
        Task? pendingHalfCloseDrain;
        lock (timerGate)
        {
            timersClosed = true;
            pendingStopDrain = stopDrainTask;
            pendingHalfCloseDrain = halfCloseDrainTask;
        }

        await monitorCts.CancelAsync().ConfigureAwait(false);
        await pumpCts.CancelAsync().ConfigureAwait(false);

        if (lifetimeTask is not null)
        {
            await lifetimeTask.ConfigureAwait(false);
        }

        if (idleTask is not null)
        {
            await idleTask.ConfigureAwait(false);
        }

        if (pendingStopDrain is not null)
        {
            await pendingStopDrain.ConfigureAwait(false);
        }

        if (pendingHalfCloseDrain is not null)
        {
            await pendingHalfCloseDrain.ConfigureAwait(false);
        }

        return new RelayResult(
            Volatile.Read(ref bytesUp),
            Volatile.Read(ref bytesDown),
            (RelayTerminationReason)Volatile.Read(ref terminationReasonCode),
            firstFault);
    }
}
