namespace SqlTunnel.Client.Hosting;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Security;

/// <summary>
/// Periodically checks configured client profile certificates and emits deduplicated
/// 30-, 14-, and 7-day expiry alerts when <c>features.certificateAlerts</c> is enabled (<c>SEC-11</c>).
/// </summary>
public sealed class CertificateExpiryMonitor : IAsyncDisposable, IDisposable
{
    private static readonly TimeSpan SyncDisposeTimeout = TimeSpan.FromSeconds(5);

    private readonly IPolicyStore _policyStore;
    private readonly ICertificateInventory _certificateInventory;
    private readonly ILogEventStore _logStore;
    private readonly WindowsEventLogSink _eventLogSink;
    private readonly IClock _clock;
    private readonly TimeSpan _checkInterval;
    private readonly CertificateExpiryTracker _tracker = new();
    private readonly Lock _gate = new();
    private readonly List<(CancellationTokenSource Cts, Task LoopTask)> _retiredLoops = [];

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private bool _enabled;
    private int _disposed;

    public CertificateExpiryMonitor(
        IPolicyStore policyStore,
        ICertificateInventory certificateInventory,
        ILogEventStore logStore,
        WindowsEventLogSink eventLogSink,
        IClock? clock = null,
        TimeSpan? checkInterval = null)
    {
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _certificateInventory = certificateInventory ?? throw new ArgumentNullException(nameof(certificateInventory));
        _logStore = logStore ?? throw new ArgumentNullException(nameof(logStore));
        _eventLogSink = eventLogSink ?? throw new ArgumentNullException(nameof(eventLogSink));
        _clock = clock ?? SystemClock.Instance;
        _checkInterval = checkInterval ?? TimeSpan.FromHours(1);
    }

    public void SetEnabled(bool enabled)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        CancellationTokenSource? ctsToStop = null;
        List<CancellationTokenSource> completedCts = [];

        lock (_gate)
        {
            PruneCompletedRetiredLoopsLocked(completedCts);

            if (enabled == _enabled)
            {
                DisposeAll(completedCts);
                return;
            }

            _enabled = enabled;
            if (enabled)
            {
                Task[] priorLoops = _retiredLoops.Select(static r => r.LoopTask).ToArray();
                _cts = new CancellationTokenSource();
                _loopTask = RunLoopAsync(priorLoops, _cts.Token);
            }
            else
            {
                ctsToStop = _cts;
                if (_cts is not null && _loopTask is not null)
                {
                    _retiredLoops.Add((_cts, _loopTask));
                }

                _cts = null;
                _loopTask = null;
            }
        }

        DisposeAll(completedCts);

        if (ctsToStop is not null)
        {
            try
            {
                ctsToStop.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public async Task SetEnabledAsync(bool enabled)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        List<(CancellationTokenSource Cts, Task LoopTask)> loopsToStop = [];
        List<CancellationTokenSource> completedCts = [];

        lock (_gate)
        {
            PruneCompletedRetiredLoopsLocked(completedCts);

            if (enabled == _enabled)
            {
                if (!enabled && _retiredLoops.Count > 0)
                {
                    loopsToStop.AddRange(_retiredLoops);
                    _retiredLoops.Clear();
                }
                else
                {
                    DisposeAll(completedCts);
                    return;
                }
            }
            else
            {
                _enabled = enabled;
                if (enabled)
                {
                    Task[] priorLoops = _retiredLoops.Select(static r => r.LoopTask).ToArray();
                    _cts = new CancellationTokenSource();
                    _loopTask = RunLoopAsync(priorLoops, _cts.Token);
                }
                else
                {
                    if (_cts is not null && _loopTask is not null)
                    {
                        loopsToStop.Add((_cts, _loopTask));
                    }

                    if (_retiredLoops.Count > 0)
                    {
                        loopsToStop.AddRange(_retiredLoops);
                        _retiredLoops.Clear();
                    }

                    _cts = null;
                    _loopTask = null;
                }
            }
        }

        DisposeAll(completedCts);
        await CancelAndAwaitLoopsAsync(loopsToStop).ConfigureAwait(false);
    }

    public async Task CheckOnceAsync(CancellationToken cancellationToken)
    {
        if (_policyStore.CurrentConfig is not ClientConfig client || !client.Features.CertificateAlerts)
        {
            return;
        }

        DateTimeOffset now = _clock.UtcNow;
        var seen = new HashSet<(CertificateStoreLocation Store, string Fingerprint)>();

        foreach (ProfileConfig profile in client.Profiles)
        {
            if (!WindowsCertificateInventory.TryNormalizeSha256(profile.Certificate.FingerprintSha256, out string normalized))
            {
                continue;
            }

            if (!seen.Add((profile.Certificate.Store, normalized)))
            {
                continue;
            }

            CertificateMetadata? metadata = await _certificateInventory
                .FindByFingerprintAsync(profile.Certificate.Store, normalized, cancellationToken)
                .ConfigureAwait(false);

            if (metadata is null)
            {
                continue;
            }

            if (_tracker.TryGetPendingAlert(metadata, now, out int thresholdDays, out CertificateExpiryLevel level))
            {
                LogSeverity severity = level is CertificateExpiryLevel.Expired or CertificateExpiryLevel.Critical
                    ? LogSeverity.Error
                    : LogSeverity.Warning;
                string detail = thresholdDays == 0
                    ? $"Client certificate '{normalized[..12]}...' has expired (notAfter={metadata.NotAfter:O})."
                    : $"Client certificate '{normalized[..12]}...' expires within {thresholdDays} days (notAfter={metadata.NotAfter:O}).";

                _logStore.Record(new LogEventRecord(
                    now,
                    "CERT_EXPIRY_ALERT",
                    severity,
                    detail,
                    RouteId: null,
                    CorrelationId: null,
                    ErrorCode: ErrorCode.TlsValidationFailed));

                _eventLogSink.TryWriteWarning("CERT_EXPIRY_ALERT", detail);
            }
        }
    }

    public async Task StopAsync()
    {
        List<(CancellationTokenSource Cts, Task LoopTask)> loopsToStop = DetachAllLoops();
        await CancelAndAwaitLoopsAsync(loopsToStop).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        List<(CancellationTokenSource Cts, Task LoopTask)> loopsToStop = DetachAllLoops();
        if (loopsToStop.Count == 0)
        {
            return;
        }

        foreach ((CancellationTokenSource cts, _) in loopsToStop)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        Task[] tasks = loopsToStop.Select(static l => l.LoopTask).ToArray();
        try
        {
            _ = Task.WhenAll(tasks).Wait(SyncDisposeTimeout);
        }
        catch (AggregateException)
        {
        }
        catch (OperationCanceledException)
        {
        }

        foreach ((CancellationTokenSource cts, Task task) in loopsToStop)
        {
            if (task.IsCompleted)
            {
                cts.Dispose();
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync().ConfigureAwait(false);
    }

    private List<(CancellationTokenSource Cts, Task LoopTask)> DetachAllLoops()
    {
        var loopsToStop = new List<(CancellationTokenSource Cts, Task LoopTask)>();
        lock (_gate)
        {
            _enabled = false;
            if (_cts is not null && _loopTask is not null)
            {
                loopsToStop.Add((_cts, _loopTask));
            }
            else
            {
                _cts?.Dispose();
            }

            _cts = null;
            _loopTask = null;

            if (_retiredLoops.Count > 0)
            {
                loopsToStop.AddRange(_retiredLoops);
                _retiredLoops.Clear();
            }
        }

        return loopsToStop;
    }

    private void PruneCompletedRetiredLoopsLocked(List<CancellationTokenSource> completedCts)
    {
        for (int i = _retiredLoops.Count - 1; i >= 0; i--)
        {
            if (_retiredLoops[i].LoopTask.IsCompleted)
            {
                completedCts.Add(_retiredLoops[i].Cts);
                _retiredLoops.RemoveAt(i);
            }
        }
    }

    private static void DisposeAll(List<CancellationTokenSource> list)
    {
        foreach (CancellationTokenSource cts in list)
        {
            cts.Dispose();
        }
    }

    private static async Task CancelAndAwaitLoopsAsync(List<(CancellationTokenSource Cts, Task LoopTask)> loopsToStop)
    {
        if (loopsToStop.Count == 0)
        {
            return;
        }

        foreach ((CancellationTokenSource cts, _) in loopsToStop)
        {
            try
            {
                await cts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        foreach ((CancellationTokenSource cts, Task loopTask) in loopsToStop)
        {
            try
            {
                await loopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                cts.Dispose();
            }
        }
    }

    private async Task RunLoopAsync(Task[]? priorLoops, CancellationToken cancellationToken)
    {
        try
        {
            if (priorLoops is { Length: > 0 })
            {
                try
                {
                    await Task.WhenAll(priorLoops).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }

            cancellationToken.ThrowIfCancellationRequested();

            await CheckOnceAsync(cancellationToken).ConfigureAwait(false);

            using var timer = new PeriodicTimer(_checkInterval);
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                await CheckOnceAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }
}
