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
public sealed class CertificateExpiryMonitor : IAsyncDisposable
{
    private readonly IPolicyStore _policyStore;
    private readonly ICertificateInventory _certificateInventory;
    private readonly ILogEventStore _logStore;
    private readonly WindowsEventLogSink _eventLogSink;
    private readonly IClock _clock;
    private readonly TimeSpan _checkInterval;
    private readonly CertificateExpiryTracker _tracker = new();
    private readonly Lock _gate = new();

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
        Task? loopToAwait = null;

        lock (_gate)
        {
            if (enabled == _enabled)
            {
                return;
            }

            _enabled = enabled;
            if (enabled)
            {
                _cts = new CancellationTokenSource();
                _loopTask = RunLoopAsync(_cts.Token);
                return;
            }

            ctsToStop = _cts;
            loopToAwait = _loopTask;
            _cts = null;
            _loopTask = null;
        }

        if (ctsToStop is not null)
        {
            ctsToStop.Cancel();
        }

        if (loopToAwait is not null)
        {
            try
            {
                loopToAwait.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
            }
        }

        ctsToStop?.Dispose();
    }

    public async Task SetEnabledAsync(bool enabled)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        CancellationTokenSource? ctsToStop = null;
        Task? loopToAwait = null;

        lock (_gate)
        {
            if (enabled == _enabled)
            {
                return;
            }

            _enabled = enabled;
            if (enabled)
            {
                _cts = new CancellationTokenSource();
                _loopTask = RunLoopAsync(_cts.Token);
                return;
            }

            ctsToStop = _cts;
            loopToAwait = _loopTask;
            _cts = null;
            _loopTask = null;
        }

        if (ctsToStop is not null)
        {
            await ctsToStop.CancelAsync().ConfigureAwait(false);
        }

        if (loopToAwait is not null)
        {
            try
            {
                await loopToAwait.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        ctsToStop?.Dispose();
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
        CancellationTokenSource? cts;
        Task? loopTask;

        lock (_gate)
        {
            _enabled = false;
            cts = _cts;
            loopTask = _loopTask;
            _cts = null;
            _loopTask = null;
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }

        if (loopTask is not null)
        {
            try
            {
                await loopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        cts?.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync().ConfigureAwait(false);
    }

    private async Task RunLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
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
