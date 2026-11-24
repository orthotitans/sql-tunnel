namespace SqlTunnel.Transport.Health;

using System.Net.NetworkInformation;

public interface INetworkChangeSource : IDisposable
{
    event EventHandler? NetworkChanged;
}

public sealed class OsNetworkChangeSource : INetworkChangeSource
{
    private readonly NetworkAddressChangedEventHandler _addressHandler;
    private readonly NetworkAvailabilityChangedEventHandler _availabilityHandler;
    private int _disposed;

    public OsNetworkChangeSource()
    {
        _addressHandler = (_, _) => NetworkChanged?.Invoke(this, EventArgs.Empty);
        _availabilityHandler = (_, _) => NetworkChanged?.Invoke(this, EventArgs.Empty);

        NetworkChange.NetworkAddressChanged += _addressHandler;
        NetworkChange.NetworkAvailabilityChanged += _availabilityHandler;
    }

    public event EventHandler? NetworkChanged;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        NetworkChange.NetworkAddressChanged -= _addressHandler;
        NetworkChange.NetworkAvailabilityChanged -= _availabilityHandler;
    }
}

public sealed class NetworkChangeMonitor : IAsyncDisposable
{
    private readonly INetworkChangeSource _source;
    private readonly bool _ownsSource;
    private readonly TimeSpan _debounceInterval;
    private readonly Func<CancellationToken, Task> _onNetworkChangedAsync;
    private readonly Lock _gate = new();
    private CancellationTokenSource? _lifecycleCts;
    private CancellationTokenSource? _debounceCts;
    private bool _enabled;
    private int _disposed;

    public NetworkChangeMonitor(
        Func<CancellationToken, Task> onNetworkChangedAsync,
        TimeSpan? debounceInterval = null,
        INetworkChangeSource? source = null,
        bool enabled = true)
    {
        ArgumentNullException.ThrowIfNull(onNetworkChangedAsync);

        _onNetworkChangedAsync = onNetworkChangedAsync;
        _debounceInterval = debounceInterval ?? TimeSpan.FromMilliseconds(500);
        _ownsSource = source is null;
        _source = source ?? new OsNetworkChangeSource();
        _enabled = enabled;
    }

    public bool IsEnabled => Volatile.Read(ref _enabled);

    public long TriggerCount => Interlocked.Read(ref _triggerCount);

    private long _triggerCount;

    public void Start(bool? enabled = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_gate)
        {
            if (enabled.HasValue)
            {
                _enabled = enabled.Value;
            }

            if (!_enabled || _lifecycleCts is not null)
            {
                return;
            }

            _lifecycleCts = new CancellationTokenSource();
            _source.NetworkChanged += OnSourceNetworkChanged;
        }
    }

    public void SetEnabled(bool enabled)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_gate)
        {
            if (enabled == _enabled && ((enabled && _lifecycleCts is not null) || (!enabled && _lifecycleCts is null)))
            {
                return;
            }

            _enabled = enabled;
            if (enabled)
            {
                _lifecycleCts ??= new CancellationTokenSource();
                _source.NetworkChanged -= OnSourceNetworkChanged;
                _source.NetworkChanged += OnSourceNetworkChanged;
            }
            else
            {
                _source.NetworkChanged -= OnSourceNetworkChanged;
                try
                {
                    _debounceCts?.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                _debounceCts = null;
                _lifecycleCts?.Cancel();
                _lifecycleCts?.Dispose();
                _lifecycleCts = null;
            }
        }
    }

    private void OnSourceNetworkChanged(object? sender, EventArgs e)
    {
        CancellationTokenSource currentDebounce;
        CancellationToken debounceToken;
        CancellationToken lifecycleToken;

        lock (_gate)
        {
            if (!_enabled || _lifecycleCts is null || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            try
            {
                _debounceCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            currentDebounce = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token);
            _debounceCts = currentDebounce;
            debounceToken = currentDebounce.Token;
            lifecycleToken = _lifecycleCts.Token;
        }

        _ = DebounceAndInvokeAsync(currentDebounce, debounceToken, lifecycleToken);
    }

    private async Task DebounceAndInvokeAsync(
        CancellationTokenSource ownDebounceCts,
        CancellationToken debounceToken,
        CancellationToken lifecycleToken)
    {
        try
        {
            if (_debounceInterval > TimeSpan.Zero)
            {
                await Task.Delay(_debounceInterval, debounceToken).ConfigureAwait(false);
            }

            if (debounceToken.IsCancellationRequested || lifecycleToken.IsCancellationRequested)
            {
                return;
            }

            Interlocked.Increment(ref _triggerCount);
            await _onNetworkChangedAsync(lifecycleToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            // Prevent unobserved task faults from background network-change callbacks.
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_debounceCts, ownDebounceCts))
                {
                    _debounceCts = null;
                }
            }

            ownDebounceCts.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CancellationTokenSource? lifecycle;
        CancellationTokenSource? debounce;

        lock (_gate)
        {
            _source.NetworkChanged -= OnSourceNetworkChanged;
            debounce = _debounceCts;
            _debounceCts = null;
            lifecycle = _lifecycleCts;
            _lifecycleCts = null;
        }

        if (debounce is not null)
        {
            try
            {
                await debounce.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        if (lifecycle is not null)
        {
            await lifecycle.CancelAsync().ConfigureAwait(false);
            lifecycle.Dispose();
        }

        if (_ownsSource)
        {
            _source.Dispose();
        }
    }
}
