namespace SqlTunnel.Tray;

using System.Globalization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Contracts;

public enum TrayHealthState
{
    Offline,
    Degraded,
    Draining,
    Connected
}

public interface IClipboardService
{
    void SetText(string text);
}

public sealed record TrayStateSnapshot(
    TrayHealthState HealthState,
    StatusDto? Status,
    IReadOnlyList<RouteSummaryDto> Routes,
    long ActiveSessions,
    DateTimeOffset? LastUpdatedUtc,
    bool IsStale,
    string? LastError)
{
    public string StatusHeaderText
    {
        get
        {
            string sessionNoun = ActiveSessions == 1 ? "session" : "sessions";
            string stateLabel = HealthState switch
            {
                TrayHealthState.Connected => "Connected",
                TrayHealthState.Draining => "Draining",
                TrayHealthState.Degraded => "Degraded",
                _ => "Offline"
            };

            if (HealthState == TrayHealthState.Offline)
            {
                if (IsStale && LastUpdatedUtc is not null)
                {
                    string timestamp = LastUpdatedUtc.Value.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                    return $"Status: Offline (stale, last updated {timestamp})";
                }

                return "Status: Offline";
            }

            return string.Create(
                CultureInfo.InvariantCulture,
                $"Status: {stateLabel} ({ActiveSessions} active {sessionNoun})");
        }
    }

    public string NotifyIconText
    {
        get
        {
            string raw = HealthState switch
            {
                TrayHealthState.Connected => string.Create(
                    CultureInfo.InvariantCulture,
                    $"SQL Tunnel: Connected ({ActiveSessions} active)"),
                TrayHealthState.Draining => string.Create(
                    CultureInfo.InvariantCulture,
                    $"SQL Tunnel: Draining ({ActiveSessions} active)"),
                TrayHealthState.Degraded => string.Create(
                    CultureInfo.InvariantCulture,
                    $"SQL Tunnel: Degraded ({ActiveSessions} active)"),
                _ => IsStale
                    ? "SQL Tunnel: Offline (stale)"
                    : "SQL Tunnel: Offline"
            };

            // NotifyIcon.Text on Windows enforces a hard 63-character limit before throwing ArgumentOutOfRangeException.
            return raw.Length <= 63 ? raw : raw[..63];
        }
    }
}

public sealed class TrayStateChangedEventArgs(TrayStateSnapshot snapshot) : EventArgs
{
    public TrayStateSnapshot Snapshot { get; } = snapshot ?? throw new ArgumentNullException(nameof(snapshot));
}

public sealed class TrayController : IDisposable
{
    private static readonly TimeSpan HealthyPollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxOfflinePollInterval = TimeSpan.FromSeconds(30);

    private readonly TrayCliOptions _options;
    private readonly ITrayClientApi _api;
    private readonly IClipboardService _clipboard;
    private readonly SsmsLaunchHelper _ssmsLauncher;
    private readonly IClock _clock;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);

    private TrayStateSnapshot _currentState;
    private int _consecutiveFailures;
    private bool _disposed;

    public TrayController(
        TrayCliOptions options,
        ITrayClientApi api,
        IClipboardService clipboard,
        SsmsLaunchHelper? ssmsLauncher = null,
        IClock? clock = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _api = api ?? throw new ArgumentNullException(nameof(api));
        _clipboard = clipboard ?? throw new ArgumentNullException(nameof(clipboard));
        _ssmsLauncher = ssmsLauncher ?? new SsmsLaunchHelper();
        _clock = clock ?? SystemClock.Instance;

        _currentState = new TrayStateSnapshot(
            TrayHealthState.Offline,
            Status: null,
            Routes: [],
            ActiveSessions: 0,
            LastUpdatedUtc: null,
            IsStale: false,
            LastError: null);
    }

    public event EventHandler<TrayStateChangedEventArgs>? StateChanged;

    public TrayCliOptions Options => _options;

    public Uri ManagementUiUri => _options.ManagementUiUri;

    public TrayStateSnapshot CurrentState => _currentState;

    public async Task<TrayStateSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            TrayStateSnapshot previous = _currentState;
            TrayStateSnapshot next;

            try
            {
                StatusDto status = await _api.GetStatusAsync(cancellationToken);
                IReadOnlyList<RouteSummaryDto> routes = await _api.ListRoutesAsync(cancellationToken);
                DateTimeOffset observedAt = _clock.UtcNow;

                TrayHealthState health = ComputeHealthState(status, routes, observedAt);
                _consecutiveFailures = 0;

                next = new TrayStateSnapshot(
                    health,
                    status,
                    routes,
                    Math.Max(0, status.ActiveSessions),
                    observedAt,
                    IsStale: false,
                    LastError: null);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is TrayApiException or HttpRequestException or IOException or TimeoutException or OperationCanceledException or InvalidOperationException)
            {
                _consecutiveFailures++;
                next = new TrayStateSnapshot(
                    TrayHealthState.Offline,
                    previous.Status,
                    previous.Routes,
                    ActiveSessions: 0,
                    previous.LastUpdatedUtc,
                    IsStale: previous.LastUpdatedUtc is not null,
                    LastError: SanitizeErrorMessage(ex.Message));
            }

            _currentState = next;
            StateChanged?.Invoke(this, new TrayStateChangedEventArgs(next));
            return next;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public TimeSpan GetRecommendedPollInterval()
    {
        if (_consecutiveFailures <= 0)
        {
            return HealthyPollInterval;
        }

        int shift = Math.Min(_consecutiveFailures - 1, 3);
        long seconds = Math.Min((long)MaxOfflinePollInterval.TotalSeconds, 5L << shift);
        return TimeSpan.FromSeconds(seconds);
    }

    public void OpenManagementUi()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _ssmsLauncher.OpenManagementUi(_options.ManagementUiUri);
    }

    public bool AreConnectionStringsEnabled =>
        _currentState.Status?.Features.ConnectionStrings == true;

    public SqlConnectionStringBundle GetConnectionStrings(
        RouteSummaryDto route,
        string? databaseName = null,
        SqlAuthMode authMode = SqlAuthMode.SqlAuthentication,
        string? sqlServerSpn = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(route);
        bool includeMars = _currentState.Status?.Features.MarsQualified == true;
        return ConnectionStringBuilder.Build(route, databaseName, includeMars, authMode, sqlServerSpn);
    }

    public string CopyConnectionString(
        RouteSummaryDto route,
        ConnectionStringFormat format,
        string? databaseName = null,
        SqlAuthMode authMode = SqlAuthMode.SqlAuthentication,
        string? sqlServerSpn = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(route);
        if (_currentState.Status is { Features.ConnectionStrings: false })
        {
            throw new InvalidOperationException(
                "Connection string generation is disabled because features.connectionStrings is false.");
        }

        bool includeMars = _currentState.Status?.Features.MarsQualified == true;
        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route, databaseName, includeMars, authMode, sqlServerSpn);
        string text = bundle.GetByFormat(format);
        _clipboard.SetText(text);
        return text;
    }

    public string CopySsmsAddress(RouteSummaryDto route)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(route);

        SqlConnectionStringBundle bundle = ConnectionStringBuilder.Build(route);
        _clipboard.SetText(bundle.SsmsAddress);
        return bundle.SsmsAddress;
    }

    public SsmsLaunchResult LaunchSsms(RouteSummaryDto route)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(route);
        return _ssmsLauncher.Launch(route);
    }

    public static TrayHealthState ComputeHealthState(
        StatusDto status,
        IReadOnlyList<RouteSummaryDto> routes,
        DateTimeOffset? observedAtUtc = null)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(routes);

        if (status.ServiceState == ServiceState.Stopped)
        {
            return TrayHealthState.Offline;
        }

        if (status.ServiceState != ServiceState.Running ||
            status.Readiness != ReadinessState.Ready ||
            !status.ManagementHealthy ||
            !status.AuditHealthy ||
            !status.LoggingHealthy)
        {
            return TrayHealthState.Degraded;
        }

        DateTimeOffset effectiveNow = observedAtUtc
            ?? (status.ObservedAt != default ? status.ObservedAt : DateTimeOffset.UtcNow);
        bool anyDraining = false;

        foreach (RouteSummaryDto route in routes)
        {
            if (!route.Enabled)
            {
                continue;
            }

            if (route.ListenerState == ListenerState.BindFailed ||
                route.Reachability is ReachabilityState.Unavailable or ReachabilityState.Denied or ReachabilityState.CircuitOpen)
            {
                return TrayHealthState.Degraded;
            }

            if (IsRouteActivelyDraining(route, effectiveNow))
            {
                anyDraining = true;
            }
        }

        return anyDraining ? TrayHealthState.Draining : TrayHealthState.Connected;
    }

    internal static bool IsRouteActivelyDraining(RouteSummaryDto route, DateTimeOffset observedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(route);
        return route.Enabled &&
               route.Draining == true &&
               (!route.DrainUntil.HasValue || route.DrainUntil.Value > observedAtUtc);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _refreshGate.Dispose();
    }

    private static string SanitizeErrorMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return "Client management service is unreachable.";
        }

        string singleLine = message.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= 200 ? singleLine : singleLine[..200];
    }
}
