namespace SqlTunnel.Windows.Tests.Tray;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Tray;
using Xunit;

public sealed class TrayControllerTests
{
    [Fact]
    public async Task RefreshAsync_TransitionsConnectedDegradedAndOfflineWithStaleIndicator()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 11, 24, 10, 0, 0, TimeSpan.Zero));
        FakeTrayApi api = new();
        FakeClipboard clipboard = new();
        TrayCliOptions options = new("default", 8788, PreferPipe: false, ShowVersion: false, ShowHelp: false);

        using TrayController controller = new(options, api, clipboard, clock: clock);
        List<TrayStateSnapshot> observed = [];
        controller.StateChanged += (_, e) => observed.Add(e.Snapshot);

        Assert.Equal(TrayHealthState.Offline, controller.CurrentState.HealthState);
        Assert.False(controller.CurrentState.IsStale);

        // 1. Healthy & Ready -> Connected
        api.NextStatus = CreateStatus(ServiceState.Running, ReadinessState.Ready, activeSessions: 3);
        api.NextRoutes = [CreateRoute("m1", enabled: true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14331", "sql-a.internal")];

        TrayStateSnapshot connected = await controller.RefreshAsync();
        Assert.Equal(TrayHealthState.Connected, connected.HealthState);
        Assert.Equal(3, connected.ActiveSessions);
        Assert.False(connected.IsStale);
        Assert.Equal("Status: Connected (3 active sessions)", connected.StatusHeaderText);
        Assert.Equal(TimeSpan.FromSeconds(5), controller.GetRecommendedPollInterval());

        // 2. Service Degraded -> Degraded
        clock.Advance(TimeSpan.FromSeconds(10));
        api.NextStatus = CreateStatus(ServiceState.Degraded, ReadinessState.Degraded, activeSessions: 1);

        TrayStateSnapshot degraded = await controller.RefreshAsync();
        Assert.Equal(TrayHealthState.Degraded, degraded.HealthState);
        Assert.Equal(1, degraded.ActiveSessions);
        Assert.Equal("Status: Degraded (1 active session)", degraded.StatusHeaderText);

        // 3. API fails -> Offline + IsStale=true + preserved timestamp & routes + exponential backoff
        clock.Advance(TimeSpan.FromSeconds(10));
        api.ExceptionToThrow = new HttpRequestException("Connection refused\r\n127.0.0.1:8788");

        TrayStateSnapshot offline = await controller.RefreshAsync();
        Assert.Equal(TrayHealthState.Offline, offline.HealthState);
        Assert.True(offline.IsStale);
        Assert.Equal(degraded.LastUpdatedUtc, offline.LastUpdatedUtc);
        Assert.Equal(0, offline.ActiveSessions);
        Assert.Single(offline.Routes);
        Assert.Contains("stale", offline.StatusHeaderText, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(offline.LastError);
        Assert.DoesNotContain("\n", offline.LastError, StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromSeconds(5), controller.GetRecommendedPollInterval());

        // Consecutive failures increase backoff up to 30s
        await controller.RefreshAsync();
        Assert.Equal(TimeSpan.FromSeconds(10), controller.GetRecommendedPollInterval());
        await controller.RefreshAsync();
        Assert.Equal(TimeSpan.FromSeconds(20), controller.GetRecommendedPollInterval());
        await controller.RefreshAsync();
        Assert.Equal(TimeSpan.FromSeconds(30), controller.GetRecommendedPollInterval());
        await controller.RefreshAsync();
        Assert.Equal(TimeSpan.FromSeconds(30), controller.GetRecommendedPollInterval());

        // 4. Recovery resets backoff and clears stale flag
        api.ExceptionToThrow = null;
        api.NextStatus = CreateStatus(ServiceState.Running, ReadinessState.Ready, activeSessions: 0);
        TrayStateSnapshot recovered = await controller.RefreshAsync();
        Assert.Equal(TrayHealthState.Connected, recovered.HealthState);
        Assert.False(recovered.IsStale);
        Assert.Equal(TimeSpan.FromSeconds(5), controller.GetRecommendedPollInterval());

        Assert.Equal(8, observed.Count);
    }

    [Fact]
    public void ComputeHealthState_DistinguishesServiceHealthAndRouteFailures()
    {
        StatusDto healthy = CreateStatus(ServiceState.Running, ReadinessState.Ready, activeSessions: 0);

        // Unknown reachability before first probe does NOT mark service Degraded.
        Assert.Equal(
            TrayHealthState.Connected,
            TrayController.ComputeHealthState(healthy, [CreateRoute("m1", true, ListenerState.Bound, ReachabilityState.Unknown, "127.0.0.1:14331")]));

        // Disabled route with BindFailed does NOT mark service Degraded.
        Assert.Equal(
            TrayHealthState.Connected,
            TrayController.ComputeHealthState(healthy, [CreateRoute("m1", false, ListenerState.BindFailed, ReachabilityState.Unavailable, "127.0.0.1:14331")]));

        // Enabled route with BindFailed or Unavailable or CircuitOpen marks Degraded.
        Assert.Equal(
            TrayHealthState.Degraded,
            TrayController.ComputeHealthState(healthy, [CreateRoute("m1", true, ListenerState.BindFailed, ReachabilityState.Unknown, "127.0.0.1:14331")]));
        Assert.Equal(
            TrayHealthState.Degraded,
            TrayController.ComputeHealthState(healthy, [CreateRoute("m1", true, ListenerState.Bound, ReachabilityState.CircuitOpen, "127.0.0.1:14331")]));

        // Stopped service or unhealthy subsystem marks Offline / Degraded.
        Assert.Equal(
            TrayHealthState.Offline,
            TrayController.ComputeHealthState(healthy with { ServiceState = ServiceState.Stopped }, []));
        Assert.Equal(
            TrayHealthState.Degraded,
            TrayController.ComputeHealthState(healthy with { AuditHealthy = false }, []));
    }

    [Fact]
    public void NotifyIconText_NeverExceeds63Characters()
    {
        TrayStateSnapshot snapshot = new(
            TrayHealthState.Connected,
            CreateStatus(ServiceState.Running, ReadinessState.Ready, activeSessions: 1234567890123456789L),
            [],
            1234567890123456789L,
            DateTimeOffset.UtcNow,
            IsStale: false,
            LastError: null);

        Assert.True(snapshot.NotifyIconText.Length <= 63);
    }

    [Fact]
    public void CopyActions_WriteSanitizedStringsToClipboard()
    {
        FakeTrayApi api = new();
        FakeClipboard clipboard = new();
        TrayCliOptions options = new("default", 9123, PreferPipe: false, ShowVersion: false, ShowHelp: false);

        using TrayController controller = new(options, api, clipboard);
        RouteSummaryDto route = CreateRoute("m1", true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14331", "sql.corp.internal");

        string ado = controller.CopyConnectionString(route, ConnectionStringFormat.AdoNet);
        Assert.Equal(clipboard.LastText, ado);
        Assert.Contains("Encrypt=True;TrustServerCertificate=False;HostNameInCertificate=sql.corp.internal;", ado, StringComparison.Ordinal);

        string addr = controller.CopySsmsAddress(route);
        Assert.Equal("tcp:127.0.0.1,14331", addr);
        Assert.Equal("tcp:127.0.0.1,14331", clipboard.LastText);
        Assert.Equal(new Uri("http://127.0.0.1:9123/"), controller.ManagementUiUri);
    }

    [Fact]
    public async Task ConnectionStringsGateAndMarsQualified_AreRespectedByTrayControllerAndContext()
    {
        FakeTrayApi api = new();
        FakeClipboard clipboard = new();
        TrayCliOptions options = new("default", 8788, PreferPipe: false, ShowVersion: false, ShowHelp: false);
        RouteSummaryDto route = CreateRoute("m1", true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14331", "sql.corp.internal");
        api.NextRoutes = [route];

        using TrayController controller = new(options, api, clipboard);

        // 1. features.connectionStrings=false gates CopyConnectionString & menu enablement
        api.NextStatus = CreateStatus(ServiceState.Running, ReadinessState.Ready, 0) with
        {
            Features = new FeaturesConfig(Tray: true, ConnectionStrings: false, MarsQualified: false)
        };
        TrayStateSnapshot disabledSnap = await controller.RefreshAsync();
        Assert.False(controller.AreConnectionStringsEnabled);
        Assert.False(TrayApplicationContext.IsCopyConnectionStringEnabled(disabledSnap, route));
        Assert.Throws<InvalidOperationException>(() => controller.CopyConnectionString(route, ConnectionStringFormat.AdoNet));

        // 2. features.connectionStrings=true, marsQualified=false omits MARS
        api.NextStatus = CreateStatus(ServiceState.Running, ReadinessState.Ready, 0) with
        {
            Features = new FeaturesConfig(Tray: true, ConnectionStrings: true, MarsQualified: false)
        };
        TrayStateSnapshot enabledSnap = await controller.RefreshAsync();
        Assert.True(controller.AreConnectionStringsEnabled);
        Assert.True(TrayApplicationContext.IsCopyConnectionStringEnabled(enabledSnap, route));
        string noMars = controller.CopyConnectionString(route, ConnectionStringFormat.AdoNet);
        Assert.DoesNotContain("MultipleActiveResultSets", noMars, StringComparison.Ordinal);

        // 3. features.connectionStrings=true, marsQualified=true emits MARS
        api.NextStatus = CreateStatus(ServiceState.Running, ReadinessState.Ready, 0) with
        {
            Features = new FeaturesConfig(Tray: true, ConnectionStrings: true, MarsQualified: true)
        };
        await controller.RefreshAsync();
        string withMars = controller.CopyConnectionString(route, ConnectionStringFormat.AdoNet);
        Assert.Contains("MultipleActiveResultSets=True", withMars, StringComparison.Ordinal);
        SqlConnectionStringBundle bundle = controller.GetConnectionStrings(route);
        Assert.Contains("MARS_Connection=yes", bundle.Odbc, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ComputeHealthState_AndRefreshAsync_MapsActiveRouteDrainingCorrectly()
    {
        DateTimeOffset now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
        StatusDto running = CreateStatus(ServiceState.Running, ReadinessState.Ready, activeSessions: 2) with
        {
            ObservedAt = now
        };

        RouteSummaryDto activeDrainWithWindow = CreateRoute("m1", true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14331") with
        {
            Draining = true,
            DrainUntil = now.AddMinutes(5)
        };
        RouteSummaryDto activeDrainUnbounded = CreateRoute("m2", true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14332") with
        {
            Draining = true,
            DrainUntil = null
        };
        RouteSummaryDto expiredDrain = CreateRoute("m3", true, ListenerState.Bound, ReachabilityState.Reachable, "127.0.0.1:14333") with
        {
            Draining = true,
            DrainUntil = now.AddSeconds(-1)
        };
        RouteSummaryDto disabledDrain = CreateRoute("m4", false, ListenerState.Disabled, ReachabilityState.Unknown, "127.0.0.1:14334") with
        {
            Draining = true,
            DrainUntil = now.AddMinutes(5)
        };
        RouteSummaryDto bindFailedRoute = CreateRoute("m5", true, ListenerState.BindFailed, ReachabilityState.Reachable, "127.0.0.1:14335");

        Assert.Equal(TrayHealthState.Draining, TrayController.ComputeHealthState(running, [activeDrainWithWindow], now));
        Assert.Equal(TrayHealthState.Draining, TrayController.ComputeHealthState(running, [activeDrainUnbounded], now));
        Assert.Equal(TrayHealthState.Connected, TrayController.ComputeHealthState(running, [expiredDrain], now));
        Assert.Equal(TrayHealthState.Connected, TrayController.ComputeHealthState(running, [disabledDrain], now));
        Assert.Equal(TrayHealthState.Degraded, TrayController.ComputeHealthState(running, [activeDrainWithWindow, bindFailedRoute], now));

        FakeClock clock = new(now);
        FakeTrayApi api = new()
        {
            NextStatus = running,
            NextRoutes = [activeDrainWithWindow]
        };
        using TrayController controller = new(
            TrayCliOptions.Default,
            api,
            new FakeClipboard(),
            clock: clock);

        TrayStateSnapshot snapshot = await controller.RefreshAsync();
        Assert.Equal(TrayHealthState.Draining, snapshot.HealthState);
        Assert.Equal("Status: Draining (2 active sessions)", snapshot.StatusHeaderText);
        Assert.Equal("SQL Tunnel: Draining (2 active)", snapshot.NotifyIconText);
    }

    private static StatusDto CreateStatus(ServiceState serviceState, ReadinessState readiness, long activeSessions) =>
        new(
            Role: TunnelRole.Client,
            Version: "2.0.0",
            InstanceId: "default",
            Revision: 1,
            ServiceState: serviceState,
            Readiness: readiness,
            ManagementHealthy: true,
            AuditHealthy: true,
            LoggingHealthy: true,
            StartedAt: DateTimeOffset.UtcNow.AddMinutes(-5),
            ObservedAt: DateTimeOffset.UtcNow,
            ActiveSessions: activeSessions,
            PendingSessions: 0,
            BytesUp: 1024,
            BytesDown: 2048,
            Features: new FeaturesConfig(Tray: true, ConnectionStrings: true),
            CanMutate: true);

    private static RouteSummaryDto CreateRoute(
        string id,
        bool enabled,
        ListenerState listenerState,
        ReachabilityState reachability,
        string localEndpoint,
        string? expectedServer = null) =>
        new(
            Id: id,
            Label: $"Label-{id}",
            Environment: RouteEnvironment.Prod,
            Enabled: enabled,
            ListenerState: listenerState,
            Reachability: reachability,
            LastCheckedAt: DateTimeOffset.UtcNow,
            ActiveSessions: 0,
            LocalEndpoint: localEndpoint,
            LastErrorCode: null,
            SqlExpectedServerName: expectedServer);

    private sealed class FakeTrayApi : ITrayClientApi
    {
        public StatusDto NextStatus { get; set; } = CreateStatus(ServiceState.Running, ReadinessState.Ready, 0);

        public IReadOnlyList<RouteSummaryDto> NextRoutes { get; set; } = [];

        public Exception? ExceptionToThrow { get; set; }

        public Task<StatusDto> GetStatusAsync(CancellationToken cancellationToken = default)
        {
            if (ExceptionToThrow is not null)
            {
                throw ExceptionToThrow;
            }

            return Task.FromResult(NextStatus);
        }

        public Task<IReadOnlyList<RouteSummaryDto>> ListRoutesAsync(CancellationToken cancellationToken = default)
        {
            if (ExceptionToThrow is not null)
            {
                throw ExceptionToThrow;
            }

            return Task.FromResult(NextRoutes);
        }
    }

    private sealed class FakeClipboard : IClipboardService
    {
        public string? LastText { get; private set; }

        public void SetText(string text) => LastText = text;
    }

    private sealed class FakeClock(DateTimeOffset initialUtc) : IClock
    {
        public DateTimeOffset UtcNow { get; private set; } = initialUtc;

        public long GetTimestamp() => UtcNow.UtcTicks;

        public TimeSpan GetElapsedTime(long startingTimestamp) => TimeSpan.FromTicks(UtcNow.UtcTicks - startingTimestamp);

        public void Advance(TimeSpan delta) => UtcNow = UtcNow.Add(delta);
    }
}
