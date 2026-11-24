namespace SqlTunnel.Integration.Tests.Management;

using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Hosting;
using SqlTunnel.TestFixtures;

internal sealed class TestHeaderAuthOptions : AuthenticationSchemeOptions
{
}

internal sealed class TestHeaderAuthHandler(
    IOptionsMonitor<TestHeaderAuthOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder)
    : AuthenticationHandler<TestHeaderAuthOptions>(options, logger, encoder)
{
    public const string SchemeName = "TestHeader";
    public const string SidHeader = "X-Test-Sid";
    public const string UserHeader = "X-Test-User";
    public const string RoleHeader = "X-Test-Role";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(SidHeader, out var sidValues) || string.IsNullOrWhiteSpace(sidValues.ToString()))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string sid = sidValues.ToString();
        string user = Request.Headers.TryGetValue(UserHeader, out var userValues) && !string.IsNullOrWhiteSpace(userValues.ToString())
            ? userValues.ToString()
            : sid;
        string role = Request.Headers.TryGetValue(RoleHeader, out var roleValues)
            ? roleValues.ToString()
            : string.Empty;

        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new(ClaimTypes.Name, user)
        };

        if (!string.IsNullOrWhiteSpace(role))
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var identity = new ClaimsIdentity(claims, SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, SchemeName);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}

internal sealed class FakeConfigStore : IConfigStore
{
    public FakeConfigStore(TunnelConfig initialConfig)
    {
        Current = initialConfig;
        CurrentRevision = initialConfig.Revision;
    }

    public string ConfigFilePath => "C:\\test\\settings.json";

    public string DataRootPath => "C:\\test";

    public TunnelConfig? Current { get; set; }

    public long CurrentRevision { get; set; }

    public ConfigCommitOutcome? NextForcedOutcome { get; set; }

    public Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Current!);

    public Task<ConfigCommitOutcome> CommitAsync(
        TunnelConfig candidate,
        long expectedRevision,
        string actorSid,
        bool confirmProduction,
        CancellationToken cancellationToken)
    {
        if (NextForcedOutcome is not null)
        {
            ConfigCommitOutcome forced = NextForcedOutcome;
            NextForcedOutcome = null;
            return Task.FromResult(forced);
        }

        if (expectedRevision != CurrentRevision)
        {
            return Task.FromResult(new ConfigCommitOutcome(
                false,
                null,
                CurrentRevision,
                ErrorCode.RevisionMismatch,
                "Revision mismatch in store."));
        }

        long nextRevision = CurrentRevision + 1;
        TunnelConfig committed = candidate with { Revision = nextRevision };
        Current = committed;
        CurrentRevision = nextRevision;
        return Task.FromResult(new ConfigCommitOutcome(true, committed, nextRevision, null, null));
    }
}

internal sealed class FakeConfigValidator : IConfigValidator
{
    public ConfigValidationResult Validate(
        TunnelConfig candidate,
        TunnelRole expectedRole,
        ConfigValidationContext? context = null)
    {
        var errors = new List<FieldValidationError>();

        if (candidate.Role != expectedRole)
        {
            errors.Add(new FieldValidationError("role", $"Expected role '{expectedRole}'."));
        }

        if (candidate.SchemaVersion != 1)
        {
            errors.Add(new FieldValidationError("schemaVersion", "schemaVersion must be 1."));
        }

        if (candidate.Revision < 1)
        {
            errors.Add(new FieldValidationError("revision", "revision must be >= 1."));
        }

        if (string.IsNullOrWhiteSpace(candidate.InstanceId))
        {
            errors.Add(new FieldValidationError("instanceId", "instanceId is required."));
        }

        if (candidate is GatewayConfig gw)
        {
            foreach (RouteConfig route in gw.Routes)
            {
                if (route.Port < 1 || route.Port > 65535)
                {
                    errors.Add(new FieldValidationError($"routes.{route.Id}.port", "Port must be between 1 and 65535."));
                }

                if (route.Host.Contains("://", StringComparison.Ordinal))
                {
                    errors.Add(new FieldValidationError($"routes.{route.Id}.host", "Host must not contain a URL scheme."));
                }
            }
        }

        return errors.Count == 0
            ? ConfigValidationResult.Valid()
            : ConfigValidationResult.Invalid(errors);
    }

    public ConfigValidationResult ValidateJson(
        ReadOnlySpan<byte> utf8Json,
        TunnelRole expectedRole,
        out TunnelConfig? parsedConfig,
        ConfigValidationContext? context = null)
    {
        parsedConfig = null;
        try
        {
            parsedConfig = JsonSerializer.Deserialize<TunnelConfig>(utf8Json, TunnelJsonOptions.Default);
        }
        catch (JsonException ex)
        {
            return ConfigValidationResult.Invalid([new FieldValidationError("$", ex.Message)]);
        }

        if (parsedConfig is null)
        {
            return ConfigValidationResult.Invalid([new FieldValidationError("$", "Configuration cannot be null.")]);
        }

        return Validate(parsedConfig, expectedRole, context);
    }
}

internal sealed class FakePolicyStore : IPolicyStore
{
    private TunnelConfig _config;
    private long _generation;

    public FakePolicyStore(TunnelConfig initial)
    {
        _config = initial;
        _generation = 1;
    }

    public long CurrentGeneration => _generation;

    public TunnelConfig? CurrentConfig => _config;

    public PolicySnapshot? GetSnapshot() =>
        new(_generation, _config.Revision, _config.Role, _config.Features, _config);

    public bool IsRouteEnabled(string routeId) => false;

    public bool TryGetRouteTarget(string routeId, out RouteTargetSnapshot? target)
    {
        target = null;
        return false;
    }

    public bool TryAuthorizeIdentity(string fingerprintSha256, string routeId, out string? identityId)
    {
        identityId = null;
        return false;
    }

    public bool IsFingerprintRevoked(string fingerprintSha256) => false;

    public ValueTask<IDisposable> AcquireReadBarrierAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IDisposable>(NoopDisposable.Instance);

    public ValueTask<IDisposable> AcquireWriteBarrierAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IDisposable>(NoopDisposable.Instance);

    public void Publish(TunnelConfig config, long generation)
    {
        _config = config;
        _generation = generation;
    }

    public void MarkSecurityRevoked(IReadOnlyCollection<string> revokedFingerprints)
    {
    }

    private sealed class NoopDisposable : IDisposable
    {
        public static readonly NoopDisposable Instance = new();
        public void Dispose() { }
    }
}

internal sealed class FakeRouteRegistry : IRouteRegistry
{
    private readonly ConcurrentDictionary<string, RouteRuntimeStatus> _routes = new(StringComparer.Ordinal);

    public FakeRouteRegistry(IEnumerable<RouteRuntimeStatus> initial)
    {
        foreach (RouteRuntimeStatus r in initial)
        {
            _routes[r.Id] = r;
        }
    }

    public RouteRuntimeStatus? GetRoute(string routeId) =>
        _routes.TryGetValue(routeId, out RouteRuntimeStatus? route) ? route : null;

    public PagedResult<RouteRuntimeStatus> ListRoutes(int limit = 50, string? cursor = null) =>
        new(_routes.Values.OrderBy(static r => r.Id, StringComparer.Ordinal).Take(limit).ToArray(), null);

    public IReadOnlyList<RouteRuntimeStatus> GetAllRoutes() =>
        _routes.Values.ToArray();

    public void UpdateListenerState(string routeId, ListenerState state, string? localEndpoint, ErrorCode? errorCode)
    {
        if (_routes.TryGetValue(routeId, out RouteRuntimeStatus? existing))
        {
            _routes[routeId] = existing with { ListenerState = state, LocalEndpoint = localEndpoint, LastErrorCode = errorCode };
        }
    }

    public void UpdateReachability(
        string routeId,
        ReachabilityState reachability,
        ReachabilitySource source,
        DateTimeOffset observedAtUtc,
        ErrorCode? errorCode = null)
    {
        if (_routes.TryGetValue(routeId, out RouteRuntimeStatus? existing))
        {
            _routes[routeId] = existing with
            {
                Reachability = reachability,
                ReachabilitySource = source,
                LastCheckedAt = observedAtUtc,
                LastErrorCode = errorCode
            };
        }
    }

    public void UpdateDrainState(string routeId, bool draining, DateTimeOffset? drainUntilUtc)
    {
        if (_routes.TryGetValue(routeId, out RouteRuntimeStatus? existing))
        {
            _routes[routeId] = existing with { Draining = draining, DrainUntil = drainUntilUtc };
        }
    }
}

internal sealed class FakeSessionRegistry : ISessionRegistry
{
    private readonly ConcurrentDictionary<Guid, SessionSnapshot> _sessions = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _draining = new(StringComparer.Ordinal);

    public FakeSessionRegistry(IEnumerable<SessionSnapshot> initial)
    {
        foreach (SessionSnapshot s in initial)
        {
            _sessions[s.Id] = s;
        }
    }

    public long ActiveCount => _sessions.Values.Count(static s => s.State == SessionState.Forwarding);

    public long PendingCount => _sessions.Values.Count(static s => s.State == SessionState.Connecting);

    public long TotalBytesUp => _sessions.Values.Sum(static s => s.BytesUp);

    public long TotalBytesDown => _sessions.Values.Sum(static s => s.BytesDown);

    public bool TryReservePending(IPAddress sourceAddress, out IDisposable? pendingLease)
    {
        pendingLease = null;
        return false;
    }

    public bool TryReserveSession(
        Guid sessionId,
        Guid correlationId,
        string routeId,
        string? identityId,
        string? fingerprintSha256,
        long policyGeneration,
        int? routeQuota,
        out ISessionLease? lease)
    {
        lease = null;
        return false;
    }

    public bool IsRouteDraining(string routeId, DateTimeOffset nowUtc) =>
        _draining.TryGetValue(routeId, out DateTimeOffset until) && until > nowUtc;

    public Task<bool> BeginDrainAsync(string routeId, TimeSpan duration, CancellationToken cancellationToken)
    {
        _draining[routeId] = DateTimeOffset.UtcNow + duration;
        return Task.FromResult(true);
    }

    public Task<bool> TerminateSessionAsync(Guid sessionId, string actorSid, CancellationToken cancellationToken) =>
        Task.FromResult(_sessions.TryRemove(sessionId, out _));

    public Task RevokeByRouteAsync(string routeId, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task RevokeByFingerprintAsync(string fingerprintSha256, CancellationToken cancellationToken) => Task.CompletedTask;

    public Task RevokeByIdentityAsync(string identityId, CancellationToken cancellationToken) => Task.CompletedTask;

    public PagedResult<SessionSnapshot> ListSessions(int limit = 50, string? cursor = null)
    {
        int offset = cursor is not null && int.TryParse(cursor, out int parsed) ? parsed : 0;
        SessionSnapshot[] ordered = _sessions.Values
            .OrderBy(static s => s.StartedAt)
            .ThenBy(static s => s.Id)
            .ToArray();
        SessionSnapshot[] page = ordered.Skip(offset).Take(limit).ToArray();
        string? next = offset + page.Length < ordered.Length ? (offset + page.Length).ToString(CultureInfo.InvariantCulture) : null;
        return new PagedResult<SessionSnapshot>(page, next);
    }
}

internal sealed class FakeCertificateInventory(IReadOnlyList<CertificateMetadata> certs) : ICertificateInventory
{
    public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(
        bool includeEligibleLocal,
        int limit = 50,
        string? cursor = null,
        CancellationToken cancellationToken = default)
    {
        CertificateMetadata[] filtered = certs
            .Where(c => includeEligibleLocal || c.Configured == true)
            .Take(limit)
            .ToArray();
        return Task.FromResult(new PagedResult<CertificateMetadata>(filtered, null));
    }

    public Task<CertificateMetadata?> FindByFingerprintAsync(
        CertificateStoreLocation store,
        string fingerprintSha256,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(certs.FirstOrDefault(c =>
            c.Store == store &&
            string.Equals(c.FingerprintSha256, fingerprintSha256, StringComparison.OrdinalIgnoreCase)));
}

internal sealed class FakeLogEventStore : ILogEventStore
{
    private readonly List<LogEventRecord> _logs = [];

    public FakeLogEventStore(IEnumerable<LogEventRecord> initial)
    {
        _logs.AddRange(initial);
    }

    public bool IsHealthy { get; set; } = true;

    public void Record(LogEventRecord logEvent) => _logs.Add(logEvent);

    public PagedResult<LogEventRecord> Query(LogQueryFilter filter, int limit = 50, string? cursor = null)
    {
        IEnumerable<LogEventRecord> query = _logs;
        if (filter.Level.HasValue)
        {
            query = query.Where(l => l.Level == filter.Level.Value);
        }

        if (!string.IsNullOrEmpty(filter.RouteId))
        {
            query = query.Where(l => string.Equals(l.RouteId, filter.RouteId, StringComparison.Ordinal));
        }

        if (filter.From.HasValue)
        {
            query = query.Where(l => l.Timestamp >= filter.From.Value);
        }

        if (filter.To.HasValue)
        {
            query = query.Where(l => l.Timestamp <= filter.To.Value);
        }

        LogEventRecord[] ordered = query
            .OrderByDescending(static l => l.Timestamp)
            .ThenByDescending(static l => l.SequenceNumber)
            .ToArray();

        int offset = cursor is not null && int.TryParse(cursor, out int parsed) ? parsed : 0;
        LogEventRecord[] page = ordered.Skip(offset).Take(limit).ToArray();
        string? next = offset + page.Length < ordered.Length ? (offset + page.Length).ToString(CultureInfo.InvariantCulture) : null;
        return new PagedResult<LogEventRecord>(page, next);
    }

    public Task<byte[]> ExportSupportBundleAsync(
        StatusSnapshot status,
        ConfigSummarySnapshot summary,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry entry = zip.CreateEntry("status.json");
            using StreamWriter writer = new(entry.Open(), Encoding.UTF8);
            writer.Write(JsonSerializer.Serialize(status, TunnelJsonOptions.Default));
        }

        return Task.FromResult(ms.ToArray());
    }
}

internal sealed class FakeAuditSink : IAuditSink
{
    public ConcurrentQueue<AuditEvent> Events { get; } = new();

    public bool IsHealthy { get; set; } = true;

    public Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        if (!IsHealthy)
        {
            throw new IOException("Audit storage unavailable.");
        }

        Events.Enqueue(auditEvent);
        return Task.CompletedTask;
    }

    public Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry manifest = zip.CreateEntry("manifest.json");
            using (var writer = new StreamWriter(manifest.Open(), Encoding.UTF8))
            {
                writer.Write($"{{\"count\":{Events.Count}}}");
            }

            ZipArchiveEntry auditEntry = zip.CreateEntry("audit.jsonl");
            using (var writer = new StreamWriter(auditEntry.Open(), Encoding.UTF8))
            {
                foreach (AuditEvent ev in Events)
                {
                    writer.WriteLine(JsonSerializer.Serialize(ev, TunnelJsonOptions.Default));
                }
            }
        }

        return Task.FromResult(ms.ToArray());
    }
}

internal sealed class FakeDiagnosticProbe(IClock clock) : IDiagnosticProbe
{
    public int ProbeCallCount { get; private set; }

    public Task<DiagnosticResult> ProbeRouteAsync(
        string routeId,
        Guid correlationId,
        CancellationToken cancellationToken)
    {
        ProbeCallCount++;
        DiagnosticStageResult[] stages =
        [
            new(DiagnosticStageId.LocalListener, DiagnosticStageState.Skipped, 0, null, "Gateway host skips local listener."),
            new(DiagnosticStageId.GatewayTcp, DiagnosticStageState.Skipped, 0, null, "Gateway host skips client TCP."),
            new(DiagnosticStageId.Tls, DiagnosticStageState.Skipped, 0, null, "Gateway host skips client TLS."),
            new(DiagnosticStageId.Authorization, DiagnosticStageState.Passed, 1, null, "Route authorized."),
            new(DiagnosticStageId.DestinationDns, DiagnosticStageState.Passed, 3, null, "Resolved internal target."),
            new(DiagnosticStageId.DestinationTcp, DiagnosticStageState.Passed, 4, null, "TCP connect succeeded."),
            new(DiagnosticStageId.SqlAuth, DiagnosticStageState.Skipped, 0, null, "SQL login always skipped.")
        ];

        return Task.FromResult(new DiagnosticResult(correlationId, routeId, clock.UtcNow, stages));
    }
}

internal sealed class FakeLifecycleController(
    IClock clock,
    FakeConfigStore configStore,
    FakeSessionRegistry sessionRegistry,
    FakeAuditSink auditSink,
    FakeLogEventStore logStore) : IServiceLifecycleController
{
    public ServiceState State => ServiceState.Running;

    public ReadinessState Readiness => ReadinessState.Ready;

    public DateTimeOffset StartedAtUtc { get; } = clock.UtcNow.AddHours(-1);

    public bool IsDataPlaneActive => true;

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public StatusSnapshot GetStatus()
    {
        TunnelConfig cfg = configStore.Current!;
        return new StatusSnapshot(
            cfg.Role,
            "2.0.0-test",
            cfg.InstanceId,
            configStore.CurrentRevision,
            State,
            Readiness,
            ManagementHealthy: true,
            AuditHealthy: auditSink.IsHealthy,
            LoggingHealthy: logStore.IsHealthy,
            StartedAt: StartedAtUtc,
            ObservedAt: clock.UtcNow,
            ActiveSessions: sessionRegistry.ActiveCount,
            PendingSessions: sessionRegistry.PendingCount,
            BytesUp: sessionRegistry.TotalBytesUp,
            BytesDown: sessionRegistry.TotalBytesDown,
            Features: cfg.Features,
            CanMutate: auditSink.IsHealthy);
    }
}

internal sealed class ManagementTestHarness : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly string _tempWwwRoot;

    private ManagementTestHarness(
        WebApplication app,
        HttpClient client,
        string tempWwwRoot,
        FakeClock clock,
        FakeConfigStore configStore,
        FakePolicyStore policyStore,
        FakeRouteRegistry routeRegistry,
        FakeSessionRegistry sessionRegistry,
        FakeCertificateInventory certInventory,
        FakeLogEventStore logStore,
        FakeAuditSink auditSink,
        FakeDiagnosticProbe diagnosticProbe,
        IManagementCommandDispatcher dispatcher)
    {
        _app = app;
        Client = client;
        _tempWwwRoot = tempWwwRoot;
        Clock = clock;
        ConfigStore = configStore;
        PolicyStore = policyStore;
        RouteRegistry = routeRegistry;
        SessionRegistry = sessionRegistry;
        CertInventory = certInventory;
        LogStore = logStore;
        AuditSink = auditSink;
        DiagnosticProbe = diagnosticProbe;
        Dispatcher = dispatcher;
    }

    public HttpClient Client { get; }
    public string WwwRootPath => _tempWwwRoot;
    public FakeClock Clock { get; }
    public FakeConfigStore ConfigStore { get; }
    public FakePolicyStore PolicyStore { get; }
    public FakeRouteRegistry RouteRegistry { get; }
    public FakeSessionRegistry SessionRegistry { get; }
    public FakeCertificateInventory CertInventory { get; }
    public FakeLogEventStore LogStore { get; }
    public FakeAuditSink AuditSink { get; }
    public FakeDiagnosticProbe DiagnosticProbe { get; }
    public IManagementCommandDispatcher Dispatcher { get; }

    public static async Task<ManagementTestHarness> CreateAsync(
        FeaturesConfig? features = null,
        TunnelRole role = TunnelRole.Gateway,
        int port = 8787)
    {
        var clock = new FakeClock();
        GatewayConfig initialConfig = CreateSampleGatewayConfig(features ?? FeaturesConfig.DefaultP0, port);
        TunnelConfig activeConfig = role == TunnelRole.Gateway
            ? initialConfig
            : CreateSampleClientConfig(features ?? FeaturesConfig.DefaultP0, port);

        var configStore = new FakeConfigStore(activeConfig);
        var policyStore = new FakePolicyStore(activeConfig);
        var routeRegistry = new FakeRouteRegistry(
        [
            new("sql-b", "SQL Server B", RouteEnvironment.Dev, true, ListenerState.Bound, ReachabilityState.Reachable, clock.UtcNow, 1, role == TunnelRole.Client ? "127.0.0.1:14332" : "should-be-nulled-on-gw", null, false, null, ReachabilitySource.Probe, null, "sql-b", false, null, null),
            new("sql-a", "SQL Server A", RouteEnvironment.Prod, true, ListenerState.Bound, ReachabilityState.Reachable, clock.UtcNow, 2, role == TunnelRole.Client ? "127.0.0.1:14331" : "should-be-nulled-on-gw", null, false, null, ReachabilitySource.Probe, null, "sql-a", true, null, null),
            new("sql-disabled", "SQL Disabled", RouteEnvironment.Test, false, ListenerState.Disabled, ReachabilityState.Unknown, null, 0, null, null, false, null, ReachabilitySource.None, null, "sql-disabled", false, null, null)
        ]);

        var sessions = new List<SessionSnapshot>
        {
            new(Guid.Parse("22222222-2222-2222-2222-222222222222"), Guid.NewGuid(), "sql-a", "workstation-01", SessionState.Forwarding, clock.UtcNow.AddMinutes(-5), 1024, 2048),
            new(Guid.Parse("11111111-1111-1111-1111-111111111111"), Guid.NewGuid(), "sql-b", "workstation-01", SessionState.Forwarding, clock.UtcNow.AddMinutes(-10), 512, 4096),
            new(Guid.Parse("33333333-3333-3333-3333-333333333333"), Guid.NewGuid(), "sql-a", "workstation-01", SessionState.Connecting, clock.UtcNow.AddMinutes(-1), 0, 0)
        };
        var sessionRegistry = new FakeSessionRegistry(sessions);

        var certInventory = new FakeCertificateInventory(
        [
            new(new string('A', 64), CertificateStoreLocation.LocalMachine, "CN=configured-gw", clock.UtcNow.AddDays(-30), clock.UtcNow.AddDays(300), true, true, ["1.3.6.1.5.5.7.3.1"], ["gateway.internal.example"], Configured: true),
            new(new string('B', 64), CertificateStoreLocation.LocalMachine, "CN=eligible-local", clock.UtcNow.AddDays(-10), clock.UtcNow.AddDays(180), true, true, ["1.3.6.1.5.5.7.3.1"], ["gateway2.internal.example"], Configured: false)
        ]);

        var logs = new List<LogEventRecord>
        {
            new(clock.UtcNow.AddMinutes(-30), "EVT-001", LogSeverity.Info, "Listener bound.", "sql-a", Guid.NewGuid(), null, 1),
            new(clock.UtcNow.AddMinutes(-20), "EVT-002", LogSeverity.Warning, "Probe latency high.", "sql-b", Guid.NewGuid(), null, 2),
            new(clock.UtcNow.AddMinutes(-10), "EVT-003", LogSeverity.Error, "Target timeout.", "sql-a", Guid.NewGuid(), ErrorCode.TargetTimeout, 3),
            new(clock.UtcNow.AddMinutes(-5), "EVT-004", LogSeverity.Info, "Session closed.", "sql-b", Guid.NewGuid(), null, 4)
        };
        var logStore = new FakeLogEventStore(logs);
        var auditSink = new FakeAuditSink();
        var diagnosticProbe = new FakeDiagnosticProbe(clock);
        var lifecycle = new FakeLifecycleController(clock, configStore, sessionRegistry, auditSink, logStore);

        string tempWwwRoot = Path.Combine(Path.GetTempPath(), $"sqltunnel-web-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempWwwRoot);
        await File.WriteAllTextAsync(Path.Combine(tempWwwRoot, "index.html"), "<!doctype html><html><body>SqlTunnel SPA</body></html>");
        await File.WriteAllTextAsync(Path.Combine(tempWwwRoot, "app.js"), "console.log('ok');");

        var options = new ManagementHostOptions
        {
            ManagementConfig = activeConfig.Management,
            Role = role,
            InstanceId = activeConfig.InstanceId,
            StaticAssetsPath = tempWwwRoot,
            UseTestServer = true,
            EnableNegotiateAuthentication = false,
            ConfigureWebHost = wb => wb.UseTestServer(),
            ConfigureAdditionalServices = services =>
            {
                services.AddAuthentication(TestHeaderAuthHandler.SchemeName)
                    .AddScheme<TestHeaderAuthOptions, TestHeaderAuthHandler>(TestHeaderAuthHandler.SchemeName, _ => { });
                services.AddSingleton<IClock>(clock);
                services.AddSingleton<IConfigStore>(configStore);
                services.AddSingleton<IConfigValidator, FakeConfigValidator>();
                services.AddSingleton<IPolicyStore>(policyStore);
                services.AddSingleton<IRouteRegistry>(routeRegistry);
                services.AddSingleton<ISessionRegistry>(sessionRegistry);
                services.AddSingleton<ICertificateInventory>(certInventory);
                services.AddSingleton<ILogEventStore>(logStore);
                services.AddSingleton<IAuditSink>(auditSink);
                services.AddSingleton<IDiagnosticProbe>(diagnosticProbe);
                services.AddSingleton<IServiceLifecycleController>(lifecycle);
            }
        };

        WebApplication app = ManagementHttpHost.Build(options);
        await app.StartAsync();

        HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri($"http://127.0.0.1:{port}");

        IManagementCommandDispatcher dispatcher = app.Services.GetRequiredService<IManagementCommandDispatcher>();

        return new ManagementTestHarness(
            app,
            client,
            tempWwwRoot,
            clock,
            configStore,
            policyStore,
            routeRegistry,
            sessionRegistry,
            certInventory,
            logStore,
            auditSink,
            diagnosticProbe,
            dispatcher);
    }

    public static GatewayConfig CreateSampleGatewayConfig(FeaturesConfig features, int port = 8787) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "default",
            Management = new ManagementConfig(true, "127.0.0.1", port, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features,
            Listener = new ListenerConfig(
                "10.20.0.10",
                7443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.LocalMachine, new string('B', 64)),
                new TrustConfig([new string('A', 64)], RevocationModeSetting.Online)),
            Routes =
            [
                new RouteConfig("sql-a", "SQL Server A", RouteEnvironment.Prod, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, true),
                new RouteConfig("sql-b", "SQL Server B", RouteEnvironment.Dev, "sql-b.internal.example", 1433, ["10.20.1.0/24"], true, false),
                new RouteConfig("sql-disabled", "SQL Disabled", RouteEnvironment.Test, "sql-dis.internal.example", 1433, ["10.20.1.0/24"], false, false)
            ],
            Identities =
            [
                new IdentityConfig("workstation-01", true, [new string('C', 64)], ["sql-a", "sql-b"])
            ],
            ProbeIntervalSeconds = 60
        };

    public static ClientConfig CreateSampleClientConfig(FeaturesConfig features, int port = 8788) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = "default",
            Management = new ManagementConfig(true, "127.0.0.1", port, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = features,
            LocalTrustAccepted = true,
            Profiles =
            [
                new ProfileConfig(
                    "cloud-vm",
                    "Cloud VM",
                    "gateway.internal.example",
                    7443,
                    TransportKind.TcpTls,
                    "gateway.internal.example",
                    new CertificateRef(CertificateStoreLocation.LocalMachine, new string('C', 64)),
                    new TrustConfig([new string('A', 64)], RevocationModeSetting.Online))
            ],
            Mappings =
            [
                new MappingConfig("sql-a", "SQL Server A", RouteEnvironment.Prod, "cloud-vm", "sql-a", "127.0.0.1", 14331, true, "sql-a.internal.example"),
                new MappingConfig("sql-b", "SQL Server B", RouteEnvironment.Dev, "cloud-vm", "sql-b", "127.0.0.1", 14332, true, "sql-b.internal.example")
            ]
        };

    public async Task<string> FetchCsrfTokenAsync(string sid, string role, int port = 8787)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/csrf");
        AttachAuth(req, sid, role, port, includeOrigin: false);
        using HttpResponseMessage resp = await Client.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("token").GetString()!;
    }

    public HttpRequestMessage CreateAuthorizedRequest(
        HttpMethod method,
        string path,
        string sid = "S-1-5-21-1001",
        string role = "SqlTunnelAdmins",
        string? csrfToken = null,
        HttpContent? content = null)
    {
        int port = _app.Services.GetRequiredService<ManagementConfig>().Port;
        var req = new HttpRequestMessage(method, path)
        {
            Content = content
        };
        AttachAuth(req, sid, role, port, includeOrigin: method != HttpMethod.Get && method != HttpMethod.Head, csrfToken);
        return req;
    }

    private static void AttachAuth(
        HttpRequestMessage req,
        string sid,
        string role,
        int port,
        bool includeOrigin,
        string? csrfToken = null)
    {
        req.Headers.Add(TestHeaderAuthHandler.SidHeader, sid);
        req.Headers.Add(TestHeaderAuthHandler.UserHeader, $"DOMAIN\\{sid}");
        req.Headers.Add(TestHeaderAuthHandler.RoleHeader, role);
        req.Headers.Host = $"127.0.0.1:{port}";
        if (includeOrigin)
        {
            req.Headers.Add("Origin", $"http://127.0.0.1:{port}");
        }

        if (!string.IsNullOrEmpty(csrfToken))
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
        if (Directory.Exists(_tempWwwRoot))
        {
            Directory.Delete(_tempWwwRoot, recursive: true);
        }
    }
}
