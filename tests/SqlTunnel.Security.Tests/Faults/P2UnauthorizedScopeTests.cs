namespace SqlTunnel.Security.Tests.Faults;

using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.TestFixtures;
using Xunit;

/// <summary>
/// Security tests enforcing rejection of unauthorized P2 scope flags
/// (rdpVirtualChannel, secondaryGatewayFailover, agListenerRedirection, secondaryGateway)
/// across ConfigValidator and Management putConfig (INVALID_CONFIG).
/// </summary>
public sealed class P2UnauthorizedScopeTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "sqltunnel-p2-scope-" + Guid.NewGuid().ToString("N"));
    private readonly ConfigValidator _validator = new();

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try
            {
                Directory.Delete(_tempDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Theory]
    [InlineData("rdpVirtualChannel", TunnelRole.Gateway)]
    [InlineData("secondaryGatewayFailover", TunnelRole.Gateway)]
    [InlineData("agListenerRedirection", TunnelRole.Gateway)]
    [InlineData("secondaryGateway", TunnelRole.Gateway)]
    [InlineData("rdpVirtualChannel", TunnelRole.Client)]
    [InlineData("secondaryGatewayFailover", TunnelRole.Client)]
    [InlineData("agListenerRedirection", TunnelRole.Client)]
    [InlineData("secondaryGateway", TunnelRole.Client)]
    public void ConfigValidator_RejectsUnauthorizedP2Flags_WithInvalidConfig(string flagName, TunnelRole role)
    {
        string fp = new('A', 64);
        TunnelConfig baseline = role == TunnelRole.Gateway
            ? SecurityFaultHelpers.CreateGatewayConfig(
                fp,
                fp,
                [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false)],
                [new IdentityConfig("id-a", true, [fp], ["sql-a"])])
            : SecurityFaultHelpers.CreateClientConfig(fp, fp);

        JsonObject jsonObj = JsonNode.Parse(JsonSerializer.Serialize(baseline, TunnelJsonOptions.Default))!.AsObject();
        jsonObj["features"]!.AsObject()[flagName] = true;

        var permissiveContext = new ConfigValidationContext(new FeaturesConfig(SecondaryGateway: true));

        ConfigValidationResult result = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(jsonObj.ToJsonString()),
            role,
            out TunnelConfig? parsed,
            permissiveContext);

        Assert.False(result.IsValid);
        Assert.Null(parsed);
        Assert.Equal(ErrorCode.InvalidConfig, result.ErrorCode);
        Assert.Contains(result.FieldErrors, e => e.Field == $"/features/{flagName}");
    }

    [Theory]
    [InlineData("rdpVirtualChannel")]
    [InlineData("secondaryGatewayFailover")]
    [InlineData("agListenerRedirection")]
    [InlineData("secondaryGateway")]
    public async Task PutConfig_RejectsUnauthorizedP2Flags_WithInvalidConfigAndPreservesRevision(string flagName)
    {
        Directory.CreateDirectory(_tempDir);
        string configDir = Path.Combine(_tempDir, "cfg");
        string auditDir = Path.Combine(_tempDir, "audit");
        Directory.CreateDirectory(configDir);

        var clock = new FakeClock();
        string fp = new('A', 64);
        GatewayConfig initial = SecurityFaultHelpers.CreateGatewayConfig(
            fp,
            fp,
            [new RouteConfig("sql-a", "SQL A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false)],
            [new IdentityConfig("id-a", true, [fp], ["sql-a"])]);

        await File.WriteAllBytesAsync(
            Path.Combine(configDir, AtomicFileConfigStore.ActiveConfigFileName),
            JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(initial, TunnelJsonOptions.Indented));

        using var auditSink = new JsonlAuditSink(auditDir, new LoggingConfig(), clock);
        using var store = new AtomicFileConfigStore(configDir, _validator, clock: clock, auditSink: auditSink, expectedRole: TunnelRole.Gateway);
        await store.LoadInitialAsync(CancellationToken.None);

        var routes = new RouteRegistry(clock);
        var sessions = new SessionRegistry(100, 20, 20, clock, routes);
        var policy = new PolicyEngine(sessions, routes, clock: clock);
        policy.Publish(initial, generation: 1);

        using var logStore = new StructuredLogEventStore(clock: clock);
        var certInventory = new EmptyCertificateInventory();
        var lifecycle = new SimpleLifecycleController(TunnelRole.Gateway, initial.InstanceId, store, sessions, auditSink, logStore, clock);
        var probe = new StubProbe(clock);
        var csrf = new SimpleCsrfIssuer(new CsrfTokenService(clock));

        using var dispatcher = new ManagementCommandDispatcher(
            clock,
            store,
            _validator,
            policy,
            routes,
            sessions,
            certInventory,
            logStore,
            auditSink,
            probe,
            lifecycle,
            csrf,
            new ConfigValidationContext(FeaturesConfig.DefaultP0));

        JsonObject candidateJson = JsonNode.Parse(JsonSerializer.Serialize<TunnelConfig>(initial, TunnelJsonOptions.Default))!.AsObject();
        candidateJson["features"]!.AsObject()[flagName] = true;
        using JsonDocument doc = JsonDocument.Parse(candidateJson.ToJsonString());

        var admin = new AuthIdentity("S-1-5-21-1001", @"DOMAIN\admin", ManagementRole.Admin, false);
        ManagementCommandResponse response = await dispatcher.DispatchAsync(
            new ManagementCommandRequest(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.PutConfig,
                Body: doc.RootElement.Clone(),
                ExpectedRevision: "\"1\""),
            admin,
            CancellationToken.None);

        Assert.Equal(400, response.Status);
        TunnelProblem problem = Assert.IsType<TunnelProblem>(response.Body);
        Assert.Equal(ErrorCode.InvalidConfig, problem.Code);
        Assert.NotNull(problem.FieldErrors);
        Assert.Contains(problem.FieldErrors, e => e.Field == $"/features/{flagName}");
        Assert.Equal(1, store.CurrentRevision);
        Assert.Equal(1, ((GatewayConfig)store.Current!).Revision);
    }

    private sealed class EmptyCertificateInventory : SqlTunnel.Core.Abstractions.ICertificateInventory
    {
        public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(bool includeEligibleLocal, int limit = 50, string? cursor = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<CertificateMetadata>([], null));

        public Task<CertificateMetadata?> FindByFingerprintAsync(CertificateStoreLocation store, string fingerprintSha256, CancellationToken cancellationToken = default) =>
            Task.FromResult<CertificateMetadata?>(null);
    }

    private sealed class StubProbe(FakeClock clock) : SqlTunnel.Core.Abstractions.IDiagnosticProbe
    {
        public Task<DiagnosticResult> ProbeRouteAsync(string routeId, Guid correlationId, CancellationToken cancellationToken) =>
            Task.FromResult(new DiagnosticResult(correlationId, routeId, clock.UtcNow, []));
    }

    private sealed class SimpleCsrfIssuer(CsrfTokenService inner) : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => inner.IssueToken(caller.ActorSid);
        public bool ValidateToken(AuthIdentity caller, string? token) => inner.ValidateToken(token, caller.ActorSid).IsValid;
    }

    private sealed class SimpleLifecycleController(
        TunnelRole role,
        string instanceId,
        AtomicFileConfigStore store,
        SessionRegistry sessions,
        JsonlAuditSink audit,
        StructuredLogEventStore logs,
        FakeClock clock) : SqlTunnel.Core.Abstractions.IServiceLifecycleController
    {
        public ServiceState State => ServiceState.Running;
        public ReadinessState Readiness => ReadinessState.Ready;
        public DateTimeOffset StartedAtUtc { get; } = clock.UtcNow.AddMinutes(-10);
        public bool IsDataPlaneActive => true;
        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public StatusSnapshot GetStatus() => new(
            role,
            "2.0.0-test",
            instanceId,
            store.CurrentRevision,
            State,
            Readiness,
            true,
            audit.IsHealthy,
            logs.IsHealthy,
            clock.UtcNow.AddMinutes(-10),
            clock.UtcNow,
            sessions.ActiveCount,
            sessions.PendingCount,
            sessions.TotalBytesUp,
            sessions.TotalBytesDown,
            store.Current?.Features ?? FeaturesConfig.DefaultP0,
            audit.IsHealthy);
    }
}
