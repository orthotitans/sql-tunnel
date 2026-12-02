namespace SqlTunnel.Unit.Tests.Persistence;

using System.Text.Json;
using Json.Schema;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Schemas;

internal sealed class SimulatedCrashException : Exception
{
    public SimulatedCrashException(PersistenceFaultPoint point)
        : base($"Simulated power loss / crash at {point}.")
    {
        Point = point;
    }

    public PersistenceFaultPoint Point { get; }
}

internal sealed class FaultInjectingHook(PersistenceFaultPoint crashAt) : IPersistenceFaultInjector
{
    public void OnStage(PersistenceFaultPoint point)
    {
        if (point == crashAt)
        {
            throw new SimulatedCrashException(point);
        }
    }
}

internal sealed class SchemaBackedTestValidator : IConfigValidator
{
    private static readonly SchemaRegistry IsolatedRegistry = new();
    private static readonly BuildOptions IsolatedBuildOptions = new() { SchemaRegistry = IsolatedRegistry };

    private static readonly JsonSchema GatewaySchema = JsonSchema.FromText(
        EmbeddedSchemas.ReadGatewaySchemaJson(),
        IsolatedBuildOptions);

    private static readonly JsonSchema ClientSchema = JsonSchema.FromText(
        EmbeddedSchemas.ReadClientSchemaJson(),
        IsolatedBuildOptions);

    public ConfigValidationResult Validate(
        TunnelConfig candidate,
        TunnelRole expectedRole,
        ConfigValidationContext? context = null)
    {
        if (candidate.Role != expectedRole)
        {
            return ConfigValidationResult.Invalid(
                [new FieldValidationError("role", $"Expected role '{expectedRole}', got '{candidate.Role}'.")]);
        }

        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(candidate, TunnelJsonOptions.Default);
        return ValidateJson(bytes, expectedRole, out _, context);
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
            using JsonDocument doc = JsonDocument.Parse(utf8Json.ToArray());
            JsonSchema schema = expectedRole == TunnelRole.Gateway ? GatewaySchema : ClientSchema;
            EvaluationResults evaluation = schema.Evaluate(
                doc.RootElement,
                new EvaluationOptions { OutputFormat = OutputFormat.List });

            if (!evaluation.IsValid)
            {
                return ConfigValidationResult.Invalid(
                    [new FieldValidationError("schema", "Schema validation failed.")]);
            }

            parsedConfig = JsonSerializer.Deserialize<TunnelConfig>(utf8Json, TunnelJsonOptions.Default);
            if (parsedConfig is null || parsedConfig.Role != expectedRole)
            {
                parsedConfig = null;
                return ConfigValidationResult.Invalid(
                    [new FieldValidationError("role", $"Expected role '{expectedRole}'.")]);
            }

            return ConfigValidationResult.Valid();
        }
        catch (JsonException ex)
        {
            parsedConfig = null;
            return ConfigValidationResult.Invalid(
                [new FieldValidationError("json", ex.Message)]);
        }
    }
}

internal sealed class RecordingAuditSink : IAuditSink
{
    public bool IsHealthy { get; set; } = true;

    public bool ThrowOnWrite { get; set; }

    public Exception? ExceptionToThrow { get; set; }

    public List<AuditEvent> Events { get; } = [];

    public Task WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (ExceptionToThrow is not null)
        {
            throw ExceptionToThrow;
        }

        if (ThrowOnWrite)
        {
            throw new IOException("Simulated audit write failure.");
        }

        Events.Add(auditEvent);
        return Task.CompletedTask;
    }

    public Task<byte[]> ExportArchiveAsync(long maxBytes, CancellationToken cancellationToken) =>
        Task.FromResult(Array.Empty<byte>());
}

internal static class PersistenceTestFixture
{
    public static string CreateTempDirectory()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "SqlTunnelTests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    public static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public static GatewayConfig CreateSampleGatewayConfig(long revision = 1, bool productionProtection = false) =>
        new()
        {
            SchemaVersion = 1,
            Revision = revision,
            InstanceId = "gw-test-01",
            Management = new ManagementConfig(true, "127.0.0.1", 8787, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0 with { ProductionProtection = productionProtection },
            Listener = new ListenerConfig(
                "10.20.0.10",
                7443,
                TransportKind.TcpTls,
                ["10.30.0.0/24"],
                new CertificateRef(CertificateStoreLocation.LocalMachine, new string('B', 64)),
                new TrustConfig([new string('A', 64)], RevocationModeSetting.Online)),
            Routes =
            [
                new RouteConfig("sql-a", "SQL Server A", RouteEnvironment.Dev, "sql-a.internal.example", 1433, ["10.20.1.0/24"], true, false),
                new RouteConfig("sql-b", "SQL Server B", RouteEnvironment.Prod, "sql-b.internal.example", 1433, ["10.20.1.0/24"], false, true)
            ],
            Identities =
            [
                new IdentityConfig("workstation-01", true, [new string('C', 64)], ["sql-a", "sql-b"])
            ],
            ProbeIntervalSeconds = 60
        };

    public static ClientConfig CreateSampleClientConfig(long revision = 1) =>
        new()
        {
            SchemaVersion = 1,
            Revision = revision,
            InstanceId = "cli-test-01",
            Management = new ManagementConfig(true, "127.0.0.1", 8788, "SqlTunnelAdmins", "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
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
                    new CertificateRef(CertificateStoreLocation.CurrentUser, new string('C', 64)),
                    new TrustConfig([new string('A', 64)], RevocationModeSetting.Online))
            ],
            Mappings =
            [
                new MappingConfig("sql-a", "SQL Server A", RouteEnvironment.Dev, "cloud-vm", "sql-a", "127.0.0.1", 14331, true, "sql-a.internal.example")
            ]
        };
}
