namespace SqlTunnel.Unit.Tests;

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Schemas;
using SqlTunnel.Management.Contracts;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class ContractValidationTests
{
    private static string RepoRoot => FindRepoRoot();

    [Fact]
    public void EmbeddedSchemas_MatchContractFilesExactly()
    {
        string contractClient = File.ReadAllText(Path.Combine(RepoRoot, "contracts", "client.schema.json"));
        string contractGateway = File.ReadAllText(Path.Combine(RepoRoot, "contracts", "gateway.schema.json"));

        Assert.Equal(NormalizeLineEndings(contractClient), NormalizeLineEndings(EmbeddedSchemas.ReadClientSchemaJson()));
        Assert.Equal(NormalizeLineEndings(contractGateway), NormalizeLineEndings(EmbeddedSchemas.ReadGatewaySchemaJson()));
    }

    [Fact]
    public void ClientExampleConfig_ValidatesAgainstClientSchema_AndRoundTrips()
    {
        string schemaJson = EmbeddedSchemas.ReadClientSchemaJson();
        string exampleJson = File.ReadAllText(Path.Combine(RepoRoot, "config", "client.example.json"));

        JsonSchema schema = JsonSchema.FromText(schemaJson);
        using JsonDocument doc = JsonDocument.Parse(exampleJson);

        EvaluationResults results = schema.Evaluate(doc.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
        Assert.True(results.IsValid);

        TunnelConfig? parsed = JsonSerializer.Deserialize<TunnelConfig>(exampleJson, TunnelJsonOptions.Default);
        ClientConfig client = Assert.IsType<ClientConfig>(parsed);
        Assert.Equal(TunnelRole.Client, client.Role);
        Assert.True(client.LocalTrustAccepted);
        Assert.Single(client.Profiles);
        Assert.Equal(2, client.Mappings.Count);

        string reserialized = JsonSerializer.Serialize<TunnelConfig>(client, TunnelJsonOptions.Default);
        using JsonDocument roundTripDoc = JsonDocument.Parse(reserialized);
        EvaluationResults roundTripResults = schema.Evaluate(roundTripDoc.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
        Assert.True(roundTripResults.IsValid);
    }

    [Fact]
    public void GatewayExampleConfig_ValidatesAgainstGatewaySchema_AndRoundTrips()
    {
        string schemaJson = EmbeddedSchemas.ReadGatewaySchemaJson();
        string exampleJson = File.ReadAllText(Path.Combine(RepoRoot, "config", "gateway.example.json"));

        JsonSchema schema = JsonSchema.FromText(schemaJson);
        using JsonDocument doc = JsonDocument.Parse(exampleJson);

        EvaluationResults results = schema.Evaluate(doc.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
        Assert.True(results.IsValid);

        TunnelConfig? parsed = JsonSerializer.Deserialize<TunnelConfig>(exampleJson, TunnelJsonOptions.Default);
        GatewayConfig gateway = Assert.IsType<GatewayConfig>(parsed);
        Assert.Equal(TunnelRole.Gateway, gateway.Role);
        Assert.Equal(2, gateway.Routes.Count);
        Assert.Single(gateway.Identities);

        string reserialized = JsonSerializer.Serialize<TunnelConfig>(gateway, TunnelJsonOptions.Default);
        using JsonDocument roundTripDoc = JsonDocument.Parse(reserialized);
        EvaluationResults roundTripResults = schema.Evaluate(roundTripDoc.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
        Assert.True(roundTripResults.IsValid);
    }

    [Fact]
    public void UnknownConfigProperty_IsRejected()
    {
        string exampleJson = File.ReadAllText(Path.Combine(RepoRoot, "config", "client.example.json"));
        JsonObject obj = JsonNode.Parse(exampleJson)!.AsObject();
        obj["unexpectedField"] = "bad";

        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<TunnelConfig>(obj.ToJsonString(), TunnelJsonOptions.Default));
    }

    [Fact]
    public void OpenApiSpec_HasExpectedOperationsAndErrorCodes()
    {
        string openApiJson = File.ReadAllText(Path.Combine(RepoRoot, "contracts", "openapi.json"));
        using JsonDocument doc = JsonDocument.Parse(openApiJson);

        Assert.Equal("3.1.0", doc.RootElement.GetProperty("openapi").GetString());

        JsonElement errorCodeEnum = doc.RootElement
            .GetProperty("components")
            .GetProperty("schemas")
            .GetProperty("ErrorCode")
            .GetProperty("enum");

        var openApiCodes = errorCodeEnum.EnumerateArray().Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(27, openApiCodes.Count);

        foreach (ErrorDescriptor descriptor in ErrorCatalog.All)
        {
            Assert.Contains(descriptor.CodeString, openApiCodes);
            Assert.True(ErrorCatalog.TryParse(descriptor.CodeString, out ErrorCode parsed));
            Assert.Equal(descriptor.Code, parsed);
        }

        Assert.Equal(openApiCodes.Count, ErrorCatalog.All.Count);

        var operationIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty pathProp in doc.RootElement.GetProperty("paths").EnumerateObject())
        {
            foreach (JsonProperty methodProp in pathProp.Value.EnumerateObject())
            {
                if (methodProp.Value.TryGetProperty("operationId", out JsonElement opId))
                {
                    operationIds.Add(opId.GetString()!);
                }
            }
        }

        string[] expectedOps =
        [
            OperationIds.GetStatus,
            OperationIds.GetCsrf,
            OperationIds.GetConfigSummary,
            OperationIds.GetConfig,
            OperationIds.PutConfig,
            OperationIds.ValidateConfig,
            OperationIds.ListRoutes,
            OperationIds.TestRoute,
            OperationIds.DrainRoute,
            OperationIds.ListSessions,
            OperationIds.TerminateSession,
            OperationIds.ListCertificates,
            OperationIds.ListLogs,
            OperationIds.PreviewImport,
            OperationIds.ExportProfiles,
            OperationIds.ExportSupport,
            OperationIds.ExportAudit
        ];

        Assert.Equal(17, operationIds.Count);
        foreach (string op in expectedOps)
        {
            Assert.Contains(op, operationIds);
        }
    }

    [Fact]
    public void Stg1GoldenVectors_MatchProtocolConstants()
    {
        byte[] sample = Stg1GoldenVectors.SampleRequestBytes;
        Assert.Equal(4 + 2 + Stg1GoldenVectors.SampleRouteId.Length + 16, sample.Length);
        Assert.True(sample.AsSpan(0, 4).SequenceEqual(Stg1Constants.MagicBytes));

        Assert.True(Stg1Constants.IsAck(Stg1GoldenVectors.AckResponseBytes[0], Stg1GoldenVectors.AckResponseBytes[1]));
        foreach ((byte status, byte reason, ErrorCode expected) in Stg1GoldenVectors.ErrorResponseVectors)
        {
            Assert.False(Stg1Constants.IsAck(status, reason));
            Assert.Equal(expected, Stg1Constants.MapResponseToErrorCode(status, reason));
        }

        Assert.Matches(Stg1Constants.RouteIdRegex(), Stg1GoldenVectors.SampleRouteId);
        Assert.DoesNotMatch(Stg1Constants.RouteIdRegex(), "SQL-A");
    }

    [Fact]
    public void FakePkiFixture_BuildsValidAndNegativeCertificates()
    {
        using var pki = new FakePkiFixture();

        using X509Chain validChain = pki.CreateCustomTrustChain();
        Assert.True(validChain.Build(pki.GatewayServerCert));
        Assert.True(validChain.Build(pki.ClientAuthCert));

        using X509Chain expiredChain = pki.CreateCustomTrustChain();
        Assert.False(expiredChain.Build(pki.ExpiredClientCert));

        using X509Chain untrustedChain = pki.CreateCustomTrustChain();
        Assert.False(untrustedChain.Build(pki.UntrustedClientCert));

        Assert.True(pki.IsRevokedInTestCrl(pki.RevokedClientCert));
        Assert.False(pki.IsRevokedInTestCrl(pki.ClientAuthCert));
        Assert.NotEmpty(pki.CrlDer);
    }

    [Fact]
    public void TunnelProblem_SerializesWithRfc9457Fields()
    {
        Guid cid = Guid.NewGuid();
        TunnelProblem problem = ErrorCatalog.ToProblem(ErrorCode.RevisionMismatch, cid, "stale rev");
        string json = JsonSerializer.Serialize(problem, TunnelJsonOptions.Default);

        using JsonDocument doc = JsonDocument.Parse(json);
        Assert.Equal("urn:sqltunnel:error:REVISION_MISMATCH", doc.RootElement.GetProperty("type").GetString());
        Assert.Equal(412, doc.RootElement.GetProperty("status").GetInt32());
        Assert.Equal("REVISION_MISMATCH", doc.RootElement.GetProperty("code").GetString());
        Assert.Equal(cid.ToString(), doc.RootElement.GetProperty("correlationId").GetString());
    }

    private static string NormalizeLineEndings(string value) =>
        value.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SqlTunnel.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate SqlTunnel.sln from test base directory.");
    }
}
