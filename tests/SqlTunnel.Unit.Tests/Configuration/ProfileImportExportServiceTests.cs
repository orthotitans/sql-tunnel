namespace SqlTunnel.Unit.Tests.Configuration;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.ImportExport;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using Xunit;

public sealed class ProfileImportExportServiceTests
{
    private readonly ConfigValidator _validator = new();

    [Fact]
    public void ExportProfilesJson_SanitizesLocalTrustAndNormalizesFields()
    {
        ClientConfig current = LoadClientExample();
        ClientConfig withLowercaseFp = current with
        {
            Profiles =
            [
                current.Profiles[0] with
                {
                    Certificate = new CertificateRef(
                        CertificateStoreLocation.LocalMachine,
                        current.Profiles[0].Certificate.FingerprintSha256.ToLowerInvariant())
                }
            ]
        };

        var service = new ProfileImportExportService(_validator);
        string exportedJson = service.ExportProfilesJson(withLowercaseFp);

        using JsonDocument doc = JsonDocument.Parse(exportedJson);
        Assert.False(doc.RootElement.GetProperty("localTrustAccepted").GetBoolean());
        string exportedFp = doc.RootElement
            .GetProperty("profiles")[0]
            .GetProperty("certificate")
            .GetProperty("fingerprintSha256")
            .GetString()!;
        Assert.Equal(exportedFp.ToUpperInvariant(), exportedFp);

        ConfigValidationResult validateExported = _validator.ValidateJson(
            Encoding.UTF8.GetBytes(exportedJson),
            TunnelRole.Client,
            out TunnelConfig? parsed,
            new ConfigValidationContext(FeaturesConfig.DefaultP0, RequireLocalTrustAccepted: false));

        Assert.True(validateExported.IsValid);
        Assert.IsType<ClientConfig>(parsed);
    }

    [Fact]
    public void SanitizeExportJson_StripsSecretsAndForcesLocalTrustFalse()
    {
        string raw = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "client.example.json"));
        JsonObject root = JsonNode.Parse(raw)!.AsObject();
        root["password"] = "SuperSecret123!";
        root["connectionString"] = "Server=x;Password=abc;";
        root["profiles"]![0]!.AsObject()["privateKey"] = "-----BEGIN PRIVATE KEY-----";
        root["profiles"]![0]!.AsObject()["pfx"] = "MII...";

        var service = new ProfileImportExportService(_validator);
        string sanitizedJson = service.SanitizeExportJson(Encoding.UTF8.GetBytes(root.ToJsonString()));

        Assert.DoesNotContain("SuperSecret123", sanitizedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", sanitizedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("Server=x;Password=abc", sanitizedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("\"pfx\"", sanitizedJson, StringComparison.Ordinal);

        using JsonDocument doc = JsonDocument.Parse(sanitizedJson);
        Assert.False(doc.RootElement.TryGetProperty("password", out _));
        Assert.False(doc.RootElement.TryGetProperty("connectionString", out _));
        Assert.False(doc.RootElement.GetProperty("localTrustAccepted").GetBoolean());
    }

    [Fact]
    public async Task PreviewImportAsync_ComputesDeterministicAddedUpdatedUnchangedAndWarnings()
    {
        ClientConfig current = LoadClientExample();

        ProfileConfig unchangedProfile = current.Profiles[0];
        ProfileConfig addedProfile = unchangedProfile with
        {
            Id = "azure-dr",
            Label = "Azure DR",
            Host = "dr.internal.example",
            ExpectedServerName = "dr.internal.example"
        };

        MappingConfig updatedMapping = current.Mappings[0] with { Label = "SQL Server A (Renamed)" };
        MappingConfig addedMapping = new(
            "sql-c",
            "SQL Server C",
            RouteEnvironment.Staging,
            "azure-dr",
            "sql-c",
            "127.0.0.1",
            14333,
            true);

        ClientConfig incoming = current with
        {
            Revision = current.Revision + 1,
            Features = new FeaturesConfig(MultipleGateways: true, ProfileImportExport: true),
            Profiles = [addedProfile, unchangedProfile],
            Mappings = [addedMapping, updatedMapping]
        };

        var service = new ProfileImportExportService(_validator);
        ImportPreview preview = await service.PreviewImportAsync(incoming, current);

        Assert.True(preview.Valid);
        Assert.Empty(preview.FieldErrors);
        Assert.NotNull(preview.Candidate);

        Assert.Equal(["azure-dr"], preview.AddedProfileIds);
        Assert.Empty(preview.UpdatedProfileIds);
        Assert.Equal(["cloud-vm"], preview.UnchangedProfileIds);

        Assert.Equal(["sql-c"], preview.AddedMappingIds);
        Assert.Equal(["sql-a"], preview.UpdatedMappingIds);
        Assert.Empty(preview.UnchangedMappingIds);

        MappingDiffEntry sqlADiff = Assert.Single(preview.Mappings, m => m.MappingId == "sql-a");
        Assert.Equal(["label"], sqlADiff.ChangedFields);

        Assert.Contains(preview.Warnings, w => w.Contains("sql-b", StringComparison.Ordinal));
        Assert.Contains(preview.Warnings, w => w.Contains("revision", StringComparison.OrdinalIgnoreCase));

        ImportPreviewResult contractResult = preview.ToContractResult();
        Assert.True(contractResult.Valid);
        Assert.NotNull(contractResult.Candidate);
    }

    [Fact]
    public async Task PreviewImportAsync_UnknownCertificateReference_FailsPreviewWithoutChanges()
    {
        ClientConfig incoming = LoadClientExample();
        var inventory = new StubCertificateInventory([]);
        var service = new ProfileImportExportService(_validator, inventory);

        ImportPreview preview = await service.PreviewImportAsync(incoming, currentConfig: null);

        Assert.False(preview.Valid);
        Assert.Null(preview.Candidate);
        Assert.Contains(preview.FieldErrors, e => e.Field == "/profiles/0/certificate/fingerprintSha256");
        Assert.Contains(preview.Conflicts, c => c.Code == "UNKNOWN_CERTIFICATE");
    }

    [Fact]
    public async Task PreviewImportAsync_IneligibleCertificate_FailsPreview()
    {
        ClientConfig incoming = LoadClientExample();
        string fp = incoming.Profiles[0].Certificate.FingerprintSha256;
        var cert = new CertificateMetadata(
            fp,
            CertificateStoreLocation.LocalMachine,
            "CN=workstation-01",
            DateTimeOffset.UtcNow.AddDays(-10),
            DateTimeOffset.UtcNow.AddDays(90),
            HasAccessibleKey: false,
            Eligible: false);

        var inventory = new StubCertificateInventory([cert]);
        var service = new ProfileImportExportService(_validator, inventory);

        ImportPreview preview = await service.PreviewImportAsync(incoming, currentConfig: null);

        Assert.False(preview.Valid);
        Assert.Null(preview.Candidate);
        Assert.Contains(preview.Conflicts, c => c.Code == "INELIGIBLE_CERTIFICATE");
    }

    [Fact]
    public async Task PreviewImportAsync_UnknownGatewayOrUntrustedRoot_FailsPreview()
    {
        ClientConfig incoming = LoadClientExample();
        string fp = incoming.Profiles[0].Certificate.FingerprintSha256;
        var cert = new CertificateMetadata(
            fp,
            CertificateStoreLocation.LocalMachine,
            "CN=workstation-01",
            DateTimeOffset.UtcNow.AddDays(-10),
            DateTimeOffset.UtcNow.AddDays(90),
            HasAccessibleKey: true,
            Eligible: true);

        var service = new ProfileImportExportService(_validator, new StubCertificateInventory([cert]));

        ImportPreview preview = await service.PreviewImportAsync(
            incoming,
            currentConfig: null,
            approvedGatewayHosts: new HashSet<string>(["other-gateway.internal.example"]),
            approvedTrustedRootFingerprints: new HashSet<string>(["DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"]));

        Assert.False(preview.Valid);
        Assert.Null(preview.Candidate);
        Assert.Contains(preview.Conflicts, c => c.Code == "UNKNOWN_GATEWAY");
        Assert.Contains(preview.Conflicts, c => c.Code == "UNTRUSTED_ROOT");
    }

    [Fact]
    public void PreviewImport_DetectsEndpointReassignmentConflict()
    {
        ClientConfig current = LoadClientExample();
        MappingConfig hijackedPort = new(
            "sql-new",
            "SQL New",
            RouteEnvironment.Dev,
            "cloud-vm",
            "sql-new",
            "127.0.0.1",
            14331,
            true);

        ClientConfig incoming = current with { Mappings = [hijackedPort] };

        var service = new ProfileImportExportService(_validator);
        ImportPreview preview = service.PreviewImport(
            JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(incoming, TunnelJsonOptions.Default),
            current);

        Assert.True(preview.Valid);
        Assert.Contains(preview.Conflicts, c => c.Code == "ENDPOINT_REASSIGNMENT");
        Assert.Contains(preview.Warnings, w => w.Contains("sql-a", StringComparison.Ordinal));
    }

    [Fact]
    public void PreviewImport_SynchronousWithoutCertInventory_HandlesValidAndInvalidPayloads()
    {
        ClientConfig current = LoadClientExample();
        ClientConfig incoming = current with
        {
            LocalTrustAccepted = false,
            Mappings = [current.Mappings[0] with { Label = "Updated Sync Label" }]
        };

        var service = new ProfileImportExportService(_validator);
        ImportPreview validPreview = service.PreviewImport(
            JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(incoming, TunnelJsonOptions.Default),
            current,
            new ConfigValidationContext(FeaturesConfig.DefaultP0 with { ProfileImportExport = true }, RequireLocalTrustAccepted: false));

        Assert.True(validPreview.Valid);
        Assert.Equal(["sql-a"], validPreview.UpdatedMappingIds);
        Assert.Contains(validPreview.Warnings, w => w.Contains("localTrustAccepted is false", StringComparison.Ordinal));

        ImportPreview invalidPreview = service.PreviewImport("{\"role\":\"client\""u8, current);
        Assert.False(invalidPreview.Valid);
        Assert.Null(invalidPreview.Candidate);
        Assert.NotEmpty(invalidPreview.FieldErrors);
        Assert.Contains(invalidPreview.Conflicts, c => c.Code == "VALIDATION_ERROR");
    }

    private static ClientConfig LoadClientExample()
    {
        string json = File.ReadAllText(Path.Combine(FindRepoRoot(), "config", "client.example.json"));
        return Assert.IsType<ClientConfig>(JsonSerializer.Deserialize<TunnelConfig>(json, TunnelJsonOptions.Default));
    }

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

        throw new DirectoryNotFoundException("Could not locate SqlTunnel.sln.");
    }

    private sealed class StubCertificateInventory(IReadOnlyList<CertificateMetadata> certs) : ICertificateInventory
    {
        public Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(
            bool includeEligibleLocal,
            int limit = 50,
            string? cursor = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<CertificateMetadata>(certs, null));

        public Task<CertificateMetadata?> FindByFingerprintAsync(
            CertificateStoreLocation store,
            string fingerprintSha256,
            CancellationToken cancellationToken = default)
        {
            CertificateMetadata? found = certs.FirstOrDefault(c =>
                c.Store == store &&
                string.Equals(c.FingerprintSha256, fingerprintSha256, StringComparison.OrdinalIgnoreCase));
            return Task.FromResult(found);
        }
    }
}
