namespace SqlTunnel.Core.Configuration.ImportExport;

using System.Text.Json;
using System.Text.Json.Nodes;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public sealed class ProfileImportExportService
{
    private static readonly HashSet<string> SecretPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "privateKey",
        "privateKeyPem",
        "pfx",
        "pfxBase64",
        "password",
        "passphrase",
        "secret",
        "clientSecret",
        "token",
        "csrfToken",
        "connectionString",
        "sqlPassword",
        "apiKey",
        "credential"
    };

    private readonly IConfigValidator _validator;
    private readonly ICertificateInventory? _certificateInventory;

    public ProfileImportExportService(
        IConfigValidator validator,
        ICertificateInventory? certificateInventory = null)
    {
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _certificateInventory = certificateInventory;
    }

    public ClientConfig SanitizeForExport(
        ClientConfig source,
        ConfigValidationContext? validationContext = null)
    {
        ArgumentNullException.ThrowIfNull(source);

        ConfigValidationContext exportValidationContext = validationContext is null
            ? new ConfigValidationContext(
                CreateAllP1SupportedCapabilities(),
                RequireLocalTrustAccepted: false)
            : validationContext with { RequireLocalTrustAccepted = false };

        ConfigValidationResult validation = _validator.Validate(source, TunnelRole.Client, exportValidationContext);
        if (!validation.IsValid)
        {
            string firstError = validation.FieldErrors.Count > 0
                ? $"{validation.FieldErrors[0].Field}: {validation.FieldErrors[0].Message}"
                : "Invalid client configuration.";
            throw new InvalidOperationException($"Cannot export invalid client configuration ({firstError}).");
        }

        return SanitizeForExportCore(source);
    }

    public string ExportProfilesJson(
        ClientConfig source,
        ConfigValidationContext? validationContext = null,
        bool indented = true)
    {
        ClientConfig sanitized = SanitizeForExport(source, validationContext);
        JsonSerializerOptions options = indented ? TunnelJsonOptions.Indented : TunnelJsonOptions.Default;
        return JsonSerializer.Serialize<TunnelConfig>(sanitized, options);
    }

    private static ClientConfig SanitizeForExportCore(ClientConfig source)
    {

        var sanitizedProfiles = source.Profiles
            .Select(static p => new ProfileConfig(
                p.Id.ToLowerInvariant(),
                p.Label,
                p.Host.ToLowerInvariant(),
                p.Port,
                p.Transport,
                p.ExpectedServerName.ToLowerInvariant(),
                new CertificateRef(p.Certificate.Store, p.Certificate.FingerprintSha256.ToUpperInvariant()),
                new TrustConfig(
                    p.Trust.TrustedRootFingerprints
                        .Select(static f => f.ToUpperInvariant())
                        .ToArray(),
                    RevocationModeSetting.Online),
                p.Transport == TransportKind.WebSocket ? p.WebSocketPath : null))
            .ToArray();

        var sanitizedMappings = source.Mappings
            .Select(static m => new MappingConfig(
                m.Id.ToLowerInvariant(),
                m.Label,
                m.Environment,
                m.ProfileId.ToLowerInvariant(),
                m.RouteId.ToLowerInvariant(),
                m.BindAddress,
                m.LocalPort,
                m.Enabled,
                m.SqlExpectedServerName?.ToLowerInvariant(),
                m.SqlServerSpn,
                null))
            .ToArray();

        return source with
        {
            InstanceId = source.InstanceId.ToLowerInvariant(),
            LocalTrustAccepted = false,
            Profiles = sanitizedProfiles,
            Mappings = sanitizedMappings
        };
    }

    public string SanitizeExportJson(ReadOnlySpan<byte> rawClientJson, bool indented = true)
    {
        if (rawClientJson.IsEmpty)
        {
            throw new ArgumentException("Configuration JSON cannot be empty.", nameof(rawClientJson));
        }

        JsonNode? rootNode = JsonNode.Parse(rawClientJson);
        if (rootNode is not JsonObject rootObj)
        {
            throw new JsonException("Configuration root must be a JSON object.");
        }

        StripSecretProperties(rootObj);
        rootObj["localTrustAccepted"] = false;

        byte[] sanitizedBytes = JsonSerializer.SerializeToUtf8Bytes(rootObj, TunnelJsonOptions.Default);
        var validationContext = new ConfigValidationContext(
            CreateAllP1SupportedCapabilities(),
            RequireLocalTrustAccepted: false);

        ConfigValidationResult result = _validator.ValidateJson(
            sanitizedBytes,
            TunnelRole.Client,
            out TunnelConfig? parsed,
            validationContext);

        if (!result.IsValid || parsed is not ClientConfig client)
        {
            string firstError = result.FieldErrors.Count > 0
                ? $"{result.FieldErrors[0].Field}: {result.FieldErrors[0].Message}"
                : "Invalid client configuration.";
            throw new InvalidOperationException($"Cannot sanitize invalid client configuration ({firstError}).");
        }

        ClientConfig normalized = SanitizeForExportCore(client);
        JsonSerializerOptions options = indented ? TunnelJsonOptions.Indented : TunnelJsonOptions.Default;
        return JsonSerializer.Serialize<TunnelConfig>(normalized, options);
    }

    /// <summary>
    /// Synchronously validates and previews a client profile JSON payload without async certificate-store lookups.
    /// Prefer <see cref="PreviewImportAsync(ReadOnlyMemory{byte}, ClientConfig?, ConfigValidationContext?, IReadOnlySet{string}?, IReadOnlySet{string}?, CancellationToken)"/>
    /// when validating against an <see cref="ICertificateInventory"/>.
    /// </summary>
    public ImportPreview PreviewImport(
        ReadOnlySpan<byte> utf8Json,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext = null,
        IReadOnlySet<string>? approvedGatewayHosts = null,
        IReadOnlySet<string>? approvedTrustedRootFingerprints = null)
    {
        ConfigValidationResult validation = _validator.ValidateJson(
            utf8Json,
            TunnelRole.Client,
            out TunnelConfig? parsed,
            validationContext);

        (ClientConfig? candidate, List<FieldValidationError> fieldErrors, List<ImportConflict> conflicts, List<string> warnings) =
            InitializePreviewState(parsed as ClientConfig, validation);

        if (candidate is null)
        {
            return CreateEmptyInvalidPreview(fieldErrors, conflicts, warnings);
        }

        return CompletePreview(
            candidate,
            currentConfig,
            validationContext,
            approvedGatewayHosts,
            approvedTrustedRootFingerprints,
            fieldErrors,
            conflicts,
            warnings);
    }

    public Task<ImportPreview> PreviewImportAsync(
        ReadOnlyMemory<byte> utf8Json,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext = null,
        IReadOnlySet<string>? approvedGatewayHosts = null,
        IReadOnlySet<string>? approvedTrustedRootFingerprints = null,
        CancellationToken cancellationToken = default)
    {
        return PreviewImportCoreAsync(
            utf8Json,
            currentConfig,
            validationContext,
            approvedGatewayHosts,
            approvedTrustedRootFingerprints,
            checkCertificates: _certificateInventory is not null,
            cancellationToken);
    }

    public Task<ImportPreview> PreviewImportAsync(
        ClientConfig candidate,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext = null,
        IReadOnlySet<string>? approvedGatewayHosts = null,
        IReadOnlySet<string>? approvedTrustedRootFingerprints = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        ConfigValidationResult validation = _validator.Validate(candidate, TunnelRole.Client, validationContext);
        return BuildPreviewFromValidatedAsync(
            candidate,
            validation,
            currentConfig,
            validationContext,
            approvedGatewayHosts,
            approvedTrustedRootFingerprints,
            checkCertificates: _certificateInventory is not null,
            cancellationToken);
    }

    private async Task<ImportPreview> PreviewImportCoreAsync(
        ReadOnlyMemory<byte> utf8Json,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext,
        IReadOnlySet<string>? approvedGatewayHosts,
        IReadOnlySet<string>? approvedTrustedRootFingerprints,
        bool checkCertificates,
        CancellationToken cancellationToken)
    {
        ConfigValidationResult validation = _validator.ValidateJson(
            utf8Json.Span,
            TunnelRole.Client,
            out TunnelConfig? parsed,
            validationContext);

        ClientConfig? candidate = parsed as ClientConfig;
        return await BuildPreviewFromValidatedAsync(
                candidate,
                validation,
                currentConfig,
                validationContext,
                approvedGatewayHosts,
                approvedTrustedRootFingerprints,
                checkCertificates,
                cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<ImportPreview> BuildPreviewFromValidatedAsync(
        ClientConfig? rawCandidate,
        ConfigValidationResult validation,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext,
        IReadOnlySet<string>? approvedGatewayHosts,
        IReadOnlySet<string>? approvedTrustedRootFingerprints,
        bool checkCertificates,
        CancellationToken cancellationToken)
    {
        (ClientConfig? candidate, List<FieldValidationError> fieldErrors, List<ImportConflict> conflicts, List<string> warnings) =
            InitializePreviewState(rawCandidate, validation);

        if (candidate is null)
        {
            return CreateEmptyInvalidPreview(fieldErrors, conflicts, warnings);
        }

        if (checkCertificates && _certificateInventory is not null)
        {
            await ValidateProfileCertificatesAsync(candidate, fieldErrors, conflicts, cancellationToken)
                .ConfigureAwait(false);
        }

        return CompletePreview(
            candidate,
            currentConfig,
            validationContext,
            approvedGatewayHosts,
            approvedTrustedRootFingerprints,
            fieldErrors,
            conflicts,
            warnings);
    }

    private static (
        ClientConfig? Candidate,
        List<FieldValidationError> FieldErrors,
        List<ImportConflict> Conflicts,
        List<string> Warnings) InitializePreviewState(
            ClientConfig? rawCandidate,
            ConfigValidationResult validation)
    {
        var fieldErrors = new List<FieldValidationError>(validation.FieldErrors);
        var conflicts = new List<ImportConflict>();
        var warnings = new List<string>();

        foreach (FieldValidationError err in validation.FieldErrors)
        {
            conflicts.Add(new ImportConflict(err.Field, "VALIDATION_ERROR", err.Message));
        }

        ClientConfig? candidate = rawCandidate is null ? null : NormalizeCandidate(rawCandidate);
        return (candidate, fieldErrors, conflicts, warnings);
    }

    private static ImportPreview CompletePreview(
        ClientConfig candidate,
        ClientConfig? currentConfig,
        ConfigValidationContext? validationContext,
        IReadOnlySet<string>? approvedGatewayHosts,
        IReadOnlySet<string>? approvedTrustedRootFingerprints,
        List<FieldValidationError> fieldErrors,
        List<ImportConflict> conflicts,
        List<string> warnings)
    {
        ValidateApprovedReferences(
            candidate,
            approvedGatewayHosts,
            approvedTrustedRootFingerprints,
            fieldErrors,
            conflicts);

        bool requireLocalTrust = validationContext?.RequireLocalTrustAccepted ?? true;
        if (!requireLocalTrust && !candidate.LocalTrustAccepted && candidate.Mappings.Any(m => m.Enabled))
        {
            warnings.Add("localTrustAccepted is false; explicit local trust acceptance is required before activating local listeners.");
        }

        var profileDiffs = ComputeProfileDiffs(currentConfig, candidate, warnings);
        var mappingDiffs = ComputeMappingDiffs(currentConfig, candidate, conflicts, warnings);

        if (currentConfig is not null && candidate.Revision != currentConfig.Revision)
        {
            warnings.Add($"Candidate revision ({candidate.Revision}) differs from current revision ({currentConfig.Revision}); commit must match current revision.");
        }

        if (currentConfig is not null)
        {
            CheckGrantBroadeningWarnings(currentConfig, candidate, warnings);
        }

        bool valid = fieldErrors.Count == 0;
        var sortedAddedProfiles = profileDiffs.Where(p => p.ChangeKind == ProfileChangeKind.Added).Select(p => p.ProfileId).ToArray();
        var sortedUpdatedProfiles = profileDiffs.Where(p => p.ChangeKind == ProfileChangeKind.Updated).Select(p => p.ProfileId).ToArray();
        var sortedUnchangedProfiles = profileDiffs.Where(p => p.ChangeKind == ProfileChangeKind.Unchanged).Select(p => p.ProfileId).ToArray();
        var sortedAddedMappings = mappingDiffs.Where(m => m.ChangeKind == ProfileChangeKind.Added).Select(m => m.MappingId).ToArray();
        var sortedUpdatedMappings = mappingDiffs.Where(m => m.ChangeKind == ProfileChangeKind.Updated).Select(m => m.MappingId).ToArray();
        var sortedUnchangedMappings = mappingDiffs.Where(m => m.ChangeKind == ProfileChangeKind.Unchanged).Select(m => m.MappingId).ToArray();

        return new ImportPreview(
            Valid: valid,
            FieldErrors: DeduplicateErrors(fieldErrors),
            Candidate: valid ? candidate : null,
            Profiles: profileDiffs,
            Mappings: mappingDiffs,
            AddedProfileIds: sortedAddedProfiles,
            UpdatedProfileIds: sortedUpdatedProfiles,
            UnchangedProfileIds: sortedUnchangedProfiles,
            AddedMappingIds: sortedAddedMappings,
            UpdatedMappingIds: sortedUpdatedMappings,
            UnchangedMappingIds: sortedUnchangedMappings,
            Conflicts: conflicts,
            Warnings: warnings.Distinct(StringComparer.Ordinal).OrderBy(static w => w, StringComparer.Ordinal).ToArray());
    }

    private async Task ValidateProfileCertificatesAsync(
        ClientConfig candidate,
        List<FieldValidationError> fieldErrors,
        List<ImportConflict> conflicts,
        CancellationToken cancellationToken)
    {
        for (int i = 0; i < candidate.Profiles.Count; i++)
        {
            ProfileConfig profile = candidate.Profiles[i];
            string fp = profile.Certificate.FingerprintSha256.ToUpperInvariant();
            string ptr = $"/profiles/{i}/certificate/fingerprintSha256";

            CertificateMetadata? cert = await _certificateInventory!
                .FindByFingerprintAsync(profile.Certificate.Store, fp, cancellationToken)
                .ConfigureAwait(false);

            if (cert is null)
            {
                string msg = $"Certificate '{fp}' for profile '{profile.Id}' was not found in store '{profile.Certificate.Store}'.";
                fieldErrors.Add(new FieldValidationError(ptr, msg));
                conflicts.Add(new ImportConflict(ptr, "UNKNOWN_CERTIFICATE", msg));
                continue;
            }

            if (!cert.Eligible || !cert.HasAccessibleKey)
            {
                string msg = $"Certificate '{fp}' for profile '{profile.Id}' is ineligible or lacks an accessible private key.";
                fieldErrors.Add(new FieldValidationError(ptr, msg));
                conflicts.Add(new ImportConflict(ptr, "INELIGIBLE_CERTIFICATE", msg));
            }
        }
    }

    private static void ValidateApprovedReferences(
        ClientConfig candidate,
        IReadOnlySet<string>? approvedGatewayHosts,
        IReadOnlySet<string>? approvedTrustedRootFingerprints,
        List<FieldValidationError> fieldErrors,
        List<ImportConflict> conflicts)
    {
        HashSet<string>? normalizedHosts = approvedGatewayHosts is null
            ? null
            : approvedGatewayHosts.Select(static h => h.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);

        HashSet<string>? normalizedRoots = approvedTrustedRootFingerprints is null
            ? null
            : approvedTrustedRootFingerprints.Select(static f => f.ToUpperInvariant()).ToHashSet(StringComparer.Ordinal);

        for (int i = 0; i < candidate.Profiles.Count; i++)
        {
            ProfileConfig profile = candidate.Profiles[i];

            if (normalizedHosts is not null && !normalizedHosts.Contains(profile.Host.ToLowerInvariant()))
            {
                string ptr = $"/profiles/{i}/host";
                string msg = $"Gateway host '{profile.Host}' in profile '{profile.Id}' is not in the approved gateway inventory.";
                fieldErrors.Add(new FieldValidationError(ptr, msg));
                conflicts.Add(new ImportConflict(ptr, "UNKNOWN_GATEWAY", msg));
            }

            if (normalizedRoots is not null)
            {
                for (int r = 0; r < profile.Trust.TrustedRootFingerprints.Count; r++)
                {
                    string root = profile.Trust.TrustedRootFingerprints[r].ToUpperInvariant();
                    if (!normalizedRoots.Contains(root))
                    {
                        string ptr = $"/profiles/{i}/trust/trustedRootFingerprints/{r}";
                        string msg = $"Trusted root fingerprint '{root}' in profile '{profile.Id}' is not in the approved root inventory.";
                        fieldErrors.Add(new FieldValidationError(ptr, msg));
                        conflicts.Add(new ImportConflict(ptr, "UNTRUSTED_ROOT", msg));
                    }
                }
            }
        }
    }

    private static List<ProfileDiffEntry> ComputeProfileDiffs(
        ClientConfig? currentConfig,
        ClientConfig candidate,
        List<string> warnings)
    {
        Dictionary<string, ProfileConfig> currentById = currentConfig is null
            ? new Dictionary<string, ProfileConfig>(StringComparer.Ordinal)
            : currentConfig.Profiles.ToDictionary(static p => p.Id, StringComparer.Ordinal);

        var incomingById = new HashSet<string>(StringComparer.Ordinal);
        var diffs = new List<ProfileDiffEntry>(candidate.Profiles.Count);

        foreach (ProfileConfig incoming in candidate.Profiles.OrderBy(static p => p.Id, StringComparer.Ordinal))
        {
            incomingById.Add(incoming.Id);

            if (!currentById.TryGetValue(incoming.Id, out ProfileConfig? current))
            {
                diffs.Add(new ProfileDiffEntry(incoming.Id, ProfileChangeKind.Added, null, incoming, []));
                continue;
            }

            List<string> changed = GetProfileChangedFields(NormalizeProfile(current), incoming);
            ProfileChangeKind kind = changed.Count == 0 ? ProfileChangeKind.Unchanged : ProfileChangeKind.Updated;
            diffs.Add(new ProfileDiffEntry(incoming.Id, kind, current, incoming, changed));
        }

        foreach (string existingId in currentById.Keys.OrderBy(static id => id, StringComparer.Ordinal))
        {
            if (!incomingById.Contains(existingId))
            {
                warnings.Add($"Existing profile '{existingId}' is omitted from imported candidate and will be removed on commit.");
            }
        }

        return diffs;
    }

    private static List<MappingDiffEntry> ComputeMappingDiffs(
        ClientConfig? currentConfig,
        ClientConfig candidate,
        List<ImportConflict> conflicts,
        List<string> warnings)
    {
        Dictionary<string, MappingConfig> currentById = currentConfig is null
            ? new Dictionary<string, MappingConfig>(StringComparer.Ordinal)
            : currentConfig.Mappings.ToDictionary(static m => m.Id, StringComparer.Ordinal);

        Dictionary<(string BindAddress, int Port), string> currentEndpointOwner = currentConfig is null
            ? new Dictionary<(string, int), string>()
            : currentConfig.Mappings
                .GroupBy(static m => (m.BindAddress, m.LocalPort))
                .ToDictionary(static g => g.Key, static g => g.First().Id);

        var incomingById = new HashSet<string>(StringComparer.Ordinal);
        var diffs = new List<MappingDiffEntry>(candidate.Mappings.Count);

        foreach (MappingConfig incoming in candidate.Mappings.OrderBy(static m => m.Id, StringComparer.Ordinal))
        {
            incomingById.Add(incoming.Id);

            if (currentEndpointOwner.TryGetValue((incoming.BindAddress, incoming.LocalPort), out string? existingOwnerId) &&
                !string.Equals(existingOwnerId, incoming.Id, StringComparison.Ordinal))
            {
                string msg = $"Incoming mapping '{incoming.Id}' reuses local endpoint '{incoming.BindAddress}:{incoming.LocalPort}' currently assigned to '{existingOwnerId}'.";
                conflicts.Add(new ImportConflict($"/mappings/{incoming.Id}/localPort", "ENDPOINT_REASSIGNMENT", msg));
                warnings.Add(msg);
            }

            if (!currentById.TryGetValue(incoming.Id, out MappingConfig? current))
            {
                diffs.Add(new MappingDiffEntry(incoming.Id, ProfileChangeKind.Added, null, incoming, []));
                continue;
            }

            List<string> changed = GetMappingChangedFields(NormalizeMapping(current), incoming);
            ProfileChangeKind kind = changed.Count == 0 ? ProfileChangeKind.Unchanged : ProfileChangeKind.Updated;
            diffs.Add(new MappingDiffEntry(incoming.Id, kind, current, incoming, changed));
        }

        foreach (string existingId in currentById.Keys.OrderBy(static id => id, StringComparer.Ordinal))
        {
            if (!incomingById.Contains(existingId))
            {
                warnings.Add($"Existing mapping '{existingId}' is omitted from imported candidate and will be removed on commit.");
            }
        }

        return diffs;
    }

    private static void CheckGrantBroadeningWarnings(
        ClientConfig currentConfig,
        ClientConfig candidate,
        List<string> warnings)
    {
        if (!currentConfig.LocalTrustAccepted && candidate.LocalTrustAccepted)
        {
            warnings.Add("Imported candidate sets localTrustAccepted=true; confirm local workstation trust policy before committing.");
        }

        if (candidate.Features != currentConfig.Features)
        {
            warnings.Add("Imported candidate modifies enabled feature flags compared to current configuration.");
        }
    }

    private static List<string> GetProfileChangedFields(ProfileConfig current, ProfileConfig incoming)
    {
        var changed = new List<string>();
        AddIfChanged(changed, "label", !string.Equals(current.Label, incoming.Label, StringComparison.Ordinal));
        AddIfChanged(changed, "host", !string.Equals(current.Host, incoming.Host, StringComparison.Ordinal));
        AddIfChanged(changed, "port", current.Port != incoming.Port);
        AddIfChanged(changed, "transport", current.Transport != incoming.Transport);
        AddIfChanged(changed, "expectedServerName", !string.Equals(current.ExpectedServerName, incoming.ExpectedServerName, StringComparison.Ordinal));
        AddIfChanged(changed, "certificate", current.Certificate != incoming.Certificate);
        AddIfChanged(changed, "trust", !TrustEquals(current.Trust, incoming.Trust));
        AddIfChanged(changed, "webSocketPath", !string.Equals(current.WebSocketPath, incoming.WebSocketPath, StringComparison.Ordinal));
        return changed;
    }

    private static List<string> GetMappingChangedFields(MappingConfig current, MappingConfig incoming)
    {
        var changed = new List<string>();
        AddIfChanged(changed, "label", !string.Equals(current.Label, incoming.Label, StringComparison.Ordinal));
        AddIfChanged(changed, "environment", current.Environment != incoming.Environment);
        AddIfChanged(changed, "profileId", !string.Equals(current.ProfileId, incoming.ProfileId, StringComparison.Ordinal));
        AddIfChanged(changed, "routeId", !string.Equals(current.RouteId, incoming.RouteId, StringComparison.Ordinal));
        AddIfChanged(changed, "bindAddress", !string.Equals(current.BindAddress, incoming.BindAddress, StringComparison.Ordinal));
        AddIfChanged(changed, "localPort", current.LocalPort != incoming.LocalPort);
        AddIfChanged(changed, "enabled", current.Enabled != incoming.Enabled);
        AddIfChanged(changed, "sqlExpectedServerName", !string.Equals(current.SqlExpectedServerName, incoming.SqlExpectedServerName, StringComparison.Ordinal));
        AddIfChanged(changed, "sqlServerSpn", !string.Equals(current.SqlServerSpn, incoming.SqlServerSpn, StringComparison.Ordinal));
        AddIfChanged(changed, "secondaryProfileId", !string.Equals(current.SecondaryProfileId, incoming.SecondaryProfileId, StringComparison.Ordinal));
        return changed;
    }

    private static void AddIfChanged(List<string> changed, string fieldName, bool isChanged)
    {
        if (isChanged)
        {
            changed.Add(fieldName);
        }
    }

    private static bool TrustEquals(TrustConfig a, TrustConfig b)
    {
        if (a.RevocationMode != b.RevocationMode)
        {
            return false;
        }

        string[] rootsA = a.TrustedRootFingerprints.OrderBy(static x => x, StringComparer.Ordinal).ToArray();
        string[] rootsB = b.TrustedRootFingerprints.OrderBy(static x => x, StringComparer.Ordinal).ToArray();
        return rootsA.SequenceEqual(rootsB, StringComparer.Ordinal);
    }

    private static ClientConfig NormalizeCandidate(ClientConfig source) =>
        source with
        {
            InstanceId = source.InstanceId.ToLowerInvariant(),
            Profiles = source.Profiles.Select(NormalizeProfile).ToArray(),
            Mappings = source.Mappings.Select(NormalizeMapping).ToArray()
        };

    private static ProfileConfig NormalizeProfile(ProfileConfig p) =>
        p with
        {
            Id = p.Id.ToLowerInvariant(),
            Host = p.Host.ToLowerInvariant(),
            ExpectedServerName = p.ExpectedServerName.ToLowerInvariant(),
            Certificate = new CertificateRef(p.Certificate.Store, p.Certificate.FingerprintSha256.ToUpperInvariant()),
            Trust = new TrustConfig(
                p.Trust.TrustedRootFingerprints.Select(static f => f.ToUpperInvariant()).ToArray(),
                p.Trust.RevocationMode)
        };

    private static MappingConfig NormalizeMapping(MappingConfig m) =>
        m with
        {
            Id = m.Id.ToLowerInvariant(),
            ProfileId = m.ProfileId.ToLowerInvariant(),
            RouteId = m.RouteId.ToLowerInvariant(),
            SqlExpectedServerName = m.SqlExpectedServerName?.ToLowerInvariant()
        };

    private static void StripSecretProperties(JsonNode node)
    {
        if (node is JsonObject obj)
        {
            var keysToRemove = obj
                .Where(kvp => SecretPropertyNames.Contains(kvp.Key))
                .Select(kvp => kvp.Key)
                .ToArray();

            foreach (string key in keysToRemove)
            {
                obj.Remove(key);
            }

            foreach (KeyValuePair<string, JsonNode?> kvp in obj)
            {
                if (kvp.Value is not null)
                {
                    StripSecretProperties(kvp.Value);
                }
            }
        }
        else if (node is JsonArray arr)
        {
            foreach (JsonNode? item in arr)
            {
                if (item is not null)
                {
                    StripSecretProperties(item);
                }
            }
        }
    }

    private static ImportPreview CreateEmptyInvalidPreview(
        List<FieldValidationError> fieldErrors,
        List<ImportConflict> conflicts,
        List<string> warnings) =>
        new(
            Valid: false,
            FieldErrors: DeduplicateErrors(fieldErrors),
            Candidate: null,
            Profiles: [],
            Mappings: [],
            AddedProfileIds: [],
            UpdatedProfileIds: [],
            UnchangedProfileIds: [],
            AddedMappingIds: [],
            UpdatedMappingIds: [],
            UnchangedMappingIds: [],
            Conflicts: conflicts,
            Warnings: warnings);

    private static List<FieldValidationError> DeduplicateErrors(List<FieldValidationError> errors)
    {
        var seen = new HashSet<(string Field, string Message)>();
        var list = new List<FieldValidationError>(errors.Count);
        foreach (FieldValidationError err in errors)
        {
            if (seen.Add((err.Field, err.Message)))
            {
                list.Add(err);
            }
        }

        return list;
    }

    private static FeaturesConfig CreateAllP1SupportedCapabilities() =>
        new(
            MultipleGateways: true,
            WebSocket: true,
            NetworkChangeMonitoring: true,
            Ipv6: true,
            Drain: true,
            RouteQuota: true,
            ProductionProtection: true,
            CertificateAlerts: true,
            ProfileImportExport: true,
            CircuitBreaker: true,
            PeriodicProbes: true,
            ConnectionStrings: true,
            MarsQualified: true,
            Tray: true,
            SupportBundle: true,
            OfflineUpgrade: true,
            AuditExport: true,
            SecondaryGateway: false);
}
