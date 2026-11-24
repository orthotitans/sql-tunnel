namespace SqlTunnel.Core.Configuration.Validation;

using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Json.Schema;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Core.Schemas;

public sealed partial class ConfigValidator : IConfigValidator
{
    private const long MaxSafeInteger = 9_007_199_254_740_991L;
    private const int MaxFieldLength = 256;
    private const int MaxMessageLength = 512;

    private static readonly Lazy<JsonSchema> ClientSchema = new(
        () => JsonSchema.FromText(
            EmbeddedSchemas.ReadClientSchemaJson(),
            new BuildOptions { SchemaRegistry = new SchemaRegistry() }),
        LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly Lazy<JsonSchema> GatewaySchema = new(
        () => JsonSchema.FromText(
            EmbeddedSchemas.ReadGatewaySchemaJson(),
            new BuildOptions { SchemaRegistry = new SchemaRegistry() }),
        LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly HashSet<string> KnownP2FeatureFlags = new(StringComparer.Ordinal)
    {
        "secondaryGateway",
        "rdpVirtualChannel",
        "secondaryGatewayFailover",
        "agListenerRedirection"
    };

    private readonly ConfigValidationOptions _options;

    public ConfigValidator()
        : this(options: null)
    {
    }

    public ConfigValidator(ConfigValidationOptions? options)
    {
        _options = options ?? new ConfigValidationOptions();
    }

    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex LowercaseIdRegex();

    [GeneratedRegex(@"^[A-Fa-f0-9]{64}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex Sha256HexRegex();

    public ConfigValidationResult Validate(
        TunnelConfig candidate,
        TunnelRole expectedRole,
        ConfigValidationContext? context = null) =>
        Validate(candidate, expectedRole, context, _options);

    public ConfigValidationResult Validate(
        TunnelConfig candidate,
        TunnelRole expectedRole,
        ConfigValidationContext? context,
        ConfigValidationOptions? options)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        var errors = new List<FieldValidationError>();

        if (!ValidateRoleMatch(candidate, expectedRole, errors))
        {
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        byte[] utf8Json;
        try
        {
            utf8Json = JsonSerializer.SerializeToUtf8Bytes(candidate, TunnelJsonOptions.Default);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
            errors.Add(CreateError("/", $"Configuration object could not be serialized: {ex.Message}"));
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        using JsonDocument doc = JsonDocument.Parse(utf8Json);
        EvaluateSchema(doc.RootElement, expectedRole, errors);

        ConfigValidationOptions effectiveOptions = ResolveEffectiveOptions(options ?? _options, context);
        ValidateSemantics(candidate, expectedRole, context, effectiveOptions, errors);

        return errors.Count == 0
            ? ConfigValidationResult.Valid()
            : ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
    }

    public ConfigValidationResult ValidateJson(
        ReadOnlySpan<byte> utf8Json,
        TunnelRole expectedRole,
        out TunnelConfig? parsedConfig,
        ConfigValidationContext? context = null) =>
        ValidateJson(utf8Json, expectedRole, out parsedConfig, context, _options);

    public ConfigValidationResult ValidateJson(
        ReadOnlySpan<byte> utf8Json,
        TunnelRole expectedRole,
        out TunnelConfig? parsedConfig,
        ConfigValidationContext? context,
        ConfigValidationOptions? options)
    {
        parsedConfig = null;
        var errors = new List<FieldValidationError>();

        if (utf8Json.IsEmpty)
        {
            errors.Add(CreateError("/", "Configuration JSON payload cannot be empty."));
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        if (!ScanJsonForDuplicatesAndSyntax(utf8Json, errors))
        {
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        byte[] jsonCopy = utf8Json.ToArray();
        using JsonDocument doc = JsonDocument.Parse(jsonCopy);

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            errors.Add(CreateError("/", "Configuration root must be a JSON object."));
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        CheckExplicitP2FlagsInJson(doc.RootElement, errors);
        EvaluateSchema(doc.RootElement, expectedRole, errors);

        if (errors.Count > 0)
        {
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        TunnelConfig? deserialized;
        try
        {
            deserialized = expectedRole switch
            {
                TunnelRole.Gateway => JsonSerializer.Deserialize<GatewayConfig>(jsonCopy, TunnelJsonOptions.Default),
                TunnelRole.Client => JsonSerializer.Deserialize<ClientConfig>(jsonCopy, TunnelJsonOptions.Default),
                _ => null
            };
        }
        catch (JsonException ex)
        {
            errors.Add(CreateError("/", $"Invalid JSON configuration: {ex.Message}"));
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        if (deserialized is null)
        {
            errors.Add(CreateError("/", "Configuration deserialized to null."));
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        if (!ValidateRoleMatch(deserialized, expectedRole, errors))
        {
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        ConfigValidationOptions effectiveOptions = ResolveEffectiveOptions(options ?? _options, context);
        ValidateSemantics(deserialized, expectedRole, context, effectiveOptions, errors);

        if (errors.Count > 0)
        {
            return ConfigValidationResult.Invalid(FinalizeErrors(errors), ErrorCode.InvalidConfig);
        }

        parsedConfig = deserialized;
        return ConfigValidationResult.Valid();
    }

    private static ConfigValidationOptions ResolveEffectiveOptions(
        ConfigValidationOptions baseOptions,
        ConfigValidationContext? context) =>
        context is null
            ? baseOptions
            : new ConfigValidationOptions
            {
                AllowLoopbackGatewayBind = baseOptions.AllowLoopbackGatewayBind || context.AllowLoopbackGatewayBind,
                AllowUnqualifiedDnsHosts = baseOptions.AllowUnqualifiedDnsHosts || context.AllowUnqualifiedDnsHosts
            };

    private static bool ValidateRoleMatch(TunnelConfig config, TunnelRole expectedRole, List<FieldValidationError> errors)
    {
        if (config.Role != expectedRole)
        {
            errors.Add(CreateError("/role", $"Configuration role '{config.Role}' does not match expected role '{expectedRole}'."));
            return false;
        }

        if (expectedRole == TunnelRole.Gateway && config is not GatewayConfig)
        {
            errors.Add(CreateError("/role", "Gateway role requires GatewayConfig."));
            return false;
        }

        if (expectedRole == TunnelRole.Client && config is not ClientConfig)
        {
            errors.Add(CreateError("/role", "Client role requires ClientConfig."));
            return false;
        }

        return true;
    }

    private static void EvaluateSchema(JsonElement root, TunnelRole expectedRole, List<FieldValidationError> errors)
    {
        JsonSchema schema = expectedRole == TunnelRole.Gateway ? GatewaySchema.Value : ClientSchema.Value;
        EvaluationResults results = schema.Evaluate(root, new EvaluationOptions { OutputFormat = OutputFormat.List });

        if (results.IsValid)
        {
            return;
        }

        int initialErrorCount = errors.Count;
        CollectEvaluationErrors(results, errors);

        if (errors.Count == initialErrorCount)
        {
            string pointer = NormalizePointer(results.InstanceLocation.ToString());
            errors.Add(CreateError(pointer, $"Configuration failed {expectedRole.ToString().ToLowerInvariant()} JSON schema validation."));
        }
    }

    private static void CollectEvaluationErrors(EvaluationResults node, List<FieldValidationError> errors)
    {
        if (!node.IsValid && node.Errors is { Count: > 0 })
        {
            string pointer = NormalizePointer(node.InstanceLocation.ToString());
            foreach (KeyValuePair<string, string> error in node.Errors)
            {
                errors.Add(CreateError(pointer, $"{error.Key}: {error.Value}"));
            }
        }

        if (node.Details is null)
        {
            return;
        }

        foreach (EvaluationResults child in node.Details)
        {
            CollectEvaluationErrors(child, errors);
        }
    }

    private static void CheckExplicitP2FlagsInJson(JsonElement root, List<FieldValidationError> errors)
    {
        if (!root.TryGetProperty("features", out JsonElement features) || features.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        foreach (JsonProperty prop in features.EnumerateObject())
        {
            if (KnownP2FeatureFlags.Contains(prop.Name) && prop.Value.ValueKind == JsonValueKind.True)
            {
                errors.Add(CreateError(
                    $"/features/{prop.Name}",
                    $"P2 feature flag '{prop.Name}' is not authorized and cannot be enabled."));
            }
        }
    }

    private static bool ScanJsonForDuplicatesAndSyntax(ReadOnlySpan<byte> utf8Json, List<FieldValidationError> errors)
    {
        var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false
        });

        var frames = new Stack<JsonPathFrame>();

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        IncrementArrayIndexIfInArray(frames);
                        string objPath = BuildCurrentPath(frames);
                        frames.Push(JsonPathFrame.CreateObject(objPath));
                        break;

                    case JsonTokenType.EndObject:
                        if (frames.Count > 0)
                        {
                            frames.Pop();
                        }
                        break;

                    case JsonTokenType.StartArray:
                        IncrementArrayIndexIfInArray(frames);
                        string arrPath = BuildCurrentPath(frames);
                        frames.Push(JsonPathFrame.CreateArray(arrPath));
                        break;

                    case JsonTokenType.EndArray:
                        if (frames.Count > 0)
                        {
                            frames.Pop();
                        }
                        break;

                    case JsonTokenType.PropertyName:
                        string propName = reader.GetString() ?? string.Empty;
                        if (frames.Count > 0 && frames.Peek().IsObject)
                        {
                            JsonPathFrame frame = frames.Peek();
                            frame.CurrentProperty = propName;
                            if (!frame.SeenProperties!.Add(propName))
                            {
                                string dupPath = BuildPointer(frame.BasePath, EscapePointerSegment(propName));
                                errors.Add(CreateError(dupPath, $"Duplicate JSON property '{propName}'."));
                            }
                        }
                        break;

                    default:
                        IncrementArrayIndexIfInArray(frames);
                        break;
                }
            }

            return errors.Count == 0;
        }
        catch (JsonException ex)
        {
            string path = frames.Count > 0 ? BuildCurrentPath(frames) : "/";
            errors.Add(CreateError(NormalizePointer(path), $"Malformed JSON: {ex.Message}"));
            return false;
        }
    }

    private static void IncrementArrayIndexIfInArray(Stack<JsonPathFrame> frames)
    {
        if (frames.Count > 0 && !frames.Peek().IsObject)
        {
            frames.Peek().ArrayIndex++;
        }
    }

    private static string BuildCurrentPath(Stack<JsonPathFrame> frames)
    {
        if (frames.Count == 0)
        {
            return "/";
        }

        JsonPathFrame top = frames.Peek();
        return top.IsObject
            ? (top.CurrentProperty is null ? top.BasePath : BuildPointer(top.BasePath, EscapePointerSegment(top.CurrentProperty)))
            : BuildPointer(top.BasePath, top.ArrayIndex.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    private static string BuildPointer(string basePath, string segment) =>
        basePath == "/" ? "/" + segment : $"{basePath}/{segment}";

    private static string EscapePointerSegment(string segment) =>
        segment.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);

    private static void ValidateSemantics(
        TunnelConfig config,
        TunnelRole expectedRole,
        ConfigValidationContext? context,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        ValidateGeneralSemantics(config, expectedRole, context, errors);

        if (config is GatewayConfig gateway)
        {
            ValidateGatewaySemantics(gateway, context, options, errors);
        }
        else if (config is ClientConfig client)
        {
            ValidateClientSemantics(client, context, options, errors);
        }
    }

    private static void ValidateGeneralSemantics(
        TunnelConfig config,
        TunnelRole expectedRole,
        ConfigValidationContext? context,
        List<FieldValidationError> errors)
    {
        if (config.SchemaVersion != 1)
        {
            errors.Add(CreateError("/schemaVersion", $"Unsupported schemaVersion '{config.SchemaVersion}'; only schemaVersion 1 is supported."));
        }

        if (config.Revision < 1 || config.Revision > MaxSafeInteger)
        {
            errors.Add(CreateError("/revision", $"Revision must be a positive safe integer between 1 and {MaxSafeInteger}."));
        }

        if (string.IsNullOrEmpty(config.InstanceId) || !LowercaseIdRegex().IsMatch(config.InstanceId))
        {
            errors.Add(CreateError("/instanceId", "instanceId must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
        }

        if (config.Role != expectedRole)
        {
            errors.Add(CreateError("/role", $"Configuration role '{config.Role}' does not match expected role '{expectedRole}'."));
        }

        ValidateFeatures(config.Features, context, errors);
        ValidateManagement(config.Management, config.Features, errors);
        ValidateLimits(config.Limits, errors);
    }

    private static void ValidateFeatures(
        FeaturesConfig features,
        ConfigValidationContext? context,
        List<FieldValidationError> errors)
    {
        if (features is null)
        {
            errors.Add(CreateError("/features", "features is required."));
            return;
        }

        if (features.SecondaryGateway)
        {
            errors.Add(CreateError("/features/secondaryGateway", "P2 feature flag 'secondaryGateway' is not authorized and must be false."));
        }

        if (context is null)
        {
            return;
        }

        FeaturesConfig supported = context.SupportedCapabilities;
        CheckFeatureSupport(features.MultipleGateways, supported.MultipleGateways, "multipleGateways", errors);
        CheckFeatureSupport(features.WebSocket, supported.WebSocket, "webSocket", errors);
        CheckFeatureSupport(features.NetworkChangeMonitoring, supported.NetworkChangeMonitoring, "networkChangeMonitoring", errors);
        CheckFeatureSupport(features.Ipv6, supported.Ipv6, "ipv6", errors);
        CheckFeatureSupport(features.Drain, supported.Drain, "drain", errors);
        CheckFeatureSupport(features.RouteQuota, supported.RouteQuota, "routeQuota", errors);
        CheckFeatureSupport(features.ProductionProtection, supported.ProductionProtection, "productionProtection", errors);
        CheckFeatureSupport(features.CertificateAlerts, supported.CertificateAlerts, "certificateAlerts", errors);
        CheckFeatureSupport(features.ProfileImportExport, supported.ProfileImportExport, "profileImportExport", errors);
        CheckFeatureSupport(features.CircuitBreaker, supported.CircuitBreaker, "circuitBreaker", errors);
        CheckFeatureSupport(features.PeriodicProbes, supported.PeriodicProbes, "periodicProbes", errors);
        CheckFeatureSupport(features.ConnectionStrings, supported.ConnectionStrings, "connectionStrings", errors);
        CheckFeatureSupport(features.MarsQualified, supported.MarsQualified, "marsQualified", errors);
        CheckFeatureSupport(features.Tray, supported.Tray, "tray", errors);
        CheckFeatureSupport(features.SupportBundle, supported.SupportBundle, "supportBundle", errors);
        CheckFeatureSupport(features.OfflineUpgrade, supported.OfflineUpgrade, "offlineUpgrade", errors);
        CheckFeatureSupport(features.AuditExport, supported.AuditExport, "auditExport", errors);
    }

    private static void CheckFeatureSupport(bool requested, bool supported, string jsonName, List<FieldValidationError> errors)
    {
        if (requested && !supported)
        {
            errors.Add(CreateError($"/features/{jsonName}", $"Feature '{jsonName}' is not supported by the current host capabilities."));
        }
    }

    private static void ValidateManagement(
        ManagementConfig? management,
        FeaturesConfig? features,
        List<FieldValidationError> errors)
    {
        if (management is null)
        {
            errors.Add(CreateError("/management", "management configuration is required."));
            return;
        }

        if (!string.Equals(management.BindAddress, "127.0.0.1", StringComparison.Ordinal) &&
            !string.Equals(management.BindAddress, "::1", StringComparison.Ordinal))
        {
            errors.Add(CreateError("/management/bindAddress", "Management bindAddress must be loopback ('127.0.0.1' or '::1')."));
        }
        else if (string.Equals(management.BindAddress, "::1", StringComparison.Ordinal) && features is { Ipv6: false })
        {
            errors.Add(CreateError("/management/bindAddress", "IPv6 management bindAddress '::1' requires features.ipv6 to be true."));
        }

        if (management.Port is < 1 or > 65535)
        {
            errors.Add(CreateError("/management/port", "Management port must be between 1 and 65535."));
        }

        if (string.IsNullOrWhiteSpace(management.AdminGroup))
        {
            errors.Add(CreateError("/management/adminGroup", "adminGroup cannot be empty or whitespace."));
        }

        if (string.IsNullOrWhiteSpace(management.OperatorGroup))
        {
            errors.Add(CreateError("/management/operatorGroup", "operatorGroup cannot be empty or whitespace."));
        }
    }

    private static void ValidateLimits(LimitsConfig? limits, List<FieldValidationError> errors)
    {
        if (limits is null)
        {
            errors.Add(CreateError("/limits", "limits configuration is required."));
            return;
        }

        if (limits.MaxPerIdentity > limits.MaxSessions)
        {
            errors.Add(CreateError(
                "/limits/maxPerIdentity",
                $"limits.maxPerIdentity ({limits.MaxPerIdentity}) cannot exceed limits.maxSessions ({limits.MaxSessions})."));
        }
    }

    private static void ValidateGatewaySemantics(
        GatewayConfig gateway,
        ConfigValidationContext? context,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        ValidateGatewayListener(gateway, context, options, errors);

        var routeIds = new HashSet<string>(StringComparer.Ordinal);
        List<CanonicalCidr>? approvedTargetCidrs = ParseApprovedCidrSet(context?.ApprovedTargetCidrs);

        for (int i = 0; i < gateway.Routes.Count; i++)
        {
            RouteConfig route = gateway.Routes[i];
            string routePtr = $"/routes/{i}";

            if (string.IsNullOrEmpty(route.Id) || !LowercaseIdRegex().IsMatch(route.Id))
            {
                errors.Add(CreateError($"{routePtr}/id", "Route id must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
            }
            else if (!routeIds.Add(route.Id))
            {
                errors.Add(CreateError($"{routePtr}/id", $"Duplicate route id '{route.Id}'."));
            }

            if (string.IsNullOrWhiteSpace(route.Label))
            {
                errors.Add(CreateError($"{routePtr}/label", "Route label cannot be empty or whitespace."));
            }

            var parsedRouteCidrs = new List<CanonicalCidr>();
            var seenRouteCidrs = new HashSet<string>(StringComparer.Ordinal);
            for (int c = 0; c < route.AllowedCidrs.Count; c++)
            {
                string cidrStr = route.AllowedCidrs[c];
                string cidrPtr = $"{routePtr}/allowedCidrs/{c}";

                if (!NetworkAddressValidator.TryParseCanonicalCidr(cidrStr, out CanonicalCidr cidr, out string? cidrError))
                {
                    errors.Add(CreateError(cidrPtr, cidrError!));
                    continue;
                }

                if (cidr.Network.AddressFamily == AddressFamily.InterNetworkV6 && !gateway.Features.Ipv6)
                {
                    errors.Add(CreateError(cidrPtr, $"IPv6 CIDR '{cidrStr}' requires features.ipv6 to be true."));
                }

                if (!NetworkAddressValidator.IsPrivateTargetCidr(cidr))
                {
                    errors.Add(CreateError(cidrPtr, $"Route target CIDR '{cidrStr}' must be within private RFC1918 or RFC4193 ranges (loopback, link-local, multicast, unspecified, and public ranges are rejected)."));
                }

                if (!seenRouteCidrs.Add(cidr.ToString()))
                {
                    errors.Add(CreateError(cidrPtr, $"Duplicate route allowedCidr '{cidrStr}'."));
                }

                if (approvedTargetCidrs is not null && !approvedTargetCidrs.Any(cidr.IsSubsetOf))
                {
                    errors.Add(CreateError(cidrPtr, $"Route CIDR '{cidrStr}' is outside the approved target CIDR inventory."));
                }

                parsedRouteCidrs.Add(cidr);
            }

            ValidateGatewayRouteHost(route, routePtr, gateway.Features.Ipv6, parsedRouteCidrs, options, errors);

            if (route.Protected && !gateway.Features.ProductionProtection)
            {
                errors.Add(CreateError($"{routePtr}/protected", "Protected route flag requires features.productionProtection to be true."));
            }

            if (route.Quota.HasValue)
            {
                if (!gateway.Features.RouteQuota)
                {
                    errors.Add(CreateError($"{routePtr}/quota", "Per-route quota requires features.routeQuota to be true."));
                }

                if (route.Quota.Value < 1 || route.Quota.Value > gateway.Limits.MaxSessions)
                {
                    errors.Add(CreateError(
                        $"{routePtr}/quota",
                        $"Route quota ({route.Quota.Value}) must be between 1 and limits.maxSessions ({gateway.Limits.MaxSessions})."));
                }
            }
        }

        ValidateGatewayIdentities(gateway, routeIds, errors);
    }

    private static void ValidateGatewayListener(
        GatewayConfig gateway,
        ConfigValidationContext? context,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        ListenerConfig listener = gateway.Listener;
        const string listenerPtr = "/listener";

        if (!NetworkAddressValidator.TryParseStrictLiteralIp(listener.BindAddress, out IPAddress bindIp, out string? ipError))
        {
            errors.Add(CreateError($"{listenerPtr}/bindAddress", ipError ?? "Gateway bindAddress must be a literal private IP address."));
        }
        else
        {
            if (bindIp.AddressFamily == AddressFamily.InterNetworkV6 && !gateway.Features.Ipv6)
            {
                errors.Add(CreateError($"{listenerPtr}/bindAddress", "IPv6 gateway bindAddress requires features.ipv6 to be true."));
            }

            bool isAllowedGatewayIp = !NetworkAddressValidator.IsDisallowedSpecialAddress(bindIp) &&
                                      (NetworkAddressValidator.IsPrivateRfc1918Or4193(bindIp) ||
                                       (options.AllowLoopbackGatewayBind && NetworkAddressValidator.IsLoopback(bindIp)));

            if (!isAllowedGatewayIp)
            {
                errors.Add(CreateError(
                    $"{listenerPtr}/bindAddress",
                    options.AllowLoopbackGatewayBind
                        ? $"Gateway bindAddress '{listener.BindAddress}' must be an explicit RFC1918, RFC4193, or lab loopback IP (never 0.0.0.0, ::, *, multicast, link-local, or public IP)."
                        : $"Gateway bindAddress '{listener.BindAddress}' must be an explicit RFC1918 or RFC4193 private IP (never loopback, 0.0.0.0, ::, *, multicast, link-local, or public IP)."));
            }

            if (NetworkAddressValidator.TryParseStrictLiteralIp(gateway.Management.BindAddress, out IPAddress mgmtIp, out _) &&
                mgmtIp.Equals(bindIp) &&
                gateway.Management.Port == listener.Port)
            {
                errors.Add(CreateError($"{listenerPtr}/port", $"Gateway listener endpoint '{listener.BindAddress}:{listener.Port}' overlaps with management listener."));
            }
        }

        if (listener.Transport == TransportKind.WebSocket)
        {
            if (!gateway.Features.WebSocket)
            {
                errors.Add(CreateError($"{listenerPtr}/transport", "WebSocket transport requires features.webSocket to be true."));
            }

            if (!string.Equals(listener.WebSocketPath, Stg1Constants.WebSocketPath, StringComparison.Ordinal))
            {
                errors.Add(CreateError($"{listenerPtr}/webSocketPath", $"WebSocket transport requires webSocketPath to be '{Stg1Constants.WebSocketPath}'."));
            }
        }

        List<CanonicalCidr>? approvedSourceCidrs = ParseApprovedCidrSet(context?.ApprovedSourceCidrs);
        var seenSourceCidrs = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < listener.AllowedSourceCidrs.Count; i++)
        {
            string cidrStr = listener.AllowedSourceCidrs[i];
            string cidrPtr = $"{listenerPtr}/allowedSourceCidrs/{i}";

            if (!NetworkAddressValidator.TryParseCanonicalCidr(cidrStr, out CanonicalCidr cidr, out string? cidrError))
            {
                errors.Add(CreateError(cidrPtr, cidrError!));
                continue;
            }

            if (cidr.Network.AddressFamily == AddressFamily.InterNetworkV6 && !gateway.Features.Ipv6)
            {
                errors.Add(CreateError(cidrPtr, $"IPv6 source CIDR '{cidrStr}' requires features.ipv6 to be true."));
            }

            if (NetworkAddressValidator.IsDisallowedSourceCidr(cidr))
            {
                errors.Add(CreateError(cidrPtr, $"Source CIDR '{cidrStr}' cannot include unspecified, link-local, multicast, or reserved ranges."));
            }

            if (!seenSourceCidrs.Add(cidr.ToString()))
            {
                errors.Add(CreateError(cidrPtr, $"Duplicate allowedSourceCidr '{cidrStr}'."));
            }

            if (approvedSourceCidrs is not null && !approvedSourceCidrs.Any(cidr.IsSubsetOf))
            {
                errors.Add(CreateError(cidrPtr, $"Source CIDR '{cidrStr}' is outside the approved source CIDR inventory."));
            }
        }

        ValidateCertificateRef(listener.Certificate, $"{listenerPtr}/certificate", errors);
        ValidateTrustConfig(listener.Trust, $"{listenerPtr}/trust", errors);
    }

    private static void ValidateGatewayRouteHost(
        RouteConfig route,
        string routePtr,
        bool ipv6Enabled,
        List<CanonicalCidr> parsedRouteCidrs,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        string hostPtr = $"{routePtr}/host";

        if (NetworkAddressValidator.TryParseStrictLiteralIp(route.Host, out IPAddress targetIp, out _))
        {
            if (targetIp.AddressFamily == AddressFamily.InterNetworkV6 && !ipv6Enabled)
            {
                errors.Add(CreateError(hostPtr, "IPv6 target literal requires features.ipv6 to be true."));
            }

            if (NetworkAddressValidator.IsDisallowedSpecialAddress(targetIp) ||
                NetworkAddressValidator.IsLoopback(targetIp) ||
                !NetworkAddressValidator.IsPrivateRfc1918Or4193(targetIp))
            {
                errors.Add(CreateError(
                    hostPtr,
                    $"Target IP literal '{route.Host}' must be a private RFC1918 or RFC4193 address (loopback, link-local, multicast, unspecified, and public IPs are rejected)."));
                return;
            }

            if (parsedRouteCidrs.Count > 0 && !parsedRouteCidrs.Any(c => c.Contains(targetIp)))
            {
                errors.Add(CreateError(hostPtr, $"Target IP literal '{route.Host}' does not match any CIDR in allowedCidrs."));
            }

            return;
        }

        if (NetworkAddressValidator.LooksLikeIpAttempt(route.Host))
        {
            errors.Add(CreateError(hostPtr, $"Target IP '{route.Host}' is not a canonical literal IP address."));
            return;
        }

        if (!NetworkAddressValidator.TryValidateDnsHost(
            route.Host,
            requireLowercase: true,
            out string? dnsError,
            allowUnqualified: options.AllowUnqualifiedDnsHosts))
        {
            errors.Add(CreateError(hostPtr, dnsError!));
            return;
        }

        if (string.Equals(route.Host, "localhost", StringComparison.Ordinal) ||
            route.Host.EndsWith(".localhost", StringComparison.Ordinal))
        {
            errors.Add(CreateError(hostPtr, $"Target DNS host '{route.Host}' cannot resolve to loopback."));
        }
    }

    private static void ValidateGatewayIdentities(
        GatewayConfig gateway,
        HashSet<string> routeIds,
        List<FieldValidationError> errors)
    {
        var seenIdentityIds = new HashSet<string>(StringComparer.Ordinal);
        var seenFingerprints = new Dictionary<string, string>(StringComparer.Ordinal);

        for (int i = 0; i < gateway.Identities.Count; i++)
        {
            IdentityConfig identity = gateway.Identities[i];
            string identityPtr = $"/identities/{i}";

            if (string.IsNullOrEmpty(identity.Id) || !LowercaseIdRegex().IsMatch(identity.Id))
            {
                errors.Add(CreateError($"{identityPtr}/id", "Identity id must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
            }
            else if (!seenIdentityIds.Add(identity.Id))
            {
                errors.Add(CreateError($"{identityPtr}/id", $"Duplicate identity id '{identity.Id}'."));
            }

            for (int f = 0; f < identity.Fingerprints.Count; f++)
            {
                string fp = identity.Fingerprints[f];
                string fpPtr = $"{identityPtr}/fingerprints/{f}";

                if (string.IsNullOrEmpty(fp) || !Sha256HexRegex().IsMatch(fp))
                {
                    errors.Add(CreateError(fpPtr, "Certificate fingerprint must be 64 hexadecimal characters."));
                    continue;
                }

                string normalizedFp = fp.ToUpperInvariant();
                if (seenFingerprints.TryGetValue(normalizedFp, out string? existingOwner))
                {
                    errors.Add(CreateError(
                        fpPtr,
                        $"Duplicate SHA-256 certificate fingerprint '{normalizedFp}' (already assigned to identity '{existingOwner}')."));
                }
                else
                {
                    seenFingerprints[normalizedFp] = identity.Id;
                }
            }

            var seenGrants = new HashSet<string>(StringComparer.Ordinal);
            for (int r = 0; r < identity.AllowedRouteIds.Count; r++)
            {
                string routeId = identity.AllowedRouteIds[r];
                string grantPtr = $"{identityPtr}/allowedRouteIds/{r}";

                if (!seenGrants.Add(routeId))
                {
                    errors.Add(CreateError(grantPtr, $"Duplicate allowedRouteId '{routeId}'."));
                }

                if (!routeIds.Contains(routeId))
                {
                    errors.Add(CreateError(grantPtr, $"Identity '{identity.Id}' references unknown routeId '{routeId}'."));
                }
            }
        }
    }

    private static void ValidateClientSemantics(
        ClientConfig client,
        ConfigValidationContext? context,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        if (!client.Features.MultipleGateways && client.Profiles.Count > 1)
        {
            errors.Add(CreateError("/profiles", "At most 1 client profile is permitted when features.multipleGateways is false."));
        }

        var profileIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < client.Profiles.Count; i++)
        {
            ProfileConfig profile = client.Profiles[i];
            string profilePtr = $"/profiles/{i}";

            if (string.IsNullOrEmpty(profile.Id) || !LowercaseIdRegex().IsMatch(profile.Id))
            {
                errors.Add(CreateError($"{profilePtr}/id", "Profile id must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
            }
            else if (!profileIds.Add(profile.Id))
            {
                errors.Add(CreateError($"{profilePtr}/id", $"Duplicate profile id '{profile.Id}'."));
            }

            if (string.IsNullOrWhiteSpace(profile.Label))
            {
                errors.Add(CreateError($"{profilePtr}/label", "Profile label cannot be empty or whitespace."));
            }

            ValidateClientProfileHost(profile.Host, $"{profilePtr}/host", client.Features.Ipv6, options, errors);
            ValidateClientProfileHost(profile.ExpectedServerName, $"{profilePtr}/expectedServerName", client.Features.Ipv6, options, errors);

            if (profile.Transport == TransportKind.WebSocket)
            {
                if (!client.Features.WebSocket)
                {
                    errors.Add(CreateError($"{profilePtr}/transport", "WebSocket transport requires features.webSocket to be true."));
                }

                if (!string.Equals(profile.WebSocketPath, Stg1Constants.WebSocketPath, StringComparison.Ordinal))
                {
                    errors.Add(CreateError($"{profilePtr}/webSocketPath", $"WebSocket transport requires webSocketPath to be '{Stg1Constants.WebSocketPath}'."));
                }
            }

            ValidateCertificateRef(profile.Certificate, $"{profilePtr}/certificate", errors);
            ValidateTrustConfig(profile.Trust, $"{profilePtr}/trust", errors);
        }

        bool requireLocalTrust = context?.RequireLocalTrustAccepted ?? true;
        bool hasActiveMapping = client.Mappings.Any(m => m.Enabled);
        if (requireLocalTrust && hasActiveMapping && !client.LocalTrustAccepted)
        {
            errors.Add(CreateError("/localTrustAccepted", "localTrustAccepted must be true when client mappings are active."));
        }

        var mappingIds = new HashSet<string>(StringComparer.Ordinal);
        var listenerEndpoints = new HashSet<(IPAddress Address, int Port)>();

        if (NetworkAddressValidator.TryParseStrictLiteralIp(client.Management.BindAddress, out IPAddress mgmtIp, out _))
        {
            listenerEndpoints.Add((mgmtIp, client.Management.Port));
        }

        for (int i = 0; i < client.Mappings.Count; i++)
        {
            MappingConfig mapping = client.Mappings[i];
            string mappingPtr = $"/mappings/{i}";

            if (string.IsNullOrEmpty(mapping.Id) || !LowercaseIdRegex().IsMatch(mapping.Id))
            {
                errors.Add(CreateError($"{mappingPtr}/id", "Mapping id must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
            }
            else if (!mappingIds.Add(mapping.Id))
            {
                errors.Add(CreateError($"{mappingPtr}/id", $"Duplicate mapping id '{mapping.Id}'."));
            }

            if (string.IsNullOrWhiteSpace(mapping.Label))
            {
                errors.Add(CreateError($"{mappingPtr}/label", "Mapping label cannot be empty or whitespace."));
            }

            if (string.IsNullOrEmpty(mapping.RouteId) || !LowercaseIdRegex().IsMatch(mapping.RouteId))
            {
                errors.Add(CreateError($"{mappingPtr}/routeId", "Route id must be lowercase ASCII matching ^[a-z0-9][a-z0-9_-]{0,63}$."));
            }

            if (!profileIds.Contains(mapping.ProfileId))
            {
                errors.Add(CreateError($"{mappingPtr}/profileId", $"Mapping '{mapping.Id}' references unknown profileId '{mapping.ProfileId}'."));
            }

            if (mapping.SecondaryProfileId is not null)
            {
                errors.Add(CreateError(
                    $"{mappingPtr}/secondaryProfileId",
                    "secondaryProfileId requires P2 secondaryGateway capability which is not authorized."));
            }

            if (!string.Equals(mapping.BindAddress, "127.0.0.1", StringComparison.Ordinal) &&
                !string.Equals(mapping.BindAddress, "::1", StringComparison.Ordinal))
            {
                errors.Add(CreateError($"{mappingPtr}/bindAddress", "Client mapping bindAddress must be loopback ('127.0.0.1' or '::1')."));
            }
            else
            {
                if (string.Equals(mapping.BindAddress, "::1", StringComparison.Ordinal) && !client.Features.Ipv6)
                {
                    errors.Add(CreateError($"{mappingPtr}/bindAddress", "IPv6 client mapping bindAddress '::1' requires features.ipv6 to be true."));
                }

                IPAddress bindIp = IPAddress.Parse(mapping.BindAddress);
                if (!listenerEndpoints.Add((bindIp, mapping.LocalPort)))
                {
                    errors.Add(CreateError(
                        $"{mappingPtr}/localPort",
                        $"Local listener endpoint '{mapping.BindAddress}:{mapping.LocalPort}' collides with another mapping or management listener."));
                }
            }

            if (mapping.SqlExpectedServerName is not null)
            {
                ValidateClientProfileHost(mapping.SqlExpectedServerName, $"{mappingPtr}/sqlExpectedServerName", client.Features.Ipv6, options, errors);
            }
        }
    }

    private static void ValidateClientProfileHost(
        string value,
        string pointer,
        bool ipv6Enabled,
        ConfigValidationOptions options,
        List<FieldValidationError> errors)
    {
        if (NetworkAddressValidator.TryParseStrictLiteralIp(value, out IPAddress ip, out _))
        {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !ipv6Enabled)
            {
                errors.Add(CreateError(pointer, "IPv6 literal host requires features.ipv6 to be true."));
            }

            if (NetworkAddressValidator.IsDisallowedSpecialAddress(ip))
            {
                errors.Add(CreateError(pointer, $"Host IP literal '{value}' cannot be unspecified, link-local, or multicast."));
            }

            return;
        }

        if (NetworkAddressValidator.LooksLikeIpAttempt(value))
        {
            errors.Add(CreateError(pointer, $"Host IP '{value}' is not a canonical literal IP address."));
            return;
        }

        if (!NetworkAddressValidator.TryValidateDnsHost(
            value,
            requireLowercase: true,
            out string? dnsError,
            allowUnqualified: options.AllowUnqualifiedDnsHosts))
        {
            errors.Add(CreateError(pointer, dnsError!));
        }
    }

    private static void ValidateCertificateRef(CertificateRef certificate, string pointer, List<FieldValidationError> errors)
    {
        if (!Enum.IsDefined(certificate.Store))
        {
            errors.Add(CreateError($"{pointer}/store", $"Unsupported certificate store '{certificate.Store}'."));
        }

        if (string.IsNullOrEmpty(certificate.FingerprintSha256) || !Sha256HexRegex().IsMatch(certificate.FingerprintSha256))
        {
            errors.Add(CreateError($"{pointer}/fingerprintSha256", "fingerprintSha256 must be 64 hexadecimal characters."));
        }
    }

    private static void ValidateTrustConfig(TrustConfig trust, string pointer, List<FieldValidationError> errors)
    {
        if (trust.RevocationMode != RevocationModeSetting.Online)
        {
            errors.Add(CreateError($"{pointer}/revocationMode", "revocationMode must be 'Online' (fail-closed)."));
        }

        var seenRoots = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < trust.TrustedRootFingerprints.Count; i++)
        {
            string root = trust.TrustedRootFingerprints[i];
            string rootPtr = $"{pointer}/trustedRootFingerprints/{i}";

            if (string.IsNullOrEmpty(root) || !Sha256HexRegex().IsMatch(root))
            {
                errors.Add(CreateError(rootPtr, "Trusted root fingerprint must be 64 hexadecimal characters."));
                continue;
            }

            string normalized = root.ToUpperInvariant();
            if (!seenRoots.Add(normalized))
            {
                errors.Add(CreateError(rootPtr, $"Duplicate trusted root fingerprint '{normalized}'."));
            }
        }
    }

    private static List<CanonicalCidr>? ParseApprovedCidrSet(IReadOnlySet<string>? rawCidrs)
    {
        if (rawCidrs is null)
        {
            return null;
        }

        var list = new List<CanonicalCidr>(rawCidrs.Count);
        foreach (string raw in rawCidrs)
        {
            if (NetworkAddressValidator.TryParseCanonicalCidr(raw, out CanonicalCidr cidr, out _))
            {
                list.Add(cidr);
            }
        }

        return list;
    }

    private static List<FieldValidationError> FinalizeErrors(List<FieldValidationError> errors)
    {
        var seen = new HashSet<(string Field, string Message)>();
        var result = new List<FieldValidationError>(errors.Count);

        foreach (FieldValidationError err in errors)
        {
            if (seen.Add((err.Field, err.Message)))
            {
                result.Add(err);
            }
        }

        return result;
    }

    private static FieldValidationError CreateError(string field, string message)
    {
        string safeField = NormalizePointer(field);
        if (safeField.Length > MaxFieldLength)
        {
            safeField = safeField[..MaxFieldLength];
        }

        string safeMessage = string.IsNullOrWhiteSpace(message) ? "Validation error." : message;
        if (safeMessage.Length > MaxMessageLength)
        {
            safeMessage = safeMessage[..MaxMessageLength];
        }

        return new FieldValidationError(safeField, safeMessage);
    }

    private static string NormalizePointer(string? pointer) =>
        string.IsNullOrEmpty(pointer) ? "/" : pointer;

    private sealed class JsonPathFrame
    {
        private JsonPathFrame(bool isObject, string basePath)
        {
            IsObject = isObject;
            BasePath = basePath;
            SeenProperties = isObject ? new HashSet<string>(StringComparer.Ordinal) : null;
            ArrayIndex = -1;
        }

        public bool IsObject { get; }
        public string BasePath { get; }
        public HashSet<string>? SeenProperties { get; }
        public string? CurrentProperty { get; set; }
        public int ArrayIndex { get; set; }

        public static JsonPathFrame CreateObject(string basePath) => new(true, basePath);
        public static JsonPathFrame CreateArray(string basePath) => new(false, basePath);
    }
}
