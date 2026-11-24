namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json;
using System.Text.Json.Serialization;

[JsonConverter(typeof(TunnelConfigJsonConverter))]
public abstract record TunnelConfig
{
    [JsonPropertyName("schemaVersion")]
    [JsonRequired]
    public required int SchemaVersion { get; init; }

    [JsonPropertyName("revision")]
    [JsonRequired]
    public required long Revision { get; init; }

    [JsonPropertyName("instanceId")]
    [JsonRequired]
    public required string InstanceId { get; init; }

    [JsonPropertyName("management")]
    [JsonRequired]
    public required ManagementConfig Management { get; init; }

    [JsonPropertyName("limits")]
    [JsonRequired]
    public required LimitsConfig Limits { get; init; }

    [JsonPropertyName("logging")]
    [JsonRequired]
    public required LoggingConfig Logging { get; init; }

    [JsonPropertyName("features")]
    [JsonRequired]
    public required FeaturesConfig Features { get; init; }

    [JsonPropertyName("role")]
    [JsonRequired]
    public abstract TunnelRole Role { get; init; }
}

public sealed record GatewayConfig : TunnelConfig
{
    [JsonPropertyName("role")]
    [JsonRequired]
    public override TunnelRole Role { get; init; } = TunnelRole.Gateway;

    [JsonPropertyName("listener")]
    [JsonRequired]
    public required ListenerConfig Listener { get; init; }

    [JsonPropertyName("routes")]
    [JsonRequired]
    public required IReadOnlyList<RouteConfig> Routes { get; init; }

    [JsonPropertyName("identities")]
    [JsonRequired]
    public required IReadOnlyList<IdentityConfig> Identities { get; init; }

    [JsonPropertyName("probeIntervalSeconds")]
    [JsonRequired]
    public required int ProbeIntervalSeconds { get; init; }
}

public sealed record ClientConfig : TunnelConfig
{
    [JsonPropertyName("role")]
    [JsonRequired]
    public override TunnelRole Role { get; init; } = TunnelRole.Client;

    [JsonPropertyName("localTrustAccepted")]
    [JsonRequired]
    public required bool LocalTrustAccepted { get; init; }

    [JsonPropertyName("profiles")]
    [JsonRequired]
    public required IReadOnlyList<ProfileConfig> Profiles { get; init; }

    [JsonPropertyName("mappings")]
    [JsonRequired]
    public required IReadOnlyList<MappingConfig> Mappings { get; init; }
}

public sealed class TunnelConfigJsonConverter : JsonConverter<TunnelConfig>
{
    public override bool CanConvert(Type typeToConvert) => typeToConvert == typeof(TunnelConfig);

    public override TunnelConfig? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }

        using JsonDocument doc = JsonDocument.ParseValue(ref reader);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException("Configuration root must be a JSON object.");
        }

        if (!doc.RootElement.TryGetProperty("role", out JsonElement roleElement) ||
            roleElement.ValueKind != JsonValueKind.String)
        {
            throw new JsonException("Configuration object must include a string 'role' property.");
        }

        string? role = roleElement.GetString();
        return role switch
        {
            "gateway" => doc.RootElement.Deserialize<GatewayConfig>(options),
            "client" => doc.RootElement.Deserialize<ClientConfig>(options),
            _ => throw new JsonException($"Unsupported configuration role '{role}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, TunnelConfig value, JsonSerializerOptions options)
    {
        switch (value)
        {
            case GatewayConfig gateway:
                JsonSerializer.Serialize(writer, gateway, options);
                break;
            case ClientConfig client:
                JsonSerializer.Serialize(writer, client, options);
                break;
            default:
                throw new JsonException($"Unsupported TunnelConfig subtype '{value.GetType().Name}'.");
        }
    }
}

public static class TunnelJsonOptions
{
    public static JsonSerializerOptions Default { get; } = CreateOptions(indented: false, JsonIgnoreCondition.WhenWritingNull);

    public static JsonSerializerOptions Indented { get; } = CreateOptions(indented: true, JsonIgnoreCondition.WhenWritingNull);

    public static JsonSerializerOptions ManagementDto { get; } = CreateOptions(indented: false, JsonIgnoreCondition.Never);

    private static JsonSerializerOptions CreateOptions(bool indented, JsonIgnoreCondition ignoreCondition) =>
        new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = ignoreCondition,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            WriteIndented = indented
        };
}
