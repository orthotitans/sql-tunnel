namespace SqlTunnel.Management.Contracts;

using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;

/// <summary>
/// JSON serialization options for Management HTTP and Named Pipe DTOs.
/// Uses <see cref="JsonIgnoreCondition.Never"/> so required nullable OpenAPI DTO properties
/// serialize explicitly as <c>null</c> rather than being omitted.
/// </summary>
public static class ManagementJsonOptions
{
    public static JsonSerializerOptions Default { get; } = CreateDefault(indented: false);

    public static JsonSerializerOptions Indented { get; } = CreateDefault(indented: true);

    private static JsonSerializerOptions CreateDefault(bool indented)
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            WriteIndented = indented
        };

        options.Converters.Add(new TunnelConfigDelegateJsonConverter());
        options.Converters.Add(new TunnelProblemDelegateJsonConverter());
        return options;
    }

    private sealed class TunnelConfigDelegateJsonConverter : JsonConverter<TunnelConfig>
    {
        public override TunnelConfig? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            JsonSerializer.Deserialize<TunnelConfig>(ref reader, TunnelJsonOptions.Default);

        public override void Write(Utf8JsonWriter writer, TunnelConfig value, JsonSerializerOptions options) =>
            JsonSerializer.Serialize(writer, value, TunnelJsonOptions.Default);
    }

    private sealed class TunnelProblemDelegateJsonConverter : JsonConverter<TunnelProblem>
    {
        public override TunnelProblem? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            JsonSerializer.Deserialize<TunnelProblem>(ref reader, TunnelJsonOptions.Default);

        public override void Write(Utf8JsonWriter writer, TunnelProblem value, JsonSerializerOptions options) =>
            JsonSerializer.Serialize(writer, value, TunnelJsonOptions.Default);
    }
}
