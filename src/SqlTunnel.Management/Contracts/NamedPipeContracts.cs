namespace SqlTunnel.Management.Contracts;

using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Configuration.Models;

public static class NamedPipeConstants
{
    public const int ProtocolVersion = 1;
    public const int MinRequestBytes = 1;
    public const int MaxRequestBytes = 64 * 1024;
    public const int MaxResponseBytes = 1024 * 1024;
    public const int ReadCommandDeadlineSeconds = 10;
    public const int MutationOrProbeDeadlineSeconds = 30;

    public static string GetPipeName(TunnelRole role, string instanceId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceId);
        string roleSegment = role == TunnelRole.Gateway ? "Gateway" : "Client";
        return $"SqlTunnel-{roleSegment}-{instanceId}";
    }
}

public sealed record NamedPipeRequestDto(
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("operation")] string Operation,
    [property: JsonPropertyName("parameters")] IReadOnlyDictionary<string, string>? Parameters = null,
    [property: JsonPropertyName("body")] JsonElement? Body = null,
    [property: JsonPropertyName("expectedRevision")] string? ExpectedRevision = null,
    [property: JsonPropertyName("confirmProduction")] bool ConfirmProduction = false);

public sealed record NamedPipeResponseDto(
    [property: JsonPropertyName("status")] int Status,
    [property: JsonPropertyName("body")] JsonElement? Body,
    [property: JsonPropertyName("etag")] string? Etag,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId);
