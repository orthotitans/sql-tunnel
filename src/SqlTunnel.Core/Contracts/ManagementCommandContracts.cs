namespace SqlTunnel.Core.Contracts;

using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record ManagementCommandRequest(
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("operation")] string Operation,
    [property: JsonPropertyName("parameters")] IReadOnlyDictionary<string, string>? Parameters = null,
    [property: JsonPropertyName("body")] JsonElement? Body = null,
    [property: JsonPropertyName("expectedRevision")] string? ExpectedRevision = null,
    [property: JsonPropertyName("confirmProduction")] bool ConfirmProduction = false);

public sealed record ManagementCommandResponse(
    [property: JsonPropertyName("status")] int Status,
    [property: JsonPropertyName("body")] object? Body,
    [property: JsonPropertyName("etag")] string? Etag,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("binaryPayload")] byte[]? BinaryPayload = null,
    [property: JsonPropertyName("contentType")] string? ContentType = null);
