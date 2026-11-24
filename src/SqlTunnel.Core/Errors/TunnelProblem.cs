namespace SqlTunnel.Core.Errors;

using System.Text.Json.Serialization;

public sealed record FieldValidationError(
    [property: JsonPropertyName("field")] string Field,
    [property: JsonPropertyName("message")] string Message);

public sealed record TunnelProblem(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("status")] int Status,
    [property: JsonPropertyName("detail")] string Detail,
    [property: JsonPropertyName("code")] ErrorCode Code,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("fieldErrors")] IReadOnlyList<FieldValidationError>? FieldErrors = null);
