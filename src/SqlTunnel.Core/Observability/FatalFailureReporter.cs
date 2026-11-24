namespace SqlTunnel.Core.Observability;

using System.Text.Json;
using System.Text.Json.Serialization;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public sealed record StartupFailureReport(
    [property: JsonPropertyName("timestampUtc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("role")] TunnelRole Role,
    [property: JsonPropertyName("category")] ErrorCode Category,
    [property: JsonPropertyName("correlationId")] Guid CorrelationId,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("exceptionType")] string? ExceptionType = null);

/// <summary>
/// Reports startup and fatal failures in structured redacted form to stderr and an optional host sink
/// (such as Windows Event Log) even when the management API cannot start (OBS-04).
/// </summary>
public static class FatalFailureReporter
{
    private static readonly JsonSerializerOptions LineOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    public static StartupFailureReport Report(
        TunnelRole role,
        ErrorCode category,
        string message,
        Guid? correlationId = null,
        Exception? exception = null,
        IClock? clock = null,
        TextWriter? stderr = null,
        Action<StartupFailureReport>? platformSink = null)
    {
        IClock effectiveClock = clock ?? SystemClock.Instance;
        TextWriter writer = stderr ?? Console.Error;

        var report = new StartupFailureReport(
            effectiveClock.UtcNow.ToUniversalTime(),
            role,
            category,
            correlationId ?? Guid.NewGuid(),
            LogRedactor.Redact(message),
            exception?.GetType().Name);

        string json = JsonSerializer.Serialize(report, LineOptions);
        writer.WriteLine(json);
        writer.Flush();

        platformSink?.Invoke(report);
        return report;
    }
}
