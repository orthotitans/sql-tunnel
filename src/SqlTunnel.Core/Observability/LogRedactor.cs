namespace SqlTunnel.Core.Observability;

using System.Text;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Security;

/// <summary>
/// Sanitizes log events and diagnostic strings to prevent leaking secrets,
/// tokens, credentials, connection strings, or SQL payload bytes.
/// </summary>
public static class LogRedactor
{
    public const int MaxMessageLength = 1024;
    public const int MaxEventIdLength = 256;
    public const int MaxRouteIdLength = 64;

    /// <summary>
    /// Redacts secret-like fields, tokens, passwords, connection strings, PEM keys, and SQL payloads from arbitrary text.
    /// </summary>
    public static string Redact(string? input, int maxLength = MaxMessageLength)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        string sanitized = StripControlCharacters(SecretRedactor.RedactPatterns(input));

        if (maxLength > 0 && sanitized.Length > maxLength)
        {
            sanitized = maxLength <= 3
                ? sanitized[..maxLength]
                : string.Concat(sanitized.AsSpan(0, maxLength - 3), "...");
        }

        return sanitized;
    }

    /// <summary>
    /// Returns a sanitized copy of a <see cref="LogEventRecord"/> with normalized UTC timestamp and sequence number.
    /// </summary>
    public static LogEventRecord RedactRecord(LogEventRecord record, DateTimeOffset defaultTimestampUtc, long sequenceNumber)
    {
        DateTimeOffset timestampUtc = record.Timestamp == default
            ? defaultTimestampUtc.ToUniversalTime()
            : record.Timestamp.ToUniversalTime();

        string eventId = Redact(record.EventId, MaxEventIdLength).Trim();
        if (string.IsNullOrEmpty(eventId))
        {
            eventId = "general";
        }

        string message = Redact(record.Message, MaxMessageLength);

        string? routeId = record.RouteId;
        if (routeId is not null)
        {
            routeId = Redact(routeId, MaxRouteIdLength).Trim();
            if (routeId.Length == 0)
            {
                routeId = null;
            }
        }

        return new LogEventRecord(
            timestampUtc,
            eventId,
            record.Level,
            message,
            routeId,
            record.CorrelationId,
            record.ErrorCode,
            sequenceNumber);
    }

    private static string StripControlCharacters(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char ch in value)
        {
            if (ch is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
            }
            else if (!char.IsControl(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }
}
