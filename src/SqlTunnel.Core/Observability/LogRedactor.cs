namespace SqlTunnel.Core.Observability;

using System.Text;
using System.Text.RegularExpressions;
using SqlTunnel.Core.Contracts;

/// <summary>
/// Sanitizes log events and diagnostic strings to prevent leaking secrets,
/// tokens, credentials, connection strings, or SQL payload bytes.
/// </summary>
public static partial class LogRedactor
{
    public const int MaxMessageLength = 1024;
    public const int MaxEventIdLength = 256;
    public const int MaxRouteIdLength = 64;

    private const string RedactedPlaceholder = "[REDACTED]";
    private const string RedactedKeyPlaceholder = "[REDACTED_KEY]";
    private const string RedactedConnectionStringPlaceholder = "[REDACTED_CONNECTION_STRING]";
    private const string RedactedSqlPlaceholder = "[REDACTED_SQL]";
    private const string RedactedBytesPlaceholder = "[REDACTED_BYTES]";

    [GeneratedRegex(
        @"-----BEGIN\s+[A-Z0-9\s]*KEY-----[\s\S]*?-----END\s+[A-Z0-9\s]*KEY-----",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex PemKeyBlockRegex();

    [GeneratedRegex(
        @"\b(Bearer|Basic|Negotiate|NTLM|Digest)\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex AuthSchemeRegex();

    [GeneratedRegex(
        @"(?:Server|Data\s+Source|Network\s+Address|Addr|Address)\s*=[^;\r\n]+(?:\s*;\s*(?:Database|Initial\s+Catalog|User\s*Id|UID|Password|PWD|Integrated\s+Security|Trusted_Connection|Encrypt|TrustServerCertificate|HostNameInCertificate|Application\s+Name|MultiSubnetFailover|Persist\s+Security\s+Info)\s*=[^;\r\n]*)+;?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ConnectionStringRegex();

    [GeneratedRegex(
        @"(""(?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|private_?key|passphrase|credential|connection_?string|shared_?access_?key)|authorization|cookie|set-cookie|sas|sig|sql|query|command_?text|payload|tds|raw_?bytes)""\s*:\s*)""(?:\\.|[^""\\])*""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex JsonSecretFieldRegex();

    [GeneratedRegex(
        @"((?:^|[\s;,&?({\[])(?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|private_?key|passphrase|credential|connection_?string|shared_?access_?key)|authorization|cookie|set-cookie|sas|sig|user\s*id|uid|sql|query|command_?text|payload|tds|raw_?bytes)\s*[=:]\s*)(?:""[^""]*""|'[^']*'|[^\s;,&)}\]]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(
        @"\b(?:SELECT\s+(?:TOP\s+\d+\s+|DISTINCT\s+)?[\w*\[\].,\s]+\s+FROM\s+[\w\[\].]+|INSERT\s+INTO\s+[\w\[\].]+|UPDATE\s+[\w\[\].]+\s+SET\s+|DELETE\s+FROM\s+[\w\[\].]+|MERGE\s+INTO\s+[\w\[\].]+|EXEC(?:UTE)?\s+(?:sp_|xp_)?[\w\[\].]+|DROP\s+(?:TABLE|DATABASE|PROCEDURE|VIEW|USER|LOGIN)\s+[\w\[\].]+|ALTER\s+(?:TABLE|DATABASE|USER|LOGIN)\s+[\w\[\].]+|CREATE\s+(?:TABLE|DATABASE|USER|LOGIN)\s+[\w\[\].]+)[^\r\n]*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex SqlStatementRegex();

    [GeneratedRegex(
        @"\b0x[0-9A-Fa-f]{16,}\b|(?:[0-9A-Fa-f]{2}\s+){7,}[0-9A-Fa-f]{2}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex HexBytesDumpRegex();

    /// <summary>
    /// Redacts secret-like fields, tokens, passwords, connection strings, PEM keys, and SQL payloads from arbitrary text.
    /// </summary>
    public static string Redact(string? input, int maxLength = MaxMessageLength)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        string sanitized = PemKeyBlockRegex().Replace(input, RedactedKeyPlaceholder);
        sanitized = ConnectionStringRegex().Replace(sanitized, RedactedConnectionStringPlaceholder);
        sanitized = AuthSchemeRegex().Replace(sanitized, "$1 " + RedactedPlaceholder);
        sanitized = JsonSecretFieldRegex().Replace(sanitized, "$1\"" + RedactedPlaceholder + "\"");
        sanitized = KeyValueSecretRegex().Replace(sanitized, "$1" + RedactedPlaceholder);
        sanitized = SqlStatementRegex().Replace(sanitized, RedactedSqlPlaceholder);
        sanitized = HexBytesDumpRegex().Replace(sanitized, RedactedBytesPlaceholder);

        sanitized = StripControlCharacters(sanitized);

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
