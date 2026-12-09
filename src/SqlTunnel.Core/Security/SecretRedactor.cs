namespace SqlTunnel.Core.Security;

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;
using SqlTunnel.Core.Contracts;

public static partial class SecretRedactor
{
    public const string RedactedPlaceholder = "[REDACTED]";
    public const string RedactedConnectionStringPlaceholder = "[REDACTED:CONNECTION_STRING]";
    public const string RedactedPrivateKeyPlaceholder = "[REDACTED:PRIVATE_KEY]";
    public const string RedactedSqlPayloadPlaceholder = "[REDACTED:SQL_PAYLOAD]";

    private const RegexOptions PatternOptions =
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    [GeneratedRegex(
        @"-----BEGIN\s+[A-Z0-9\s]*KEY-----[\s\S]*?-----END\s+[A-Z0-9\s]*KEY-----",
        PatternOptions)]
    private static partial Regex PrivateKeyPemRegex();

    [GeneratedRegex(
        @"\b(?:Server|Data\s+Source|Network\s+Address|Addr|Address)\s*=[^;\r\n""']+(?:\s*;\s*(?:Database|Initial\s+Catalog|User\s*Id|UID|Password|PWD|Integrated\s+Security|Trusted_Connection|Encrypt|TrustServerCertificate|HostNameInCertificate|Application\s+Name|MultiSubnetFailover|Persist\s+Security\s+Info)\s*=[^;\r\n""']*)+;?",
        PatternOptions)]
    private static partial Regex ConnectionStringRegex();

    [GeneratedRegex(
        @"(?<prefix>""(?:[a-z0-9_.-]*(?:password|passwd|pwd|passphrase|private_?key|client_?secret|secret|access_?key|api_?key|sas_?token|cert_?password|pfx_?password|encryption_?key|connection_?string|shared_?access_?key|csrf_?token|access_?token|refresh_?token|token|credential|sql_?payload|query_?text|command_?text|tds_?payload)|authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token|sas|sig|sql|query|payload|tds|raw_?bytes)""\s*:\s*"")(?:\\.|[^""\\])*""",
        PatternOptions)]
    private static partial Regex JsonSecretPropertyRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:Authorization|Proxy-Authorization|X-CSRF-Token|X-XSRF-Token|Cookie|Set-Cookie)\s*:\s*)[^\r\n]+",
        PatternOptions)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:Bearer|Negotiate|Basic|NTLM|Digest)\s+)[A-Za-z0-9\-._~+/]+=*",
        PatternOptions)]
    private static partial Regex AuthSchemeTokenRegex();

    [GeneratedRegex(
        @"(?<prefix>(?:^|[\s;,&?({\[])(?:[a-z0-9_.-]*(?:password|passwd|pwd|passphrase|private_?key|client_?secret|secret|access_?key|api_?key|sas_?token|cert_?password|pfx_?password|encryption_?key|connection_?string|shared_?access_?key|csrf_?token|access_?token|refresh_?token|token|credential)|pass|authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token|sas|sig|user\s*id|uid)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s;,&)}\]]+)",
        PatternOptions)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]{3,}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:sqlPayload|sql|query|queryText|commandText|tdsPayload|command_text|raw_?bytes|tds)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\r\n;]+)",
        PatternOptions)]
    private static partial Regex SqlFieldRegex();

    [GeneratedRegex(
        @"\b(?:SELECT\s+(?:TOP\s+\d+\s+|DISTINCT\s+)?[\w*\[\].,()\s]+?\s+FROM\s+\S+[^\r\n]*|INSERT\s+INTO\s+\S+[^\r\n]*|UPDATE\s+\S+\s+SET\s+\S+[^\r\n]*|DELETE\s+FROM\s+\S+[^\r\n]*|MERGE\s+INTO\s+\S+[^\r\n]*|EXEC(?:UTE)?\s+(?:sp_|xp_|dbo\.|\[[^\]]+\]|[\w.]+\s+@)[^\r\n]*|(?:CREATE|ALTER|DROP)\s+(?:TABLE|DATABASE|PROCEDURE|PROC|VIEW|INDEX|USER|LOGIN)\s+\S+[^\r\n]*)",
        PatternOptions)]
    private static partial Regex RawSqlStatementRegex();

    [GeneratedRegex(
        @"\b0x[0-9a-fA-F]{16,}\b|(?:[0-9a-fA-F]{2}\s+){7,}[0-9a-fA-F]{2}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex TdsHexPayloadRegex();

    private static readonly (Regex Pattern, string Replacement)[] CanonicalRedactionRules =
    [
        (PrivateKeyPemRegex(), RedactedPrivateKeyPlaceholder),
        (ConnectionStringRegex(), RedactedConnectionStringPlaceholder),
        (JsonSecretPropertyRegex(), $"${{prefix}}{RedactedPlaceholder}\""),
        (AuthHeaderRegex(), $"${{prefix}}{RedactedPlaceholder}"),
        (AuthSchemeTokenRegex(), $"${{prefix}}{RedactedPlaceholder}"),
        (KeyValueSecretRegex(), $"${{prefix}}{RedactedPlaceholder}"),
        (JwtRegex(), RedactedPlaceholder),
        (SqlFieldRegex(), $"${{prefix}}{RedactedSqlPayloadPlaceholder}"),
        (RawSqlStatementRegex(), RedactedSqlPayloadPlaceholder),
        (TdsHexPayloadRegex(), RedactedSqlPayloadPlaceholder)
    ];

    internal static string RedactPatterns(string input)
    {
        string result = input;
        foreach ((Regex pattern, string replacement) in CanonicalRedactionRules)
        {
            result = pattern.Replace(result, replacement);
        }

        return result;
    }

    [return: NotNullIfNotNull(nameof(input))]
    public static string? Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        return SanitizeControlCharacters(RedactPatterns(input));
    }

    public static AuditEvent Redact(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);

        return auditEvent with
        {
            ActorSid = Redact(auditEvent.ActorSid),
            Action = Redact(auditEvent.Action),
            Target = Redact(auditEvent.Target),
            Outcome = Redact(auditEvent.Outcome),
            Detail = auditEvent.Detail is null ? null : Redact(auditEvent.Detail)
        };
    }

    public static LogEventRecord Redact(LogEventRecord logEvent)
    {
        ArgumentNullException.ThrowIfNull(logEvent);

        return logEvent with
        {
            EventId = Redact(logEvent.EventId),
            Message = Redact(logEvent.Message),
            RouteId = logEvent.RouteId is null ? null : Redact(logEvent.RouteId)
        };
    }

    private static string SanitizeControlCharacters(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                return string.Create(value.Length, value, static (span, src) =>
                {
                    for (int i = 0; i < src.Length; i++)
                    {
                        char ch = src[i];
                        span[i] = char.IsControl(ch) ? ' ' : ch;
                    }
                });
            }
        }

        return value;
    }
}
