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
        @"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        PatternOptions)]
    private static partial Regex PrivateKeyPemRegex();

    [GeneratedRegex(
        @"\b(?:Server|Data Source|Address|Addr|Network Address)\s*=[^;\r\n""']*(?:;[^;\r\n""']*)*;\s*(?:Database|Initial Catalog|User\s*ID|Uid|Password|Pwd|Integrated Security|Trusted_Connection)\s*=[^;\r\n""']*(?:;[^;\r\n""']*)*",
        PatternOptions)]
    private static partial Regex ConnectionStringRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:Password|Pwd|Pass|Passphrase|PrivateKey|Private_Key|ClientSecret|Client_Secret|Secret|AccessKey|ApiKey|SasToken|CertPassword|PfxPassword|EncryptionKey|ConnectionString|CsrfToken|X-CSRF-Token|X-XSRF-Token|AccessToken|RefreshToken|Token)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^;\s,&\r\n]+)",
        PatternOptions)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(
        @"(?<prefix>""(?:password|pwd|pass|passphrase|privateKey|clientSecret|secret|accessKey|apiKey|sasToken|certPassword|pfxPassword|encryptionKey|connectionString|csrfToken|x-csrf-token|x-xsrf-token|authorization|cookie|set-cookie|token|accessToken|refreshToken|sqlPayload|query|queryText|commandText|tdsPayload)""\s*:\s*"")(?:\\.|[^""\\])*""",
        PatternOptions)]
    private static partial Regex JsonSecretPropertyRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:Authorization|Proxy-Authorization|X-CSRF-Token|X-XSRF-Token|Cookie|Set-Cookie)\s*:\s*)[^\r\n]+",
        PatternOptions)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:Bearer|Negotiate|Basic|NTLM)\s+)[A-Za-z0-9\-._~+/]+=*",
        PatternOptions)]
    private static partial Regex AuthSchemeTokenRegex();

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(
        @"(?<prefix>\b(?:sqlPayload|sql|query|queryText|commandText|tdsPayload)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\r\n;]+)",
        PatternOptions)]
    private static partial Regex SqlFieldRegex();

    [GeneratedRegex(
        @"\b(?:SELECT\s+[\s\S]+?\s+FROM\s+\S+|INSERT\s+INTO\s+\S+[\s\S]*|UPDATE\s+\S+\s+SET\s+\S+[\s\S]*|DELETE\s+FROM\s+\S+[\s\S]*|EXEC(?:UTE)?\s+(?:sp_|xp_|dbo\.|[a-zA-Z0-9_]+\s+@)[\s\S]*|(?:CREATE|ALTER|DROP)\s+(?:TABLE|DATABASE|PROCEDURE|PROC|VIEW|INDEX|USER|LOGIN)\s+\S+[\s\S]*)",
        PatternOptions)]
    private static partial Regex RawSqlStatementRegex();

    [GeneratedRegex(
        @"\b0x[0-9a-fA-F]{32,}\b",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex TdsHexPayloadRegex();

    [return: NotNullIfNotNull(nameof(input))]
    public static string? Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        string result = PrivateKeyPemRegex().Replace(input, RedactedPrivateKeyPlaceholder);
        result = ConnectionStringRegex().Replace(result, RedactedConnectionStringPlaceholder);
        result = JsonSecretPropertyRegex().Replace(result, $"${{prefix}}{RedactedPlaceholder}\"");
        result = AuthHeaderRegex().Replace(result, $"${{prefix}}{RedactedPlaceholder}");
        result = AuthSchemeTokenRegex().Replace(result, $"${{prefix}}{RedactedPlaceholder}");
        result = KeyValueSecretRegex().Replace(result, $"${{prefix}}{RedactedPlaceholder}");
        result = JwtRegex().Replace(result, RedactedPlaceholder);
        result = SqlFieldRegex().Replace(result, $"${{prefix}}{RedactedSqlPayloadPlaceholder}");
        result = RawSqlStatementRegex().Replace(result, RedactedSqlPayloadPlaceholder);
        result = TdsHexPayloadRegex().Replace(result, RedactedSqlPayloadPlaceholder);

        return SanitizeControlCharacters(result);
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
