namespace SqlTunnel.Security.Tests.Identity;

using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Security;
using Xunit;

public sealed class SecretRedactorTests
{
    [Fact]
    public void Redact_StripsPasswordsAndConnectionStrings()
    {
        const string input = "Failed connecting with Server=sql01.internal;Database=ProdDb;User Id=sa;Password=SuperSecret!123;Encrypt=True and Pwd=AnotherSecret";
        string redacted = SecretRedactor.Redact(input);

        Assert.DoesNotContain("SuperSecret!123", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("AnotherSecret", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("ProdDb", redacted, StringComparison.Ordinal);
        Assert.Contains(SecretRedactor.RedactedConnectionStringPlaceholder, redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Redact_StripsPemPrivateKeys()
    {
        const string input =
            "Loaded cert metadata; key=\n" +
            "-----BEGIN RSA PRIVATE KEY-----\n" +
            "MIIEowIBAAKCAQEAsomeSensitivePrivateKeyMaterial\n" +
            "-----END RSA PRIVATE KEY-----\n" +
            "done.";

        string redacted = SecretRedactor.Redact(input);

        Assert.DoesNotContain("someSensitivePrivateKeyMaterial", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", redacted, StringComparison.Ordinal);
        Assert.Contains(SecretRedactor.RedactedPrivateKeyPlaceholder, redacted, StringComparison.Ordinal);
        Assert.Contains("done.", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Redact_StripsCsrfTokensAuthHeadersAndJwts()
    {
        const string input =
            "Headers: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturePartHere\n" +
            "X-CSRF-Token: csrf-secret-token-value-999\n" +
            "{\"csrfToken\":\"json-csrf-123\",\"clientSecret\":\"top-secret-xyz\"}";

        string redacted = SecretRedactor.Redact(input);

        Assert.DoesNotContain("eyJhbGciOi", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("signaturePartHere", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("csrf-secret-token-value-999", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("json-csrf-123", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("top-secret-xyz", redacted, StringComparison.Ordinal);
        Assert.Contains(SecretRedactor.RedactedPlaceholder, redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Redact_StripsRawSqlPayloadsAndTdsHex()
    {
        const string input =
            "sqlPayload=SELECT credit_card, ssn FROM dbo.Customers WHERE id = 42; " +
            "tds=0x1201002F0000010000001A00060100200001020021000103002200040400260001";

        string redacted = SecretRedactor.Redact(input);

        Assert.DoesNotContain("credit_card", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("dbo.Customers", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("0x1201002F", redacted, StringComparison.Ordinal);
        Assert.Contains(SecretRedactor.RedactedSqlPayloadPlaceholder, redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Redact_PreservesSha256FingerprintsAndOrdinaryOperationalMessages()
    {
        string fingerprint = new('A', 64);
        string input = $"Update route prod-sql-1 succeeded for fingerprint={fingerprint} correlationId=1234";

        string redacted = SecretRedactor.Redact(input);

        Assert.Equal(input, redacted);
    }

    [Fact]
    public void Redact_SanitizesAuditAndLogRecords()
    {
        var audit = new AuditEvent(
            EventId: Guid.NewGuid(),
            CorrelationId: Guid.NewGuid(),
            TimestampUtc: DateTimeOffset.UtcNow,
            ActorSid: "S-1-5-21-100",
            Action: "config.committed",
            Target: "route:prod",
            Outcome: "completed",
            Revision: 2,
            ErrorCode: null,
            Detail: "Password=MyLeakyPassword; X-CSRF-Token: SecretCsrf123");

        AuditEvent sanitizedAudit = SecretRedactor.Redact(audit);
        Assert.DoesNotContain("MyLeakyPassword", sanitizedAudit.Detail!, StringComparison.Ordinal);
        Assert.DoesNotContain("SecretCsrf123", sanitizedAudit.Detail!, StringComparison.Ordinal);

        var log = new LogEventRecord(
            Timestamp: DateTimeOffset.UtcNow,
            EventId: "EVT-100",
            Level: LogSeverity.Error,
            Message: "Query failed: SELECT * FROM dbo.Secrets WHERE key='abc'",
            RouteId: "prod-sql",
            CorrelationId: Guid.NewGuid(),
            ErrorCode: ErrorCode.TargetRefused,
            SequenceNumber: 10);

        LogEventRecord sanitizedLog = SecretRedactor.Redact(log);
        Assert.DoesNotContain("dbo.Secrets", sanitizedLog.Message, StringComparison.Ordinal);
        Assert.Equal("prod-sql", sanitizedLog.RouteId);
    }

    [Theory]
    [InlineData("Config json {\"db_password\": \"HiddenPass99\"}", "HiddenPass99")]
    [InlineData("Auth error pwd='my-quoted-password' user=admin", "my-quoted-password")]
    [InlineData("Conn failed Data Source=sql01;Initial Catalog=Master;Integrated Security=True;", "Initial Catalog=Master")]
    [InlineData("Executed UPDATE dbo.Accounts SET Balance = 999 WHERE Id = 1", "Balance = 999")]
    [InlineData("Executed EXEC sp_configure 'show advanced options', 1", "sp_configure")]
    [InlineData("TDS payload 0x1201002f0000010000001a0006010020", "0x1201002f0000010000001a0006010020")]
    [InlineData("Hex bytes 12 01 00 2F 00 00 01 00 0A 0B", "12 01 00 2F 00 00 01 00 0A 0B")]
    public void Redact_SecretRedactorAndLogRedactorShareConsistentRules(string input, string forbiddenSubstring)
    {
        string secretRedacted = SecretRedactor.Redact(input);
        string logRedacted = LogRedactor.Redact(input);

        Assert.DoesNotContain(forbiddenSubstring, secretRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(forbiddenSubstring, logRedacted, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(secretRedacted, logRedacted);
    }
}
