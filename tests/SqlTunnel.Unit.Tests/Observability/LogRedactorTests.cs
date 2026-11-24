namespace SqlTunnel.Unit.Tests.Observability;

using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using Xunit;

public sealed class LogRedactorTests
{
    [Theory]
    [InlineData("Login failed with Password=SuperSecretPassword123! on server", "SuperSecretPassword123!")]
    [InlineData("Auth error pwd='my-quoted-password' user=admin", "my-quoted-password")]
    [InlineData("Config json {\"db_password\": \"HiddenPass99\"}", "HiddenPass99")]
    [InlineData("Header Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9")]
    [InlineData("Token leaked X-CSRF-Token: csrf_secret_token_987654", "csrf_secret_token_987654")]
    [InlineData("Conn failed Server=tcp:sql-prod.internal,1433;Database=Payroll;User Id=sa;Password=TopSecret!;Encrypt=True;", "TopSecret!")]
    [InlineData("Conn failed Data Source=sql01;Initial Catalog=Master;Integrated Security=True;", "Initial Catalog=Master")]
    [InlineData("Key dump -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA123456")]
    [InlineData("Executed SELECT TOP 10 CreditCard FROM dbo.Payments WHERE Id = 42", "CreditCard FROM dbo.Payments")]
    [InlineData("Executed INSERT INTO dbo.Users (Name, Hash) VALUES ('alice', 'xyz')", "dbo.Users")]
    [InlineData("Executed UPDATE dbo.Accounts SET Balance = 999 WHERE Id = 1", "Balance = 999")]
    [InlineData("Executed DELETE FROM dbo.AuditEvents WHERE Id > 0", "dbo.AuditEvents")]
    [InlineData("Executed EXEC sp_configure 'show advanced options', 1", "sp_configure")]
    [InlineData("TDS payload 0x1201002f0000010000001a0006010020", "0x1201002f0000010000001a0006010020")]
    [InlineData("Hex bytes 12 01 00 2F 00 00 01 00 0A 0B", "12 01 00 2F 00 00 01 00 0A 0B")]
    public void Redact_RemovesSecretsConnectionStringsTokensAndSqlPayloads(string input, string forbiddenSubstring)
    {
        string sanitized = LogRedactor.Redact(input);

        Assert.DoesNotContain(forbiddenSubstring, sanitized, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Redact_PreservesCorrelationIdsRouteIdsAndSha256Fingerprints()
    {
        string fingerprint = "A1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0123456789ABCDEF0";
        Guid correlationId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        string input = $"Route prod-sql-01 handshake ok correlationId={correlationId} fingerprint={fingerprint} code=TARGET_REFUSED";

        string sanitized = LogRedactor.Redact(input);

        Assert.Contains("prod-sql-01", sanitized, StringComparison.Ordinal);
        Assert.Contains(correlationId.ToString(), sanitized, StringComparison.Ordinal);
        Assert.Contains(fingerprint, sanitized, StringComparison.Ordinal);
        Assert.Contains("TARGET_REFUSED", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void Redact_TruncatesLongMessagesAndStripsControlChars()
    {
        string input = "line1\r\nline2\t\0" + new string('x', 2000);

        string sanitized = LogRedactor.Redact(input);

        Assert.Equal(LogRedactor.MaxMessageLength, sanitized.Length);
        Assert.EndsWith("...", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', sanitized);
        Assert.DoesNotContain('\r', sanitized);
        Assert.DoesNotContain('\0', sanitized);
    }

    [Fact]
    public void RedactRecord_NormalizesTimestampAndSanitizesFields()
    {
        var localTime = new DateTimeOffset(2026, 11, 24, 10, 0, 0, TimeSpan.FromHours(-5));
        Guid cid = Guid.NewGuid();
        var raw = new LogEventRecord(
            localTime,
            "conn.fail token=secret123",
            LogSeverity.Error,
            "Target refused for SELECT * FROM dbo.SecretTable",
            "prod-db-01",
            cid,
            ErrorCode.TargetRefused);

        LogEventRecord sanitized = LogRedactor.RedactRecord(raw, DateTimeOffset.UtcNow, sequenceNumber: 42);

        Assert.Equal(TimeSpan.Zero, sanitized.Timestamp.Offset);
        Assert.Equal(localTime.ToUniversalTime(), sanitized.Timestamp);
        Assert.Equal(42, sanitized.SequenceNumber);
        Assert.DoesNotContain("secret123", sanitized.EventId, StringComparison.Ordinal);
        Assert.DoesNotContain("dbo.SecretTable", sanitized.Message, StringComparison.Ordinal);
        Assert.Equal("prod-db-01", sanitized.RouteId);
        Assert.Equal(cid, sanitized.CorrelationId);
        Assert.Equal(ErrorCode.TargetRefused, sanitized.ErrorCode);
    }
}
