namespace SqlTunnel.Security.Tests.Management;

using SqlTunnel.Management.Auth;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class CsrfTokenServiceTests
{
    private const string AliceSid = "S-1-5-21-1000-2000-3000-1111";
    private const string BobSid = "S-1-5-21-1000-2000-3000-2222";

    [Fact]
    public void IssueAndValidate_SameIdentityWithinTtl_Succeeds()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string token = service.IssueToken(AliceSid);
        clock.Advance(TimeSpan.FromMinutes(29) + TimeSpan.FromSeconds(59));

        CsrfValidationResult result = service.ValidateToken(token, AliceSid);

        Assert.True(result.IsValid);
        Assert.Equal(CsrfFailureReason.None, result.FailureReason);
    }

    [Fact]
    public void ValidateToken_IssuedToAnotherUser_IsRejected()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string aliceToken = service.IssueToken(AliceSid);
        CsrfValidationResult result = service.ValidateToken(aliceToken, BobSid);

        Assert.False(result.IsValid);
        Assert.Equal(CsrfFailureReason.InvalidSignatureOrIdentity, result.FailureReason);
    }

    [Fact]
    public void ValidateToken_After30MinuteTtl_IsRejectedAsExpired()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string token = service.IssueToken(AliceSid);
        clock.Advance(TimeSpan.FromMinutes(30));

        CsrfValidationResult result = service.ValidateToken(token, AliceSid);

        Assert.False(result.IsValid);
        Assert.Equal(CsrfFailureReason.Expired, result.FailureReason);
    }

    [Fact]
    public void ValidateToken_TamperedPayloadOrSignature_IsRejected()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string token = service.IssueToken(AliceSid);
        // Flip the final character while keeping Base64Url trailing bits valid ('A' and 'E' both have low 2 bits == 0).
        char flipped = token[^1] == 'A' ? 'E' : 'A';
        string tampered = $"{token[..^1]}{flipped}";

        CsrfValidationResult result = service.ValidateToken(tampered, AliceSid);

        Assert.False(result.IsValid);
        Assert.Equal(CsrfFailureReason.InvalidSignatureOrIdentity, result.FailureReason);
    }

    [Fact]
    public void ValidateToken_NonZeroBase64UrlTrailingBitsOrInvalidChars_IsRejectedWithoutThrowing()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string token = service.IssueToken(AliceSid);
        int dotIndex = token.IndexOf('.', StringComparison.Ordinal);
        string payloadPart = token[..dotIndex];
        string tagPart = token[(dotIndex + 1)..];

        // 'B' has low 2 bits == 01, which causes Base64Url.TryDecodeFromChars to throw FormatException for a 32-byte tag.
        string nonZeroTrailingBitsTag = $"{tagPart[..^1]}B";
        CsrfValidationResult trailingResult = service.ValidateToken($"{payloadPart}.{nonZeroTrailingBitsTag}", AliceSid);
        Assert.False(trailingResult.IsValid);
        Assert.Equal(CsrfFailureReason.Malformed, trailingResult.FailureReason);

        string invalidCharTag = $"{tagPart[..^1]}!";
        CsrfValidationResult invalidCharResult = service.ValidateToken($"{payloadPart}.{invalidCharTag}", AliceSid);
        Assert.False(invalidCharResult.IsValid);
        Assert.Equal(CsrfFailureReason.Malformed, invalidCharResult.FailureReason);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("short")]
    [InlineData("not-two-segments")]
    [InlineData("a.b.c")]
    public void ValidateToken_MissingOrMalformed_IsRejected(string? token)
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        CsrfValidationResult result = service.ValidateToken(token, AliceSid);

        Assert.False(result.IsValid);
        Assert.NotEqual(CsrfFailureReason.None, result.FailureReason);
    }

    [Fact]
    public void IssueToken_GeneratesDistinctNoncesPerCall()
    {
        FakeClock clock = new();
        CsrfTokenService service = new(clock);

        string first = service.IssueToken(AliceSid);
        string second = service.IssueToken(AliceSid);

        Assert.NotEqual(first, second);
        Assert.InRange(first.Length, 16, 512);
    }
}
