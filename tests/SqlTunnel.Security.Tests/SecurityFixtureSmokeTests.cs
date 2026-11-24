namespace SqlTunnel.Security.Tests;

using SqlTunnel.Core.Errors;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class SecurityFixtureSmokeTests
{
    [Fact]
    public void FakePkiFixture_ProducesDistinctFingerprints()
    {
        using var pki = new FakePkiFixture();
        Assert.NotEqual(pki.RootCaFingerprintSha256, pki.ClientAuthFingerprintSha256);
        Assert.Equal(64, pki.ClientAuthFingerprintSha256.Length);
        Assert.Equal(403, ErrorCatalog.Get(ErrorCode.RouteDenied).HttpStatus);
    }
}
