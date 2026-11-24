namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public interface ICertificateInventory
{
    Task<PagedResult<CertificateMetadata>> ListCertificatesAsync(
        bool includeEligibleLocal,
        int limit = 50,
        string? cursor = null,
        CancellationToken cancellationToken = default);

    Task<CertificateMetadata?> FindByFingerprintAsync(
        CertificateStoreLocation store,
        string fingerprintSha256,
        CancellationToken cancellationToken = default);
}
