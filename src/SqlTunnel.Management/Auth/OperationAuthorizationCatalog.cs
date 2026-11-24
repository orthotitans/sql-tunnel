namespace SqlTunnel.Management.Auth;

using System.Collections.Frozen;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Contracts;

public sealed record OperationPolicy(
    string OperationId,
    ManagementRole RequiredRole,
    bool IsMutationOrProbe,
    string? RequiredFeature = null)
{
    public bool IsFeatureEnabled(FeaturesConfig features)
    {
        ArgumentNullException.ThrowIfNull(features);
        return RequiredFeature switch
        {
            null => true,
            ManagementFeatureNames.Drain => features.Drain,
            ManagementFeatureNames.ProfileImportExport => features.ProfileImportExport,
            ManagementFeatureNames.SupportBundle => features.SupportBundle,
            ManagementFeatureNames.AuditExport => features.AuditExport,
            _ => false
        };
    }
}

public static class OperationAuthorizationCatalog
{
    private static readonly FrozenDictionary<string, OperationPolicy> Operations =
        new Dictionary<string, OperationPolicy>(StringComparer.Ordinal)
        {
            [OperationIds.GetStatus] = new(OperationIds.GetStatus, ManagementRole.Operator, false),
            [OperationIds.GetCsrf] = new(OperationIds.GetCsrf, ManagementRole.Operator, false),
            [OperationIds.GetConfigSummary] = new(OperationIds.GetConfigSummary, ManagementRole.Operator, false),
            [OperationIds.GetConfig] = new(OperationIds.GetConfig, ManagementRole.Admin, false),
            [OperationIds.PutConfig] = new(OperationIds.PutConfig, ManagementRole.Admin, true),
            [OperationIds.ValidateConfig] = new(OperationIds.ValidateConfig, ManagementRole.Admin, true),
            [OperationIds.ListRoutes] = new(OperationIds.ListRoutes, ManagementRole.Operator, false),
            [OperationIds.TestRoute] = new(OperationIds.TestRoute, ManagementRole.Operator, true),
            [OperationIds.DrainRoute] = new(OperationIds.DrainRoute, ManagementRole.Admin, true, ManagementFeatureNames.Drain),
            [OperationIds.ListSessions] = new(OperationIds.ListSessions, ManagementRole.Operator, false),
            [OperationIds.TerminateSession] = new(OperationIds.TerminateSession, ManagementRole.Admin, true),
            [OperationIds.ListCertificates] = new(OperationIds.ListCertificates, ManagementRole.Operator, false),
            [OperationIds.ListLogs] = new(OperationIds.ListLogs, ManagementRole.Operator, false),
            [OperationIds.PreviewImport] = new(OperationIds.PreviewImport, ManagementRole.Admin, true, ManagementFeatureNames.ProfileImportExport),
            [OperationIds.ExportProfiles] = new(OperationIds.ExportProfiles, ManagementRole.Admin, false, ManagementFeatureNames.ProfileImportExport),
            [OperationIds.ExportSupport] = new(OperationIds.ExportSupport, ManagementRole.Operator, true, ManagementFeatureNames.SupportBundle),
            [OperationIds.ExportAudit] = new(OperationIds.ExportAudit, ManagementRole.Admin, true, ManagementFeatureNames.AuditExport)
        }.ToFrozenDictionary(StringComparer.Ordinal);

    public static IReadOnlyCollection<OperationPolicy> All => Operations.Values;

    public static bool TryGetPolicy(string? operationId, out OperationPolicy? policy)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            policy = null;
            return false;
        }

        return Operations.TryGetValue(operationId, out policy);
    }

    public static OperationPolicy GetPolicy(string operationId) =>
        TryGetPolicy(operationId, out OperationPolicy? policy) && policy is not null
            ? policy
            : throw new ArgumentOutOfRangeException(nameof(operationId), operationId, "Unknown management operation.");

    public static bool IsAuthorizedForRole(ManagementRole actualRole, ManagementRole requiredRole) =>
        requiredRole switch
        {
            ManagementRole.Operator => actualRole is ManagementRole.Operator or ManagementRole.Admin,
            ManagementRole.Admin => actualRole == ManagementRole.Admin,
            _ => false
        };
}
