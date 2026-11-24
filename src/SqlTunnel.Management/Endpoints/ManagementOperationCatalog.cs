namespace SqlTunnel.Management.Endpoints;

using System.Collections.Frozen;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Contracts;

internal sealed record ManagementOperationSpec(
    string OperationId,
    ManagementRole RequiredRole,
    string? RequiredFeature,
    bool IsMutationOrProbe)
{
    public bool IsFeatureEnabled(FeaturesConfig features) => RequiredFeature switch
    {
        null => true,
        ManagementFeatureNames.Drain => features.Drain,
        ManagementFeatureNames.ProfileImportExport => features.ProfileImportExport,
        ManagementFeatureNames.SupportBundle => features.SupportBundle,
        ManagementFeatureNames.AuditExport => features.AuditExport,
        _ => false
    };
}

internal static class ManagementOperationCatalog
{
    private static readonly ManagementOperationSpec[] Specs =
    [
        new(OperationIds.GetStatus, ManagementRole.Operator, null, false),
        new(OperationIds.GetCsrf, ManagementRole.Operator, null, false),
        new(OperationIds.GetConfigSummary, ManagementRole.Operator, null, false),
        new(OperationIds.GetConfig, ManagementRole.Admin, null, false),
        new(OperationIds.PutConfig, ManagementRole.Admin, null, true),
        new(OperationIds.ValidateConfig, ManagementRole.Admin, null, false),
        new(OperationIds.ListRoutes, ManagementRole.Operator, null, false),
        new(OperationIds.TestRoute, ManagementRole.Operator, null, true),
        new(OperationIds.DrainRoute, ManagementRole.Admin, ManagementFeatureNames.Drain, true),
        new(OperationIds.ListSessions, ManagementRole.Operator, null, false),
        new(OperationIds.TerminateSession, ManagementRole.Admin, null, true),
        new(OperationIds.ListCertificates, ManagementRole.Operator, null, false),
        new(OperationIds.ListLogs, ManagementRole.Operator, null, false),
        new(OperationIds.PreviewImport, ManagementRole.Admin, ManagementFeatureNames.ProfileImportExport, false),
        new(OperationIds.ExportProfiles, ManagementRole.Admin, ManagementFeatureNames.ProfileImportExport, false),
        new(OperationIds.ExportSupport, ManagementRole.Operator, ManagementFeatureNames.SupportBundle, true),
        new(OperationIds.ExportAudit, ManagementRole.Admin, ManagementFeatureNames.AuditExport, true)
    ];

    private static readonly FrozenDictionary<string, ManagementOperationSpec> ByOperationId =
        Specs.ToFrozenDictionary(static s => s.OperationId, StringComparer.Ordinal);

    public static bool TryGet(string operationId, out ManagementOperationSpec? spec) =>
        ByOperationId.TryGetValue(operationId, out spec);
}
