namespace SqlTunnel.Management.Contracts;

using SqlTunnel.Core.Contracts;

[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false, Inherited = true)]
public sealed class RequiredRoleAttribute(ManagementRole role) : Attribute
{
    public ManagementRole Role { get; } = role;
}

[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false, Inherited = true)]
public sealed class RequiredFeatureAttribute(string featureName) : Attribute
{
    public string FeatureName { get; } = featureName;
}

public static class ManagementFeatureNames
{
    public const string MultipleGateways = "multipleGateways";
    public const string WebSocket = "webSocket";
    public const string NetworkChangeMonitoring = "networkChangeMonitoring";
    public const string Ipv6 = "ipv6";
    public const string Drain = "drain";
    public const string RouteQuota = "routeQuota";
    public const string ProductionProtection = "productionProtection";
    public const string CertificateAlerts = "certificateAlerts";
    public const string ProfileImportExport = "profileImportExport";
    public const string CircuitBreaker = "circuitBreaker";
    public const string PeriodicProbes = "periodicProbes";
    public const string ConnectionStrings = "connectionStrings";
    public const string MarsQualified = "marsQualified";
    public const string Tray = "tray";
    public const string SupportBundle = "supportBundle";
    public const string OfflineUpgrade = "offlineUpgrade";
    public const string AuditExport = "auditExport";
    public const string SecondaryGateway = "secondaryGateway";
}
