namespace SqlTunnel.Gateway.Hosting;

using SqlTunnel.Core.Configuration.Models;

public static class GatewayCapabilities
{
    public static readonly FeaturesConfig Supported = new(
        MultipleGateways: false,
        WebSocket: true,
        NetworkChangeMonitoring: true,
        Ipv6: true,
        Drain: true,
        RouteQuota: true,
        ProductionProtection: true,
        CertificateAlerts: true,
        ProfileImportExport: true,
        CircuitBreaker: true,
        PeriodicProbes: true,
        ConnectionStrings: false,
        MarsQualified: false,
        Tray: false,
        SupportBundle: true,
        OfflineUpgrade: false,
        AuditExport: true,
        SecondaryGateway: false);
}

public sealed record GatewayPaths(
    string DataRoot,
    string? SeedConfigPath,
    string LogsDirectory,
    string AuditDirectory)
{
    public static string GetDefaultDataRoot(bool consoleMode, string? instanceId = null)
    {
        string baseRoot = consoleMode
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        if (string.IsNullOrWhiteSpace(baseRoot))
        {
            baseRoot = AppContext.BaseDirectory;
        }

        string folderName = string.IsNullOrWhiteSpace(instanceId) || string.Equals(instanceId, "default", StringComparison.Ordinal)
            ? "Gateway"
            : $"Gateway-{instanceId}";

        return Path.GetFullPath(Path.Combine(baseRoot, "SqlTunnel", folderName));
    }

    public static GatewayPaths Resolve(string? configPath, string? dataRoot, bool consoleMode, string? instanceId = null)
    {
        string? fullConfigPath = string.IsNullOrWhiteSpace(configPath)
            ? null
            : Path.GetFullPath(configPath);

        string resolvedDataRoot = !string.IsNullOrWhiteSpace(dataRoot)
            ? Path.GetFullPath(dataRoot)
            : GetDefaultDataRoot(consoleMode, instanceId);

        return new GatewayPaths(
            DataRoot: resolvedDataRoot,
            SeedConfigPath: fullConfigPath,
            LogsDirectory: Path.Combine(resolvedDataRoot, "logs"),
            AuditDirectory: Path.Combine(resolvedDataRoot, "audit"));
    }
}
