namespace SqlTunnel.Client.Hosting;

using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using SqlTunnel.Client.Cli;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Persistence;

/// <summary>
/// Resolved filesystem, certificate-store, and identity paths for the Client host and CLI.
/// </summary>
public sealed partial record ClientPaths
{
    public const string DefaultInstanceId = "default";

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex InstanceIdRegex();

    public required string InstanceId { get; init; }

    public required string DataRoot { get; init; }

    public required string LogsDirectory { get; init; }

    public required string AuditDirectory { get; init; }

    public string? ExplicitConfigPath { get; init; }

    public required bool IsPortable { get; init; }

    public bool IsConsole { get; init; }

    public string? PortableOwnerSid { get; init; }

    public CertificateStoreLocation DefaultCertificateStore =>
        (IsPortable || IsConsole) ? CertificateStoreLocation.CurrentUser : CertificateStoreLocation.LocalMachine;

    public string ServiceName =>
        string.Equals(InstanceId, DefaultInstanceId, StringComparison.Ordinal)
            ? "SqlTunnelClient"
            : $"SqlTunnelClient-{InstanceId}";

    /// <summary>
    /// Resolves effective paths and instance identifier from CLI options and environment defaults.
    /// </summary>
    public static ClientPaths Resolve(
        ClientCliOptions cli,
        string? localAppDataOverride = null,
        string? programDataOverride = null,
        string? currentUserSidOverride = null)
    {
        ArgumentNullException.ThrowIfNull(cli);

        string instanceId = ResolveInstanceId(cli);
        string dataRoot = ResolveDataRoot(cli, instanceId, localAppDataOverride, programDataOverride);

        string? explicitConfigPath = !string.IsNullOrWhiteSpace(cli.ConfigPath)
            ? Path.GetFullPath(cli.ConfigPath)
            : null;

        string? portableOwnerSid = null;
        if (cli.Portable)
        {
            portableOwnerSid = !string.IsNullOrWhiteSpace(currentUserSidOverride)
                ? currentUserSidOverride
                : ResolveCurrentWindowsUserSid();
        }

        return new ClientPaths
        {
            InstanceId = instanceId,
            DataRoot = dataRoot,
            LogsDirectory = Path.Combine(dataRoot, "logs"),
            AuditDirectory = Path.Combine(dataRoot, "audit"),
            ExplicitConfigPath = explicitConfigPath,
            IsPortable = cli.Portable,
            IsConsole = cli.ConsoleMode,
            PortableOwnerSid = portableOwnerSid
        };
    }

    private static string ResolveDataRoot(
        ClientCliOptions cli,
        string instanceId,
        string? localAppDataOverride,
        string? programDataOverride)
    {
        if (!string.IsNullOrWhiteSpace(cli.DataRoot))
        {
            return Path.GetFullPath(cli.DataRoot);
        }

        string baseFolder = (cli.Portable || cli.ConsoleMode)
            ? (localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))
            : (programDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

        if (string.IsNullOrWhiteSpace(baseFolder))
        {
            baseFolder = AppContext.BaseDirectory;
        }

        string roleFolder = string.Equals(instanceId, DefaultInstanceId, StringComparison.Ordinal)
            ? "Client"
            : $"Client-{instanceId}";

        return Path.GetFullPath(Path.Combine(baseFolder, "SqlTunnel", roleFolder));
    }

    private static string ResolveInstanceId(ClientCliOptions cli)
    {
        if (!string.IsNullOrWhiteSpace(cli.InstanceId))
        {
            return NormalizeInstanceId(cli.InstanceId);
        }

        if (!string.IsNullOrWhiteSpace(cli.ConfigPath) &&
            TryReadInstanceIdFromFile(cli.ConfigPath, out string? configInstance))
        {
            return NormalizeInstanceId(configInstance);
        }

        if (!string.IsNullOrWhiteSpace(cli.DataRoot))
        {
            string activePath = Path.Combine(Path.GetFullPath(cli.DataRoot), AtomicFileConfigStore.ActiveConfigFileName);
            if (TryReadInstanceIdFromFile(activePath, out string? activeInstance))
            {
                return NormalizeInstanceId(activeInstance);
            }
        }

        return DefaultInstanceId;
    }

    private static string NormalizeInstanceId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultInstanceId;
        }

        string trimmed = raw.Trim();
        return InstanceIdRegex().IsMatch(trimmed) ? trimmed : DefaultInstanceId;
    }

    internal static bool TryReadInstanceIdFromFile(string path, out string? instanceId)
    {
        instanceId = null;
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            byte[] bytes = File.ReadAllBytes(path);
            using JsonDocument doc = JsonDocument.Parse(bytes);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("instanceId", out JsonElement el) &&
                el.ValueKind == JsonValueKind.String)
            {
                instanceId = el.GetString();
                return !string.IsNullOrWhiteSpace(instanceId);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return false;
    }

    private static string? ResolveCurrentWindowsUserSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch
        {
            return null;
        }
    }
}
