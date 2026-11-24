namespace SqlTunnel.Client.Cli;

using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Security;

/// <summary>
/// Idempotent Windows Service installer and uninstaller for <c>SqlTunnel.Client.exe</c>
/// (<c>WIN-02</c>, <c>WIN-04</c>, <c>WIN-07-T02</c>).
/// </summary>
public static class WindowsServiceInstaller
{
    public const int MinimumWindowsBuild = 14393;

    public static async Task<int> InstallAsync(
        ClientCliOptions cli,
        ClientPaths paths,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            stderr.WriteLine("Windows Service installation is only supported on Windows hosts.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        if (cli.Portable)
        {
            stderr.WriteLine("--install cannot be combined with --portable.");
            return (int)CliExitCode.UsageOrValidation;
        }

        if (!IsAdministrator())
        {
            stderr.WriteLine("Administrator privileges are required to install the SQL Tunnel Client Windows Service. No changes were made.");
            return (int)CliExitCode.AccessDenied;
        }

        if (Environment.OSVersion.Version.Build < MinimumWindowsBuild)
        {
            stderr.WriteLine($"Unsupported Windows build {Environment.OSVersion.Version.Build}. Minimum required build is {MinimumWindowsBuild}.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        if (RuntimeInformation.OSArchitecture != Architecture.X64)
        {
            stderr.WriteLine($"Unsupported OS architecture {RuntimeInformation.OSArchitecture}. Only win-x64 is supported.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        string? sourceConfig = paths.ExplicitConfigPath;
        string targetSettingsPath = Path.Combine(paths.DataRoot, "settings.json");
        string? effectiveConfig = !string.IsNullOrWhiteSpace(sourceConfig)
            ? sourceConfig
            : (File.Exists(targetSettingsPath)
                ? targetSettingsPath
                : (File.Exists(Path.Combine(paths.DataRoot, AtomicFileConfigStore.ActiveConfigFileName))
                    ? Path.Combine(paths.DataRoot, AtomicFileConfigStore.ActiveConfigFileName)
                    : null));

        ClientConfig? parsedClient = null;
        if (!string.IsNullOrWhiteSpace(sourceConfig) && !File.Exists(sourceConfig))
        {
            stderr.WriteLine($"Specified configuration file was not found: '{sourceConfig}'. No changes were made.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        if (!string.IsNullOrWhiteSpace(effectiveConfig) && File.Exists(effectiveConfig))
        {
            byte[] cfgBytes = await File.ReadAllBytesAsync(effectiveConfig, cancellationToken).ConfigureAwait(false);
            var validator = new ConfigValidator();
            ConfigValidationResult validation = validator.ValidateJson(
                cfgBytes,
                TunnelRole.Client,
                out TunnelConfig? parsed,
                new ConfigValidationContext(ClientConfigStore.SupportedClientCapabilities, RequireLocalTrustAccepted: false));

            if (!validation.IsValid || parsed is not ClientConfig client)
            {
                stderr.WriteLine("Configuration validation failed; service installation aborted without changes:");
                foreach (FieldValidationError err in validation.FieldErrors)
                {
                    stderr.WriteLine($"  - {err.Field}: {err.Message}");
                }

                return (int)CliExitCode.InstallOrUpgradeFailure;
            }

            parsedClient = client;
        }

        bool serviceAlreadyRunning = IsServiceCurrentlyRunning(paths.ServiceName);
        if (parsedClient is not null && !serviceAlreadyRunning)
        {
            if (!CheckLocalPortsAvailable(parsedClient, out string? occupiedDetail))
            {
                stderr.WriteLine(occupiedDetail);
                return (int)CliExitCode.InstallOrUpgradeFailure;
            }

            WarnIfCertificatesMissing(parsedClient, stderr);
        }

        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            stderr.WriteLine("Unable to determine SqlTunnel.Client executable path.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        string serviceAccount = $"NT SERVICE\\{paths.ServiceName}";

        try
        {
            Directory.CreateDirectory(paths.DataRoot);
            Directory.CreateDirectory(paths.LogsDirectory);
            Directory.CreateDirectory(paths.AuditDirectory);

            if (!string.IsNullOrWhiteSpace(sourceConfig) &&
                File.Exists(sourceConfig) &&
                !File.Exists(targetSettingsPath))
            {
                File.Copy(sourceConfig, targetSettingsPath, overwrite: false);
            }

            string binPath = $"\"{exePath}\" --config \"{targetSettingsPath}\" --data-root \"{paths.DataRoot}\"";
            bool exists = ServiceExists(paths.ServiceName);
            string verb = exists ? "config" : "create";

            int scExit = await RunScAsync(
                [
                    verb,
                    paths.ServiceName,
                    "binPath=", binPath,
                    "start=", "delayed-auto",
                    "obj=", serviceAccount,
                    "DisplayName=", $"SQL Tunnel Client ({paths.InstanceId})"
                ],
                stderr,
                cancellationToken).ConfigureAwait(false);

            if (scExit != 0)
            {
                return (int)CliExitCode.InstallOrUpgradeFailure;
            }

            _ = await RunScAsync(["sidtype", paths.ServiceName, "unrestricted"], stderr, cancellationToken).ConfigureAwait(false);
            _ = await RunScAsync(["description", paths.ServiceName, $"SQL Tunnel Gateway v2 Client service (instance '{paths.InstanceId}')."], stderr, cancellationToken).ConfigureAwait(false);

            int failExit = await RunScAsync(
                ["failure", paths.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/60000"],
                stderr,
                cancellationToken).ConfigureAwait(false);

            if (failExit != 0)
            {
                return (int)CliExitCode.InstallOrUpgradeFailure;
            }

            _ = await RunScAsync(["failureflag", paths.ServiceName, "1"], stderr, cancellationToken).ConfigureAwait(false);

            ApplyRestrictedDirectoryAcl(paths.DataRoot, serviceAccount);
            ApplyRestrictedDirectoryAcl(paths.LogsDirectory, serviceAccount);
            ApplyRestrictedDirectoryAcl(paths.AuditDirectory, serviceAccount);

            var eventSink = new WindowsEventLogSink(WindowsEventLogSink.DefaultEventSource, isPortable: false);
            _ = eventSink.TryEnsureEventSourceRegistered();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stderr.WriteLine($"Service installation failed: {ex.Message}");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        stdout.WriteLine($"SQL Tunnel Client service '{paths.ServiceName}' installed/updated successfully (dataRoot='{paths.DataRoot}').");
        return (int)CliExitCode.Success;
    }

    public static async Task<int> UninstallAsync(
        ClientCliOptions cli,
        ClientPaths paths,
        TextWriter stdout,
        TextWriter stderr,
        TextReader stdin,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            stderr.WriteLine("Windows Service uninstallation is only supported on Windows hosts.");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        if (!IsAdministrator())
        {
            stderr.WriteLine("Administrator privileges are required to uninstall the SQL Tunnel Client Windows Service. No changes were made.");
            return (int)CliExitCode.AccessDenied;
        }

        if (cli.Purge && !cli.ConfirmYes)
        {
            if (Console.IsInputRedirected)
            {
                stderr.WriteLine("--uninstall --purge requires explicit confirmation (--yes).");
                return (int)CliExitCode.UsageOrValidation;
            }

            stdout.Write($"Purge configuration, audit, and diagnostic logs at '{paths.DataRoot}'? Type 'yes' to confirm: ");
            string? answer = await stdin.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (!string.Equals(answer?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
            {
                stderr.WriteLine("Purge cancelled by operator.");
                return (int)CliExitCode.UsageOrValidation;
            }
        }

        try
        {
            if (ServiceExists(paths.ServiceName))
            {
                using (var controller = new ServiceController(paths.ServiceName))
                {
                    if (controller.Status != ServiceControllerStatus.Stopped &&
                        controller.Status != ServiceControllerStatus.StopPending)
                    {
                        controller.Stop();
                    }

                    controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
                }

                int deleteExit = await RunScAsync(["delete", paths.ServiceName], stderr, cancellationToken).ConfigureAwait(false);
                if (deleteExit != 0)
                {
                    return (int)CliExitCode.InstallOrUpgradeFailure;
                }

                stdout.WriteLine($"Removed Windows Service '{paths.ServiceName}'.");
            }
            else
            {
                stdout.WriteLine($"Windows Service '{paths.ServiceName}' is not registered; nothing to remove.");
            }

            if (cli.Purge && Directory.Exists(paths.DataRoot))
            {
                Directory.Delete(paths.DataRoot, recursive: true);
                stdout.WriteLine($"Purged client data root '{paths.DataRoot}'.");
            }
            else
            {
                stdout.WriteLine($"Retained client data root '{paths.DataRoot}'. Certificates and unrelated rules were left untouched.");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stderr.WriteLine($"Service uninstallation failed: {ex.Message}");
            return (int)CliExitCode.InstallOrUpgradeFailure;
        }

        return (int)CliExitCode.Success;
    }

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return IsWindowsAdministrator();
    }

    [SupportedOSPlatform("windows")]
    private static bool IsWindowsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    [SupportedOSPlatform("windows")]
    private static bool ServiceExists(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            _ = sc.Status;
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsServiceCurrentlyRunning(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            return sc.Status == ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool CheckLocalPortsAvailable(ClientConfig config, out string? error)
    {
        IPEndPoint[] active = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
        var endpoints = new List<(IPAddress Ip, int Port)>();

        if (config.Management.Enabled && IPAddress.TryParse(config.Management.BindAddress, out IPAddress? mgmtIp))
        {
            endpoints.Add((mgmtIp, config.Management.Port));
        }

        if (config.LocalTrustAccepted)
        {
            foreach (MappingConfig mapping in config.Mappings)
            {
                if (mapping.Enabled && IPAddress.TryParse(mapping.BindAddress, out IPAddress? mapIp))
                {
                    endpoints.Add((mapIp, mapping.LocalPort));
                }
            }
        }

        foreach ((IPAddress ip, int port) in endpoints)
        {
            bool occupied = active.Any(l =>
                l.Port == port &&
                (l.Address.Equals(ip) || l.Address.Equals(IPAddress.Any) || l.Address.Equals(IPAddress.IPv6Any)));

            if (occupied)
            {
                error = $"TCP endpoint {ip}:{port} is already occupied by another process. Choose an approved free local port.";
                return false;
            }
        }

        error = null;
        return true;
    }

    private static void WarnIfCertificatesMissing(ClientConfig config, TextWriter stderr)
    {
        foreach (ProfileConfig profile in config.Profiles)
        {
            if (WindowsCertificateInventory.TryNormalizeSha256(profile.Certificate.FingerprintSha256, out string normalized))
            {
                using var cert = WindowsCertificateStoreReader.Instance.FindBySha256Fingerprint(profile.Certificate.Store, normalized);
                if (cert is null)
                {
                    stderr.WriteLine($"Warning: Configured certificate '{normalized}' was not found in '{profile.Certificate.Store}\\My'. Provision certificate and key ACL before starting.");
                }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyRestrictedDirectoryAcl(string path, string serviceAccount)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        security.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new NTAccount(serviceAccount), FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));

        new DirectoryInfo(path).SetAccessControl(security);
    }

    private static async Task<int> RunScAsync(
        string[] args,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo("sc.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using Process process = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start sc.exe.");
        string output = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        string errOut = await process.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            stderr.WriteLine($"sc.exe {args[0]} failed (exit {process.ExitCode}): {output} {errOut}".Trim());
        }

        return process.ExitCode;
    }
}
