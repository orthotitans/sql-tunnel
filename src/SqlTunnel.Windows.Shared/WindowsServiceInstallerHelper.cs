namespace SqlTunnel.Windows.Shared;

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

internal readonly record struct ScmExecutionResult(int ExitCode, string Output);

internal static partial class WindowsServiceInstallerHelper
{
    public const int MinimumWindowsBuild = 14393;

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    public static partial Regex InstanceIdRegex();

    public static bool IsCurrentProcessAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return IsWindowsAdministrator();
    }

    public static bool IsSupportedWindowsHost(bool isWindows, int osBuild, Architecture architecture) =>
        isWindows && osBuild >= MinimumWindowsBuild && architecture == Architecture.X64;

    public static string ResolveServiceName(string defaultBaseName, string? explicitName, string instanceId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultBaseName);

        if (!string.IsNullOrWhiteSpace(explicitName))
        {
            return explicitName.Trim();
        }

        return string.IsNullOrWhiteSpace(instanceId) || string.Equals(instanceId, "default", StringComparison.Ordinal)
            ? defaultBaseName
            : $"{defaultBaseName}-{instanceId}";
    }

    public static string BuildServiceAccountName(string serviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        return $@"NT SERVICE\{serviceName}";
    }

    public static string BuildServiceBinaryCommand(string executablePath, string settingsPath, string dataRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);

        string fullExe = Path.GetFullPath(executablePath);
        return $"\"{fullExe}\" --config \"{settingsPath}\" --data-root \"{dataRoot}\"";
    }

    public static void EnsureDirectoriesCreated(params string[] directories)
    {
        foreach (string directory in directories)
        {
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }
    }

    public static void CopySeedConfigIfTargetMissing(string? sourceConfigPath, string targetSettingsPath)
    {
        if (string.IsNullOrWhiteSpace(sourceConfigPath))
        {
            return;
        }

        string fullSource = Path.GetFullPath(sourceConfigPath);
        if (File.Exists(fullSource) &&
            !File.Exists(targetSettingsPath) &&
            !string.Equals(fullSource, targetSettingsPath, StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(fullSource, targetSettingsPath, overwrite: false);
        }
    }

    public static string[] BuildServiceCreateOrUpdateArgs(
        bool exists,
        string serviceName,
        string binPath,
        string startupType,
        string serviceAccount,
        string displayName) =>
        [
            exists ? "config" : "create",
            serviceName,
            "binPath=", binPath,
            "start=", startupType,
            "obj=", serviceAccount,
            "DisplayName=", displayName
        ];

    public static string[] BuildFailureRecoveryArgs(string serviceName) =>
        [
            "failure",
            serviceName,
            "reset=", "86400",
            "actions=", "restart/5000/restart/15000/restart/60000"
        ];

    public static void ApplyRestrictedDirectoryAcl(string path, string serviceAccount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceAccount);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        ApplyWindowsDirectoryAcl(path, serviceAccount);
    }

    public static ScmExecutionResult RunScSync(params string[] args)
    {
        ProcessStartInfo psi = CreateScStartInfo(args);
        using Process process = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start sc.exe.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return new ScmExecutionResult(process.ExitCode, string.Concat(stdout, Environment.NewLine, stderr).Trim());
    }

    public static async Task<ScmExecutionResult> RunScAsync(
        IEnumerable<string> args,
        CancellationToken cancellationToken)
    {
        ProcessStartInfo psi = CreateScStartInfo(args);
        using Process process = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start sc.exe.");
        string stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        string stderr = await process.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return new ScmExecutionResult(process.ExitCode, string.Concat(stdout, Environment.NewLine, stderr).Trim());
    }

    public static bool TryStopAndWaitViaSc(
        Func<string[], ScmExecutionResult> runSc,
        string serviceName,
        TimeSpan timeout)
    {
        _ = runSc(["stop", serviceName]);
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            ScmExecutionResult query = runSc(["query", serviceName]);
            if (query.ExitCode != 0 || query.Output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            Thread.Sleep(250);
        }

        return false;
    }

    private static ProcessStartInfo CreateScStartInfo(IEnumerable<string> args)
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

        return psi;
    }

    [SupportedOSPlatform("windows")]
    private static bool IsWindowsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        WindowsPrincipal principal = new(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyWindowsDirectoryAcl(string path, string serviceAccount)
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
}
