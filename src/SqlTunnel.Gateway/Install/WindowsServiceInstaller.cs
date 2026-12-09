namespace SqlTunnel.Gateway.Install;

using System.Runtime.InteropServices;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Gateway.Cli;
using SqlTunnel.Gateway.Hosting;
using SqlTunnel.Windows.Shared;

public interface IPrivilegeChecker
{
    bool IsAdministrator();
}

public sealed class WindowsPrivilegeChecker : IPrivilegeChecker
{
    public static WindowsPrivilegeChecker Instance { get; } = new();

    public bool IsAdministrator() =>
        WindowsServiceInstallerHelper.IsCurrentProcessAdministrator();
}

public sealed record ScmCommandResult(int ExitCode, string Output);

public interface IScmCommandRunner
{
    ScmCommandResult RunSc(params string[] args);

    bool ServiceExists(string serviceName);

    bool TryStopAndWait(string serviceName, TimeSpan timeout);
}

public sealed class SystemScmCommandRunner : IScmCommandRunner
{
    public static SystemScmCommandRunner Instance { get; } = new();

    public ScmCommandResult RunSc(params string[] args)
    {
        ScmExecutionResult result = WindowsServiceInstallerHelper.RunScSync(args);
        return new ScmCommandResult(result.ExitCode, result.Output);
    }

    public bool ServiceExists(string serviceName) =>
        RunSc("query", serviceName).ExitCode == 0;

    public bool TryStopAndWait(string serviceName, TimeSpan timeout) =>
        WindowsServiceInstallerHelper.TryStopAndWaitViaSc(
            args =>
            {
                ScmCommandResult res = RunSc(args);
                return new ScmExecutionResult(res.ExitCode, res.Output);
            },
            serviceName,
            timeout);
}

public sealed class WindowsServiceInstaller
{
    private readonly IPrivilegeChecker _privilegeChecker;
    private readonly IScmCommandRunner _scm;
    private readonly IConfigValidator _validator;
    private readonly Func<bool> _isWindowsCheck;
    private readonly Func<int> _osBuildProvider;
    private readonly Func<Architecture> _archProvider;
    private readonly Action<string, string>? _aclApplier;

    public WindowsServiceInstaller(
        IPrivilegeChecker? privilegeChecker = null,
        IScmCommandRunner? scm = null,
        IConfigValidator? validator = null,
        Func<bool>? isWindowsCheck = null,
        Func<int>? osBuildProvider = null,
        Func<Architecture>? archProvider = null,
        Action<string, string>? aclApplier = null)
    {
        _privilegeChecker = privilegeChecker ?? WindowsPrivilegeChecker.Instance;
        _scm = scm ?? SystemScmCommandRunner.Instance;
        _validator = validator ?? new ConfigValidator();
        _isWindowsCheck = isWindowsCheck ?? OperatingSystem.IsWindows;
        _osBuildProvider = osBuildProvider ?? (() => Environment.OSVersion.Version.Build);
        _archProvider = archProvider ?? (() => RuntimeInformation.OSArchitecture);
        _aclApplier = aclApplier;
    }

    public CliExitCode Install(GatewayCliOptions options, string executablePath, TextWriter stdout, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        if (!_privilegeChecker.IsAdministrator())
        {
            stderr.WriteLine("ACCESS_DENIED: Administrator privileges are required to install the SQL Tunnel Gateway Windows service. No changes were made.");
            return CliExitCode.AccessDenied;
        }

        if (!WindowsServiceInstallerHelper.IsSupportedWindowsHost(_isWindowsCheck(), _osBuildProvider(), _archProvider()))
        {
            stderr.WriteLine("INSTALL_FAILED: Windows 10 / Windows Server 2016 (build 14393+) x64 is required.");
            return CliExitCode.InstallOrUpgradeFailure;
        }

        string instanceId = options.InstanceId ?? "default";
        if (!WindowsServiceInstallerHelper.InstanceIdRegex().IsMatch(instanceId))
        {
            stderr.WriteLine($"INVALID_CONFIG: Invalid instanceId '{instanceId}'.");
            return CliExitCode.UsageOrValidation;
        }

        string dataRoot = !string.IsNullOrWhiteSpace(options.DataRoot)
            ? Path.GetFullPath(options.DataRoot)
            : GatewayPaths.GetDefaultDataRoot(consoleMode: false, instanceId);

        string targetSettingsPath = Path.Combine(dataRoot, "settings.json");

        if (!string.IsNullOrWhiteSpace(options.ConfigPath))
        {
            string sourceConfig = Path.GetFullPath(options.ConfigPath);
            if (!File.Exists(sourceConfig))
            {
                stderr.WriteLine($"INVALID_CONFIG: Configuration file '{sourceConfig}' was not found.");
                return CliExitCode.UsageOrValidation;
            }

            byte[] bytes = File.ReadAllBytes(sourceConfig);
            ConfigValidationResult validation = _validator.ValidateJson(
                bytes,
                TunnelRole.Gateway,
                out TunnelConfig? parsed,
                new ConfigValidationContext(GatewayCapabilities.Supported));

            if (!validation.IsValid || parsed is not GatewayConfig gw)
            {
                foreach (FieldValidationError err in validation.FieldErrors)
                {
                    stderr.WriteLine($"INVALID_CONFIG {err.Field}: {err.Message}");
                }

                return CliExitCode.UsageOrValidation;
            }

            if (string.IsNullOrWhiteSpace(options.InstanceId))
            {
                instanceId = gw.InstanceId;
                if (string.IsNullOrWhiteSpace(options.DataRoot))
                {
                    dataRoot = GatewayPaths.GetDefaultDataRoot(consoleMode: false, instanceId);
                    targetSettingsPath = Path.Combine(dataRoot, "settings.json");
                }
            }
        }

        string serviceName = ResolveServiceName(options.ServiceName, instanceId);
        string serviceAccount = WindowsServiceInstallerHelper.BuildServiceAccountName(serviceName);

        try
        {
            WindowsServiceInstallerHelper.EnsureDirectoriesCreated(
                dataRoot,
                Path.Combine(dataRoot, "logs"),
                Path.Combine(dataRoot, "audit"),
                Path.Combine(dataRoot, "state"));

            WindowsServiceInstallerHelper.CopySeedConfigIfTargetMissing(options.ConfigPath, targetSettingsPath);

            string binPath = WindowsServiceInstallerHelper.BuildServiceBinaryCommand(executablePath, targetSettingsPath, dataRoot);
            string scStart = string.Equals(options.StartupType, "Automatic", StringComparison.OrdinalIgnoreCase)
                ? "auto"
                : "delayed-auto";

            bool exists = _scm.ServiceExists(serviceName);
            if (exists)
            {
                _ = _scm.TryStopAndWait(serviceName, TimeSpan.FromSeconds(15));
            }

            ScmCommandResult createOrUpdate = _scm.RunSc(
                WindowsServiceInstallerHelper.BuildServiceCreateOrUpdateArgs(
                    exists,
                    serviceName,
                    binPath,
                    scStart,
                    serviceAccount,
                    $"SQL Tunnel Gateway ({instanceId})"));
            if (createOrUpdate.ExitCode != 0)
            {
                string verb = exists ? "update" : "create";
                stderr.WriteLine($"INSTALL_FAILED: Failed to {verb} SCM service '{serviceName}': {createOrUpdate.Output}");
                return CliExitCode.InstallOrUpgradeFailure;
            }

            _ = _scm.RunSc("sidtype", serviceName, "unrestricted");
            _ = _scm.RunSc("description", serviceName, $"SQL Tunnel Gateway v2 service (instance '{instanceId}').");

            ScmCommandResult failure = _scm.RunSc(WindowsServiceInstallerHelper.BuildFailureRecoveryArgs(serviceName));
            if (failure.ExitCode != 0)
            {
                stderr.WriteLine($"INSTALL_FAILED: Failed to configure SCM recovery for '{serviceName}': {failure.Output}");
                return CliExitCode.InstallOrUpgradeFailure;
            }

            _ = _scm.RunSc("failureflag", serviceName, "1");

            ApplyRestrictedDirectoryAcl(dataRoot, serviceAccount);
            _ = new WindowsEventLogSink().TryEnsureSourceRegistered();

            stdout.WriteLine($"Installed SQL Tunnel Gateway service '{serviceName}' (instance '{instanceId}', account '{serviceAccount}').");
            return CliExitCode.Success;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            stderr.WriteLine($"INSTALL_FAILED: {ex.Message}");
            return CliExitCode.InstallOrUpgradeFailure;
        }
    }

    public CliExitCode Uninstall(GatewayCliOptions options, TextWriter stdout, TextWriter stderr, TextReader stdin)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        ArgumentNullException.ThrowIfNull(stdin);

        if (!_privilegeChecker.IsAdministrator())
        {
            stderr.WriteLine("ACCESS_DENIED: Administrator privileges are required to uninstall the SQL Tunnel Gateway Windows service. No changes were made.");
            return CliExitCode.AccessDenied;
        }

        string instanceId = options.InstanceId ?? "default";
        string serviceName = ResolveServiceName(options.ServiceName, instanceId);
        string dataRoot = !string.IsNullOrWhiteSpace(options.DataRoot)
            ? Path.GetFullPath(options.DataRoot)
            : GatewayPaths.GetDefaultDataRoot(consoleMode: false, instanceId);

        if (options.Purge && !options.Force)
        {
            stdout.Write($"Confirm purge of '{dataRoot}' (type YES to confirm): ");
            string? answer = stdin.ReadLine();
            if (!string.Equals(answer?.Trim(), "YES", StringComparison.Ordinal))
            {
                stderr.WriteLine("Purge aborted; confirmation was not provided.");
                return CliExitCode.UsageOrValidation;
            }
        }

        try
        {
            if (_scm.ServiceExists(serviceName))
            {
                _ = _scm.TryStopAndWait(serviceName, TimeSpan.FromSeconds(15));
                ScmCommandResult delete = _scm.RunSc("delete", serviceName);
                if (delete.ExitCode != 0)
                {
                    stderr.WriteLine($"UNINSTALL_FAILED: Failed to delete SCM service '{serviceName}': {delete.Output}");
                    return CliExitCode.InstallOrUpgradeFailure;
                }

                stdout.WriteLine($"Removed SCM service '{serviceName}'.");
            }
            else
            {
                stdout.WriteLine($"SCM service '{serviceName}' was not registered.");
            }

            if (options.Purge && Directory.Exists(dataRoot))
            {
                Directory.Delete(dataRoot, recursive: true);
                stdout.WriteLine($"Purged data directory '{dataRoot}'.");
            }
            else
            {
                stdout.WriteLine($"Preserved data directory '{dataRoot}'.");
            }

            return CliExitCode.Success;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            stderr.WriteLine($"UNINSTALL_FAILED: {ex.Message}");
            return CliExitCode.InstallOrUpgradeFailure;
        }
    }

    public static string ResolveServiceName(string? explicitName, string instanceId) =>
        WindowsServiceInstallerHelper.ResolveServiceName("SqlTunnelGateway", explicitName, instanceId);

    private void ApplyRestrictedDirectoryAcl(string path, string serviceAccount)
    {
        if (_aclApplier is not null)
        {
            _aclApplier(path, serviceAccount);
            return;
        }

        WindowsServiceInstallerHelper.ApplyRestrictedDirectoryAcl(path, serviceAccount);
    }
}
