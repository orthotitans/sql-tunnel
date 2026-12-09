namespace SqlTunnel.Gateway.Cli;

using System.Reflection;
using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Gateway.Hosting;
using SqlTunnel.Gateway.Install;

public sealed class GatewayCliRunner
{
    private readonly IConfigValidator _validator;
    private readonly AdminPipeCliHandler _adminHandler;
    private readonly WindowsServiceInstaller _installer;

    public GatewayCliRunner(
        IConfigValidator? validator = null,
        AdminPipeCliHandler? adminHandler = null,
        WindowsServiceInstaller? installer = null)
    {
        _validator = validator ?? new ConfigValidator();
        _adminHandler = adminHandler ?? new AdminPipeCliHandler();
        _installer = installer ?? new WindowsServiceInstaller();
    }

    public async Task<CliExitCode> ExecuteAsync(
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        TextReader stdin,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        ArgumentNullException.ThrowIfNull(stdin);

        switch (options.Command)
        {
            case GatewayCommandKind.Version:
                return ExecuteVersion(options, stdout);

            case GatewayCommandKind.Help:
                ExecuteHelp(stdout);
                return CliExitCode.Success;

            case GatewayCommandKind.ValidateConfig:
                return ExecuteValidateConfig(options, stdout, stderr);

            case GatewayCommandKind.Status:
                return await _adminHandler.ExecuteStatusAsync(
                    options,
                    ResolveInstanceId(options),
                    stdout,
                    stderr,
                    cancellationToken).ConfigureAwait(false);

            case GatewayCommandKind.Install:
                {
                    string exePath = Environment.ProcessPath
                        ?? Path.Combine(AppContext.BaseDirectory, "SqlTunnel.Gateway.exe");
                    return _installer.Install(options, exePath, stdout, stderr);
                }

            case GatewayCommandKind.Uninstall:
                return _installer.Uninstall(options, stdout, stderr, stdin);

            case GatewayCommandKind.Admin:
                return await _adminHandler.ExecuteAdminAsync(
                    options,
                    ResolveInstanceId(options),
                    stdout,
                    stderr,
                    cancellationToken).ConfigureAwait(false);

            default:
                stderr.WriteLine("Unsupported CLI command.");
                return CliExitCode.UsageOrValidation;
        }
    }

    public static string GetProductVersion()
    {
        Assembly assembly = typeof(GatewayCliRunner).Assembly;
        AssemblyInformationalVersionAttribute? info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
        if (!string.IsNullOrWhiteSpace(info?.InformationalVersion))
        {
            int plusIdx = info.InformationalVersion.IndexOf('+', StringComparison.Ordinal);
            return plusIdx > 0 ? info.InformationalVersion[..plusIdx] : info.InformationalVersion;
        }

        return assembly.GetName().Version?.ToString(3) ?? "2.0.0";
    }

    private static CliExitCode ExecuteVersion(GatewayCliOptions options, TextWriter stdout)
    {
        string version = GetProductVersion();
        if (options.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { component = "SqlTunnel.Gateway", version }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"SqlTunnel.Gateway {version}");
        }

        return CliExitCode.Success;
    }

    private CliExitCode ExecuteValidateConfig(GatewayCliOptions options, TextWriter stdout, TextWriter stderr)
    {
        GatewayPaths paths = GatewayPaths.Resolve(options.ConfigPath, options.DataRoot, consoleMode: true, options.InstanceId);
        string configFile = ResolveValidateConfigPath(paths);

        if (!File.Exists(configFile))
        {
            string msg = $"Configuration file '{configFile}' was not found.";
            if (options.JsonOutput)
            {
                stdout.WriteLine(JsonSerializer.Serialize(new { valid = false, error = msg }, TunnelJsonOptions.Indented));
            }
            else
            {
                stderr.WriteLine($"INVALID_CONFIG: {msg}");
            }

            return CliExitCode.UsageOrValidation;
        }

        byte[] rawBytes;
        try
        {
            rawBytes = File.ReadAllBytes(configFile);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            stderr.WriteLine($"INVALID_CONFIG: Unable to read configuration file '{configFile}': {ex.Message}");
            return CliExitCode.UsageOrValidation;
        }

        ConfigValidationResult result = _validator.ValidateJson(
            rawBytes,
            TunnelRole.Gateway,
            out TunnelConfig? parsed,
            new ConfigValidationContext(GatewayCapabilities.Supported));

        if (!result.IsValid || parsed is not GatewayConfig gw)
        {
            if (options.JsonOutput)
            {
                stdout.WriteLine(JsonSerializer.Serialize(new
                {
                    valid = false,
                    configPath = configFile,
                    fieldErrors = result.FieldErrors
                }, TunnelJsonOptions.Indented));
            }
            else
            {
                stderr.WriteLine($"INVALID_CONFIG: Configuration '{configFile}' failed validation:");
                foreach (FieldValidationError err in result.FieldErrors)
                {
                    stderr.WriteLine($"  {err.Field}: {err.Message}");
                }
            }

            return CliExitCode.UsageOrValidation;
        }

        if (options.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new
            {
                valid = true,
                configPath = configFile,
                instanceId = gw.InstanceId,
                revision = gw.Revision,
                routes = gw.Routes.Count
            }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Configuration '{configFile}' is valid (instanceId={gw.InstanceId}, revision={gw.Revision}, routes={gw.Routes.Count}).");
        }

        return CliExitCode.Success;
    }

    private static string ResolveValidateConfigPath(GatewayPaths paths)
    {
        if (!string.IsNullOrWhiteSpace(paths.SeedConfigPath))
        {
            return paths.SeedConfigPath;
        }

        string activePath = Path.Combine(paths.DataRoot, "config.json");
        if (File.Exists(activePath))
        {
            return activePath;
        }

        string settingsPath = Path.Combine(paths.DataRoot, "settings.json");
        return File.Exists(settingsPath) ? settingsPath : activePath;
    }

    private static string ResolveInstanceId(GatewayCliOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.InstanceId))
        {
            return options.InstanceId.Trim();
        }

        if (!string.IsNullOrWhiteSpace(options.ConfigPath) &&
            TryReadInstanceIdFromFile(options.ConfigPath, out string? configInstance))
        {
            return configInstance;
        }

        string dataRoot = !string.IsNullOrWhiteSpace(options.DataRoot)
            ? Path.GetFullPath(options.DataRoot)
            : GatewayPaths.GetDefaultDataRoot(consoleMode: false);

        if (TryReadInstanceIdFromFile(Path.Combine(dataRoot, "config.json"), out string? activeInstance) ||
            TryReadInstanceIdFromFile(Path.Combine(dataRoot, "settings.json"), out activeInstance))
        {
            return activeInstance;
        }

        return "default";
    }

    private static bool TryReadInstanceIdFromFile(string path, out string instanceId)
    {
        instanceId = string.Empty;
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(path));
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("instanceId", out JsonElement idEl) &&
                idEl.ValueKind == JsonValueKind.String)
            {
                string? candidate = idEl.GetString();
                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    instanceId = candidate.Trim();
                    return true;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
        }

        return false;
    }

    private static void ExecuteHelp(TextWriter stdout)
    {
        stdout.WriteLine("SQL Tunnel Gateway v2");
        stdout.WriteLine();
        stdout.WriteLine("Usage:");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --console [--config <path>] [--data-root <path>]");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --validate-config [--config <path>] [--data-root <path>] [--json]");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --status [--instance <id>] [--config <path>] [--json]");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --install [--config <path>] [--data-root <path>] [--instance <id>] [--startup-type DelayedAuto|Automatic]");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --uninstall [--data-root <path>] [--instance <id>] [--purge [--force]]");
        stdout.WriteLine("  SqlTunnel.Gateway.exe --version | --help");
        stdout.WriteLine();
        stdout.WriteLine("Local Pipe Administration (admin <subcommand>):");
        stdout.WriteLine("  admin status");
        stdout.WriteLine("  admin config get | set <file> [--revision <n>] [--confirm-production] | validate <file>");
        stdout.WriteLine("  admin routes list [--limit <n>] [--cursor <c>]");
        stdout.WriteLine("  admin routes test <id> | drain <id> [--seconds <n>]");
        stdout.WriteLine("  admin sessions list [--limit <n>] [--cursor <c>] | terminate <id>");
        stdout.WriteLine("  admin certs list [--limit <n>] [--cursor <c>]");
        stdout.WriteLine("  admin logs list [--level <lvl>] [--route <id>] [--from <iso>] [--to <iso>] [--limit <n>] [--cursor <c>]");
        stdout.WriteLine("  admin logs export <dir> [--level <lvl>] [--route <id>] [--from <iso>] [--to <iso>]");
        stdout.WriteLine("  admin support export <zip>");
        stdout.WriteLine("  admin audit export <zip>");
    }
}
