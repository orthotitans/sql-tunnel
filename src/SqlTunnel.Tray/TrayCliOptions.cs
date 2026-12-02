namespace SqlTunnel.Tray;

using System.Globalization;
using System.Reflection;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Pipe;

public sealed record TrayCliOptions(
    string InstanceId,
    int Port,
    bool PreferPipe,
    bool ShowVersion,
    bool ShowHelp,
    string BindAddress = TrayCliOptions.DefaultBindAddress)
{
    public const string DefaultInstanceId = "default";
    public const int DefaultPort = 8788;
    public const string DefaultBindAddress = "127.0.0.1";

    public static TrayCliOptions Default { get; } = new(
        DefaultInstanceId,
        DefaultPort,
        PreferPipe: false,
        ShowVersion: false,
        ShowHelp: false,
        BindAddress: DefaultBindAddress);

    private string FormattedHost =>
        string.Equals(BindAddress, "::1", StringComparison.Ordinal) ||
        string.Equals(BindAddress, "[::1]", StringComparison.Ordinal)
            ? "[::1]"
            : BindAddress;

    public Uri ManagementUiUri => new($"http://{FormattedHost}:{Port}/", UriKind.Absolute);

    public Uri ManagementApiBaseUri => new($"http://{FormattedHost}:{Port}/api/v1/", UriKind.Absolute);

    public string PipeName => NamedPipeFraming.ValidateAndBuildPipeName(TunnelRole.Client, InstanceId);
}

public sealed record TrayCliParseResult(
    bool IsSuccess,
    TrayCliOptions? Options,
    string? ErrorMessage,
    CliExitCode ExitCode)
{
    public static TrayCliParseResult Success(TrayCliOptions options) =>
        new(true, options, null, CliExitCode.Success);

    public static TrayCliParseResult Failure(string errorMessage) =>
        new(false, null, errorMessage, CliExitCode.UsageOrValidation);
}

public static class TrayCliParser
{
    public static TrayCliParseResult Parse(string[]? args)
    {
        if (args is null || args.Length == 0)
        {
            return TrayCliParseResult.Success(TrayCliOptions.Default);
        }

        string instanceId = TrayCliOptions.DefaultInstanceId;
        int port = TrayCliOptions.DefaultPort;
        string bindAddress = TrayCliOptions.DefaultBindAddress;
        bool preferPipe = false;
        bool showVersion = false;
        bool showHelp = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i] ?? string.Empty;
            if (string.IsNullOrWhiteSpace(arg))
            {
                return TrayCliParseResult.Failure("Empty CLI argument is not allowed.");
            }

            if (string.Equals(arg, "--version", StringComparison.Ordinal) ||
                string.Equals(arg, "-v", StringComparison.Ordinal))
            {
                showVersion = true;
                continue;
            }

            if (string.Equals(arg, "--help", StringComparison.Ordinal) ||
                string.Equals(arg, "-h", StringComparison.Ordinal))
            {
                showHelp = true;
                continue;
            }

            if (string.Equals(arg, "--pipe", StringComparison.Ordinal))
            {
                preferPipe = true;
                continue;
            }

            if (TryReadOptionValue(args, ref i, "--instance", out string? rawInstance, out string? instanceError))
            {
                if (instanceError is not null)
                {
                    return TrayCliParseResult.Failure(instanceError);
                }

                try
                {
                    _ = NamedPipeFraming.ValidateAndBuildPipeName(TunnelRole.Client, rawInstance!);
                }
                catch (ArgumentException ex)
                {
                    return TrayCliParseResult.Failure(ex.Message);
                }

                instanceId = rawInstance!;
                continue;
            }

            if (TryReadOptionValue(args, ref i, "--port", out string? rawPort, out string? portError))
            {
                if (portError is not null)
                {
                    return TrayCliParseResult.Failure(portError);
                }

                if (!int.TryParse(rawPort, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) ||
                    parsedPort is < 1 or > 65535)
                {
                    return TrayCliParseResult.Failure(
                        $"Invalid --port value '{rawPort}'. Port must be an integer between 1 and 65535.");
                }

                port = parsedPort;
                continue;
            }

            if (TryReadOptionValue(args, ref i, "--bind", out string? rawBind, out string? bindError))
            {
                if (bindError is not null)
                {
                    return TrayCliParseResult.Failure(bindError);
                }

                string? normalizedBind = NormalizeLoopbackBindAddress(rawBind);
                if (normalizedBind is null)
                {
                    return TrayCliParseResult.Failure(
                        $"Invalid --bind value '{rawBind}'. Bind address must be strictly '127.0.0.1' or '::1'.");
                }

                bindAddress = normalizedBind;
                continue;
            }

            return TrayCliParseResult.Failure($"Unknown or unsupported option '{arg}'. Use --help for usage.");
        }

        return TrayCliParseResult.Success(new TrayCliOptions(
            instanceId,
            port,
            preferPipe,
            showVersion,
            showHelp,
            bindAddress));
    }

    internal static string? NormalizeLoopbackBindAddress(string? rawBindAddress)
    {
        string? trimmed = rawBindAddress?.Trim();
        if (string.Equals(trimmed, "127.0.0.1", StringComparison.Ordinal))
        {
            return "127.0.0.1";
        }

        if (string.Equals(trimmed, "::1", StringComparison.Ordinal) ||
            string.Equals(trimmed, "[::1]", StringComparison.Ordinal))
        {
            return "::1";
        }

        return null;
    }

    public static string GetVersionString()
    {
        Assembly assembly = typeof(TrayCliParser).Assembly;
        string? infoVersion = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;

        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            int plusIndex = infoVersion.IndexOf('+', StringComparison.Ordinal);
            string cleanVersion = plusIndex > 0 ? infoVersion[..plusIndex] : infoVersion;
            return $"SqlTunnel.Tray {cleanVersion}";
        }

        Version? version = assembly.GetName().Version;
        return $"SqlTunnel.Tray {version?.ToString() ?? "2.0.0"}";
    }

    public static string GetUsageText() =>
        """
        SqlTunnel.Tray — SQL Tunnel Gateway v2 Workstation System Tray Companion

        Usage:
          SqlTunnel.Tray.exe [options]

        Options:
          --instance <id>   Client instance ID (default: default)
          --port <port>     Local Client Management HTTP port (default: 8788)
          --bind <addr>     Local Client Management bind address: 127.0.0.1 or ::1 (default: 127.0.0.1)
          --pipe            Prefer local named pipe (SqlTunnel-Client-<instance>) over HTTP
          --version         Print version and exit
          --help, -h        Show this help text and exit
        """;

    private static bool TryReadOptionValue(
        string[] args,
        ref int index,
        string optionName,
        out string? value,
        out string? error)
    {
        string current = args[index];
        if (string.Equals(current, optionName, StringComparison.Ordinal))
        {
            if (index + 1 >= args.Length)
            {
                value = null;
                error = $"Option '{optionName}' requires a value.";
                return true;
            }

            string next = args[index + 1];
            if (string.IsNullOrWhiteSpace(next) || next.StartsWith("--", StringComparison.Ordinal))
            {
                value = null;
                error = $"Option '{optionName}' requires a non-empty value.";
                return true;
            }

            index++;
            value = next;
            error = null;
            return true;
        }

        string prefix = $"{optionName}=";
        if (current.StartsWith(prefix, StringComparison.Ordinal))
        {
            string inlineValue = current[prefix.Length..];
            if (string.IsNullOrWhiteSpace(inlineValue))
            {
                value = null;
                error = $"Option '{optionName}' requires a non-empty value.";
                return true;
            }

            value = inlineValue;
            error = null;
            return true;
        }

        value = null;
        error = null;
        return false;
    }
}
