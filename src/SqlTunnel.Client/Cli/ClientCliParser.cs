namespace SqlTunnel.Client.Cli;

using System.Globalization;

/// <summary>
/// Top-level command mode selected via the Client CLI.
/// </summary>
public enum ClientCommandKind
{
    RunHost,
    Version,
    Help,
    ValidateConfig,
    Status,
    Install,
    Uninstall,
    Admin
}

/// <summary>
/// Parsed command-line options for <c>SqlTunnel.Client.exe</c>.
/// </summary>
public sealed record ClientCliOptions
{
    public ClientCommandKind Command { get; init; } = ClientCommandKind.RunHost;

    public string? ConfigPath { get; init; }

    public string? DataRoot { get; init; }

    public string? InstanceId { get; init; }

    public bool Portable { get; init; }

    public bool ConsoleMode { get; init; }

    public bool JsonOutput { get; init; }

    public bool Purge { get; init; }

    public bool ConfirmYes { get; init; }

    public long? Revision { get; init; }

    public bool ConfirmProduction { get; init; }

    public int? Limit { get; init; }

    public string? Cursor { get; init; }

    public string? Level { get; init; }

    public string? RouteId { get; init; }

    public string? Since { get; init; }

    public string? Until { get; init; }

    public int? Seconds { get; init; }

    public IReadOnlyList<string> AdminArguments { get; init; } = [];
}

/// <summary>
/// Parses and validates command-line arguments for <c>SqlTunnel.Client.exe</c>.
/// </summary>
public static class ClientCliParser
{
    public static bool TryParse(string[] args, out ClientCliOptions options, out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(args);

        options = new ClientCliOptions();
        errorMessage = null;

        ClientCommandKind? command = null;
        string? configPath = null;
        string? dataRoot = null;
        string? instanceId = null;
        bool portable = false;
        bool consoleMode = false;
        bool jsonOutput = false;
        bool purge = false;
        bool confirmYes = false;
        long? revision = null;
        bool confirmProduction = false;
        int? limit = null;
        string? cursor = null;
        string? level = null;
        string? routeId = null;
        string? since = null;
        string? until = null;
        int? seconds = null;
        List<string> adminArgs = [];
        bool inAdmin = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (string.Equals(arg, "--version", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Version, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--help", StringComparison.Ordinal) ||
                     string.Equals(arg, "-h", StringComparison.Ordinal) ||
                     string.Equals(arg, "-?", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Help, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--validate-config", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.ValidateConfig, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--status", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Status, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--install", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Install, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--uninstall", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Uninstall, out errorMessage))
                {
                    return false;
                }
            }
            else if (!inAdmin && string.Equals(arg, "admin", StringComparison.Ordinal))
            {
                if (!TrySetCommand(ref command, ClientCommandKind.Admin, out errorMessage))
                {
                    return false;
                }

                inAdmin = true;
            }
            else if (string.Equals(arg, "--config", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--config", out configPath, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--data-root", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--data-root", out dataRoot, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--instance", StringComparison.Ordinal) ||
                     string.Equals(arg, "--instance-id", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, arg, out instanceId, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--portable", StringComparison.Ordinal))
            {
                portable = true;
            }
            else if (string.Equals(arg, "--console", StringComparison.Ordinal))
            {
                consoleMode = true;
            }
            else if (string.Equals(arg, "--json", StringComparison.Ordinal))
            {
                jsonOutput = true;
            }
            else if (string.Equals(arg, "--purge", StringComparison.Ordinal))
            {
                purge = true;
            }
            else if (string.Equals(arg, "--yes", StringComparison.Ordinal) ||
                     string.Equals(arg, "--force", StringComparison.Ordinal) ||
                     string.Equals(arg, "-y", StringComparison.Ordinal))
            {
                confirmYes = true;
            }
            else if (string.Equals(arg, "--revision", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--revision", out string? rawRev, out errorMessage))
                {
                    return false;
                }

                if (!long.TryParse(rawRev, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedRev) || parsedRev < 1)
                {
                    errorMessage = $"Invalid --revision value '{rawRev}'. Expected a positive integer.";
                    return false;
                }

                revision = parsedRev;
            }
            else if (string.Equals(arg, "--confirm-production", StringComparison.Ordinal))
            {
                confirmProduction = true;
            }
            else if (string.Equals(arg, "--limit", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--limit", out string? rawLimit, out errorMessage))
                {
                    return false;
                }

                if (!int.TryParse(rawLimit, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedLimit) ||
                    parsedLimit is < 1 or > 200)
                {
                    errorMessage = $"Invalid --limit value '{rawLimit}'. Expected an integer between 1 and 200.";
                    return false;
                }

                limit = parsedLimit;
            }
            else if (string.Equals(arg, "--cursor", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--cursor", out cursor, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--level", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--level", out level, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--route", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--route", out routeId, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--since", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--since", out since, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--until", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--until", out until, out errorMessage))
                {
                    return false;
                }
            }
            else if (string.Equals(arg, "--seconds", StringComparison.Ordinal))
            {
                if (!TryReadOptionValue(args, ref i, "--seconds", out string? rawSec, out errorMessage))
                {
                    return false;
                }

                if (!int.TryParse(rawSec, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSec) ||
                    parsedSec is < 1 or > 3600)
                {
                    errorMessage = $"Invalid --seconds value '{rawSec}'. Expected an integer between 1 and 3600.";
                    return false;
                }

                seconds = parsedSec;
            }
            else if (inAdmin && !arg.StartsWith('-'))
            {
                adminArgs.Add(arg);
            }
            else
            {
                errorMessage = $"Unknown or unexpected argument '{arg}'. Run with --help for usage.";
                return false;
            }
        }

        ClientCommandKind resolvedCommand = command ?? ClientCommandKind.RunHost;

        if (purge && resolvedCommand != ClientCommandKind.Uninstall)
        {
            errorMessage = "--purge can only be used with --uninstall.";
            return false;
        }

        if (consoleMode && resolvedCommand != ClientCommandKind.RunHost)
        {
            errorMessage = "--console cannot be combined with a standalone action command.";
            return false;
        }

        if (resolvedCommand == ClientCommandKind.Admin && adminArgs.Count == 0)
        {
            errorMessage = "admin requires a subcommand. Run with --help for usage.";
            return false;
        }

        options = new ClientCliOptions
        {
            Command = resolvedCommand,
            ConfigPath = configPath,
            DataRoot = dataRoot,
            InstanceId = instanceId,
            Portable = portable,
            ConsoleMode = consoleMode,
            JsonOutput = jsonOutput,
            Purge = purge,
            ConfirmYes = confirmYes,
            Revision = revision,
            ConfirmProduction = confirmProduction,
            Limit = limit,
            Cursor = cursor,
            Level = level,
            RouteId = routeId,
            Since = since,
            Until = until,
            Seconds = seconds,
            AdminArguments = adminArgs
        };

        return true;
    }

    public static string GetHelpText() =>
        """
        SQL Tunnel Client (SqlTunnel.Client.exe)

        Usage:
          SqlTunnel.Client.exe [options]
          SqlTunnel.Client.exe admin <subcommand> [options]

        Host & Lifecycle Options:
          --console                     Run interactively in console mode (Ctrl+C to stop)
          --portable                    Run in portable non-admin user mode (%LocalAppData%, CurrentUser\My)
          --config <path>               Path to client configuration JSON file
          --data-root <path>            Directory for configuration, state, logs, and audit storage
          --instance <id>               Instance identifier (default: "default")
          --validate-config             Validate configuration file without mutating state
          --status                      Query running client status over local named pipe
          --install                     Install/update restricted Windows Service (requires elevation)
          --uninstall [--purge] [--yes] Uninstall Windows Service (retains data unless --purge)
          --version                     Display client version
          --help                        Display this help text
          --json                        Emit JSON output for automation

        Admin Subcommands (over protected local named pipe):
          admin status
          admin config get
          admin config set <file> [--revision <n>] [--confirm-production]
          admin config validate <file>
          admin routes list [--limit <n>] [--cursor <c>]
          admin routes test <id>
          admin routes drain <id> --seconds <n>
          admin sessions list [--limit <n>] [--cursor <c>]
          admin sessions terminate <id>
          admin certs list [--limit <n>] [--cursor <c>]
          admin logs list [--level <lvl>] [--route <id>] [--since <iso>] [--until <iso>] [--limit <n>] [--cursor <c>]
          admin logs export <dir> [--level <lvl>] [--route <id>] [--since <iso>] [--until <iso>]
          admin profiles preview <file>
          admin profiles export <file>
          admin support export <zip>
          admin audit export <zip>
        """;

    private static bool TrySetCommand(ref ClientCommandKind? current, ClientCommandKind next, out string? errorMessage)
    {
        if (current.HasValue)
        {
            errorMessage = "Multiple conflicting commands specified.";
            return false;
        }

        current = next;
        errorMessage = null;
        return true;
    }

    private static bool TryReadOptionValue(
        string[] args,
        ref int index,
        string optionName,
        out string? value,
        out string? errorMessage)
    {
        if (index + 1 >= args.Length || string.IsNullOrWhiteSpace(args[index + 1]))
        {
            value = null;
            errorMessage = $"Option '{optionName}' requires a value.";
            return false;
        }

        index++;
        value = args[index];
        errorMessage = null;
        return true;
    }
}
