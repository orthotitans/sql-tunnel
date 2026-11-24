namespace SqlTunnel.Gateway.Cli;

using System.Globalization;

public static class GatewayCliParser
{
    public static GatewayCliParseResult Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);

        GatewayCommandKind? primaryCommand = null;
        string? configPath = null;
        string? dataRoot = null;
        string? instanceId = null;
        string? serviceName = null;
        string startupType = "DelayedAuto";
        bool purge = false;
        bool force = false;
        bool jsonOutput = false;
        long? expectedRevision = null;
        bool confirmProduction = false;
        int? drainSeconds = null;
        int? limit = null;
        string? cursor = null;
        string? logLevel = null;
        string? routeFilter = null;
        string? fromUtc = null;
        string? toUtc = null;
        List<string> positionals = [];

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.IsNullOrEmpty(arg))
            {
                return GatewayCliParseResult.Fail("Empty command-line argument is not allowed.");
            }

            switch (arg)
            {
                case "--version":
                case "-v":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Version, out string? vErr))
                    {
                        return GatewayCliParseResult.Fail(vErr!);
                    }

                    break;

                case "--help":
                case "-h":
                case "-?":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Help, out string? hErr))
                    {
                        return GatewayCliParseResult.Fail(hErr!);
                    }

                    break;

                case "--console":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.RunConsole, out string? cErr))
                    {
                        return GatewayCliParseResult.Fail(cErr!);
                    }

                    break;

                case "--validate-config":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.ValidateConfig, out string? valErr))
                    {
                        return GatewayCliParseResult.Fail(valErr!);
                    }

                    break;

                case "--status":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Status, out string? stErr))
                    {
                        return GatewayCliParseResult.Fail(stErr!);
                    }

                    break;

                case "--install":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Install, out string? inErr))
                    {
                        return GatewayCliParseResult.Fail(inErr!);
                    }

                    break;

                case "--uninstall":
                    if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Uninstall, out string? unErr))
                    {
                        return GatewayCliParseResult.Fail(unErr!);
                    }

                    break;

                case "--config":
                    if (!TryReadOptionValue(args, ref i, "--config", out configPath, out string? cfgErr))
                    {
                        return GatewayCliParseResult.Fail(cfgErr!);
                    }

                    break;

                case "--data-root":
                    if (!TryReadOptionValue(args, ref i, "--data-root", out dataRoot, out string? drErr))
                    {
                        return GatewayCliParseResult.Fail(drErr!);
                    }

                    break;

                case "--instance":
                case "--instance-id":
                    if (!TryReadOptionValue(args, ref i, arg, out instanceId, out string? instErr))
                    {
                        return GatewayCliParseResult.Fail(instErr!);
                    }

                    break;

                case "--service-name":
                    if (!TryReadOptionValue(args, ref i, arg, out serviceName, out string? svcErr))
                    {
                        return GatewayCliParseResult.Fail(svcErr!);
                    }

                    break;

                case "--startup-type":
                    if (!TryReadOptionValue(args, ref i, arg, out string? parsedStartup, out string? stpErr))
                    {
                        return GatewayCliParseResult.Fail(stpErr!);
                    }

                    if (!string.Equals(parsedStartup, "DelayedAuto", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(parsedStartup, "Automatic", StringComparison.OrdinalIgnoreCase))
                    {
                        return GatewayCliParseResult.Fail($"Invalid --startup-type '{parsedStartup}'. Expected 'DelayedAuto' or 'Automatic'.");
                    }

                    startupType = string.Equals(parsedStartup, "Automatic", StringComparison.OrdinalIgnoreCase)
                        ? "Automatic"
                        : "DelayedAuto";
                    break;

                case "--purge":
                    purge = true;
                    break;

                case "--force":
                case "--yes":
                case "-y":
                    force = true;
                    break;

                case "--json":
                    jsonOutput = true;
                    break;

                case "--revision":
                    if (!TryReadOptionValue(args, ref i, arg, out string? revRaw, out string? revErr))
                    {
                        return GatewayCliParseResult.Fail(revErr!);
                    }

                    if (!long.TryParse(revRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long revVal) || revVal < 1)
                    {
                        return GatewayCliParseResult.Fail($"Invalid --revision value '{revRaw}'. Expected a positive integer.");
                    }

                    expectedRevision = revVal;
                    break;

                case "--confirm-production":
                    confirmProduction = true;
                    break;

                case "--seconds":
                    if (!TryReadOptionValue(args, ref i, arg, out string? secRaw, out string? secErr))
                    {
                        return GatewayCliParseResult.Fail(secErr!);
                    }

                    if (!int.TryParse(secRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int secVal) || secVal is < 1 or > 3600)
                    {
                        return GatewayCliParseResult.Fail($"Invalid --seconds value '{secRaw}'. Expected an integer between 1 and 3600.");
                    }

                    drainSeconds = secVal;
                    break;

                case "--limit":
                    if (!TryReadOptionValue(args, ref i, arg, out string? limRaw, out string? limErr))
                    {
                        return GatewayCliParseResult.Fail(limErr!);
                    }

                    if (!int.TryParse(limRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int limVal) || limVal is < 1 or > 200)
                    {
                        return GatewayCliParseResult.Fail($"Invalid --limit value '{limRaw}'. Expected an integer between 1 and 200.");
                    }

                    limit = limVal;
                    break;

                case "--cursor":
                    if (!TryReadOptionValue(args, ref i, arg, out cursor, out string? curErr))
                    {
                        return GatewayCliParseResult.Fail(curErr!);
                    }

                    break;

                case "--level":
                    if (!TryReadOptionValue(args, ref i, arg, out logLevel, out string? lvlErr))
                    {
                        return GatewayCliParseResult.Fail(lvlErr!);
                    }

                    break;

                case "--route":
                case "--route-id":
                    if (!TryReadOptionValue(args, ref i, arg, out routeFilter, out string? rtErr))
                    {
                        return GatewayCliParseResult.Fail(rtErr!);
                    }

                    break;

                case "--from":
                    if (!TryReadOptionValue(args, ref i, arg, out fromUtc, out string? fromErr))
                    {
                        return GatewayCliParseResult.Fail(fromErr!);
                    }

                    break;

                case "--to":
                    if (!TryReadOptionValue(args, ref i, arg, out toUtc, out string? toErr))
                    {
                        return GatewayCliParseResult.Fail(toErr!);
                    }

                    break;

                default:
                    if (arg.StartsWith('-'))
                    {
                        return GatewayCliParseResult.Fail($"Unknown option '{arg}'. Run with --help for usage.");
                    }

                    positionals.Add(arg);
                    break;
            }
        }

        if (positionals.Count > 0)
        {
            if (!string.Equals(positionals[0], "admin", StringComparison.OrdinalIgnoreCase))
            {
                return GatewayCliParseResult.Fail($"Unexpected argument '{positionals[0]}'. Run with --help for usage.");
            }

            if (!TrySetPrimaryCommand(ref primaryCommand, GatewayCommandKind.Admin, out string? admErr))
            {
                return GatewayCliParseResult.Fail(admErr!);
            }

            return ParseAdminPositionals(
                positionals,
                new GatewayCliOptions
                {
                    Command = GatewayCommandKind.Admin,
                    ConfigPath = configPath,
                    DataRoot = dataRoot,
                    InstanceId = instanceId,
                    ServiceName = serviceName,
                    StartupType = startupType,
                    Purge = purge,
                    Force = force,
                    JsonOutput = jsonOutput,
                    ExpectedRevision = expectedRevision,
                    ConfirmProduction = confirmProduction,
                    DrainSeconds = drainSeconds,
                    Limit = limit,
                    Cursor = cursor,
                    LogLevel = logLevel,
                    RouteFilter = routeFilter,
                    FromUtc = fromUtc,
                    ToUtc = toUtc
                });
        }

        GatewayCommandKind resolvedCommand = primaryCommand ?? GatewayCommandKind.RunService;

        if (purge && resolvedCommand != GatewayCommandKind.Uninstall)
        {
            return GatewayCliParseResult.Fail("--purge is only valid with --uninstall.");
        }

        return GatewayCliParseResult.Ok(new GatewayCliOptions
        {
            Command = resolvedCommand,
            ConfigPath = configPath,
            DataRoot = dataRoot,
            InstanceId = instanceId,
            ServiceName = serviceName,
            StartupType = startupType,
            Purge = purge,
            Force = force,
            JsonOutput = jsonOutput,
            ExpectedRevision = expectedRevision,
            ConfirmProduction = confirmProduction,
            DrainSeconds = drainSeconds,
            Limit = limit,
            Cursor = cursor,
            LogLevel = logLevel,
            RouteFilter = routeFilter,
            FromUtc = fromUtc,
            ToUtc = toUtc
        });
    }

    private static GatewayCliParseResult ParseAdminPositionals(List<string> positionals, GatewayCliOptions baseOptions)
    {
        if (positionals.Count < 2)
        {
            return GatewayCliParseResult.Fail("Missing admin subcommand. Run with --help for usage.");
        }

        string group = positionals[1].ToLowerInvariant();
        if (group == "status")
        {
            return positionals.Count == 2
                ? GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.Status })
                : GatewayCliParseResult.Fail("admin status does not accept extra arguments.");
        }

        if (positionals.Count < 3)
        {
            return GatewayCliParseResult.Fail($"Missing action for 'admin {group}'. Run with --help for usage.");
        }

        string action = positionals[2].ToLowerInvariant();

        switch (group)
        {
            case "config":
                return action switch
                {
                    "get" when positionals.Count == 3 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.ConfigGet }),
                    "set" or "apply" when positionals.Count == 4 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.ConfigSet, TargetPath = positionals[3] }),
                    "validate" when positionals.Count == 4 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.ConfigValidate, TargetPath = positionals[3] }),
                    _ => GatewayCliParseResult.Fail($"Invalid 'admin config' invocation. Expected: get | set <file> | validate <file>.")
                };

            case "routes":
            case "route":
                switch (action)
                {
                    case "list" when positionals.Count == 3:
                        return GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.RoutesList });
                    case "test" when positionals.Count == 4:
                        return GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.RoutesTest, TargetId = positionals[3] });
                    case "drain" when positionals.Count == 4:
                        return GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.RoutesDrain, TargetId = positionals[3] });
                    case "drain" when positionals.Count == 5:
                        if (!int.TryParse(positionals[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out int seconds) ||
                            seconds is < 1 or > 3600)
                        {
                            return GatewayCliParseResult.Fail($"Invalid drain seconds '{positionals[4]}'. Expected an integer between 1 and 3600.");
                        }

                        return GatewayCliParseResult.Ok(baseOptions with
                        {
                            AdminSubcommand = AdminSubcommandKind.RoutesDrain,
                            TargetId = positionals[3],
                            DrainSeconds = seconds
                        });
                    default:
                        return GatewayCliParseResult.Fail("Invalid 'admin routes' invocation. Expected: list | test <id> | drain <id>.");
                }

            case "sessions":
            case "session":
                return action switch
                {
                    "list" when positionals.Count == 3 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.SessionsList }),
                    "terminate" when positionals.Count == 4 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.SessionsTerminate, TargetId = positionals[3] }),
                    _ => GatewayCliParseResult.Fail("Invalid 'admin sessions' invocation. Expected: list | terminate <id>.")
                };

            case "certs":
            case "cert":
            case "certificates":
                return action == "list" && positionals.Count == 3
                    ? GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.CertsList })
                    : GatewayCliParseResult.Fail("Invalid 'admin certs' invocation. Expected: list.");

            case "logs":
            case "log":
                return action switch
                {
                    "list" when positionals.Count == 3 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.LogsList }),
                    "export" when positionals.Count == 4 =>
                        GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.LogsExport, TargetPath = positionals[3] }),
                    _ => GatewayCliParseResult.Fail("Invalid 'admin logs' invocation. Expected: list | export <dir>.")
                };

            case "support":
                return action == "export" && positionals.Count == 4
                    ? GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.SupportExport, TargetPath = positionals[3] })
                    : GatewayCliParseResult.Fail("Invalid 'admin support' invocation. Expected: export <zip>.");

            case "audit":
                return action == "export" && positionals.Count == 4
                    ? GatewayCliParseResult.Ok(baseOptions with { AdminSubcommand = AdminSubcommandKind.AuditExport, TargetPath = positionals[3] })
                    : GatewayCliParseResult.Fail("Invalid 'admin audit' invocation. Expected: export <zip>.");

            default:
                return GatewayCliParseResult.Fail($"Unknown admin subcommand '{group}'. Run with --help for usage.");
        }
    }

    private static bool TrySetPrimaryCommand(ref GatewayCommandKind? current, GatewayCommandKind next, out string? error)
    {
        if (current is not null && current != next)
        {
            error = $"Conflicting commands specified ('{current}' and '{next}').";
            return false;
        }

        current = next;
        error = null;
        return true;
    }

    private static bool TryReadOptionValue(string[] args, ref int index, string optionName, out string value, out string? error)
    {
        if (index + 1 >= args.Length)
        {
            value = string.Empty;
            error = $"Option '{optionName}' requires a value.";
            return false;
        }

        string next = args[++index];
        if (string.IsNullOrWhiteSpace(next))
        {
            value = string.Empty;
            error = $"Option '{optionName}' value cannot be empty.";
            return false;
        }

        value = next;
        error = null;
        return true;
    }
}
