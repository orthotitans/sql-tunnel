namespace SqlTunnel.Client.Cli;

using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;

/// <summary>
/// Executes offline config validation, live <c>--status</c> checks, and <c>admin ...</c>
/// management operations over the protected local named pipe (<c>WIN-08</c>, <c>MGT-12</c>).
/// </summary>
public static class ClientAdminCommands
{
    public static async Task<int> ExecuteValidateConfigAsync(
        ClientCliOptions cli,
        ClientPaths paths,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        string? targetPath = ResolveValidationConfigPath(cli, paths);
        if (string.IsNullOrWhiteSpace(targetPath) || !File.Exists(targetPath))
        {
            string msg = string.IsNullOrWhiteSpace(targetPath)
                ? "No configuration file specified or found in data root."
                : $"Configuration file not found: '{targetPath}'.";
            WriteError(cli.JsonOutput, ErrorCode.InvalidConfig, msg, null, stderr);
            return (int)CliExitCode.UsageOrValidation;
        }

        byte[] bytes;
        try
        {
            bytes = await File.ReadAllBytesAsync(targetPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteError(cli.JsonOutput, ErrorCode.AccessDenied, $"Cannot read configuration file '{targetPath}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }

        var validator = new ConfigValidator();
        ConfigValidationResult result = validator.ValidateJson(
            bytes,
            TunnelRole.Client,
            out TunnelConfig? parsed,
            new ConfigValidationContext(ClientConfigStore.SupportedClientCapabilities, RequireLocalTrustAccepted: true));

        if (!result.IsValid || parsed is not ClientConfig client)
        {
            if (cli.JsonOutput)
            {
                var payload = new
                {
                    valid = false,
                    path = targetPath,
                    errorCode = result.ErrorCode ?? ErrorCode.InvalidConfig,
                    fieldErrors = result.FieldErrors
                };
                stdout.WriteLine(JsonSerializer.Serialize(payload, TunnelJsonOptions.Indented));
            }
            else
            {
                stderr.WriteLine($"Configuration validation failed for '{targetPath}':");
                foreach (FieldValidationError err in result.FieldErrors)
                {
                    stderr.WriteLine($"  - {err.Field}: {err.Message}");
                }
            }

            return (int)CliExitCode.UsageOrValidation;
        }

        if (cli.JsonOutput)
        {
            var payload = new
            {
                valid = true,
                path = targetPath,
                instanceId = client.InstanceId,
                revision = client.Revision,
                profiles = client.Profiles.Count,
                mappings = client.Mappings.Count
            };
            stdout.WriteLine(JsonSerializer.Serialize(payload, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Configuration '{targetPath}' is valid (instance={client.InstanceId}, revision={client.Revision}, profiles={client.Profiles.Count}, mappings={client.Mappings.Count}).");
        }

        return (int)CliExitCode.Success;
    }

    public static async Task<int> ExecuteStatusAsync(
        ClientCliOptions cli,
        ClientPaths paths,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        NamedPipeManagementClient pipeClient = CreatePipeClient(paths);
        NamedPipeResponseDto response;
        try
        {
            response = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus),
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException)
        {
            if (ex is UnauthorizedAccessException)
            {
                WriteError(cli.JsonOutput, ErrorCode.AccessDenied, "Access denied connecting to client management pipe.", null, stderr);
                return (int)CliExitCode.AccessDenied;
            }

            if (cli.JsonOutput)
            {
                var stoppedPayload = new
                {
                    instanceId = paths.InstanceId,
                    serviceState = ServiceState.Stopped,
                    readiness = ReadinessState.NotReady,
                    pipeName = pipeClient.PipeName
                };
                stdout.WriteLine(JsonSerializer.Serialize(stoppedPayload, TunnelJsonOptions.Indented));
            }
            else
            {
                stdout.WriteLine($"SQL Tunnel Client ({paths.InstanceId}) is stopped (pipe '{pipeClient.PipeName}' unreachable).");
            }

            return (int)CliExitCode.ServiceStoppedOrDegraded;
        }

        if (response.Status != 200 || response.Body is null)
        {
            return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
        }

        StatusDto? status = response.Body.Value.Deserialize<StatusDto>(TunnelJsonOptions.Default);
        if (status is null)
        {
            WriteError(cli.JsonOutput, ErrorCode.InternalError, "Invalid status response payload.", response.CorrelationId, stderr);
            return (int)CliExitCode.InternalFailure;
        }

        if (cli.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(status, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"SQL Tunnel Client ({status.InstanceId}) v{status.Version}: state={status.ServiceState}, readiness={status.Readiness}, revision={status.Revision}, activeSessions={status.ActiveSessions}, pendingSessions={status.PendingSessions}, bytesUp={status.BytesUp}, bytesDown={status.BytesDown}");
        }

        return status.ServiceState == ServiceState.Running && status.Readiness == ReadinessState.Ready
            ? (int)CliExitCode.Success
            : (int)CliExitCode.ServiceStoppedOrDegraded;
    }

    public static async Task<int> ExecuteAdminAsync(
        ClientCliOptions cli,
        ClientPaths paths,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<string> args = cli.AdminArguments;
        string area = args[0].ToLowerInvariant();
        string? sub = args.Count > 1 ? args[1].ToLowerInvariant() : null;

        NamedPipeManagementClient pipeClient = CreatePipeClient(paths);

        try
        {
            return (area, sub) switch
            {
                ("status", null) => await SendAndPrintAsync(pipeClient, new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus), cli, stdout, stderr, isStatusCommand: true, cancellationToken).ConfigureAwait(false),
                ("config", "get") => await SendAndPrintAsync(pipeClient, new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetConfig), cli, stdout, stderr, isStatusCommand: false, cancellationToken).ConfigureAwait(false),
                ("config", "set") or ("config", "apply") => await ExecuteConfigSetAsync(pipeClient, cli, args, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("config", "validate") => await ExecuteConfigValidateOverPipeAsync(pipeClient, cli, args, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("routes", "list") or ("route", "list") => await SendPagedListAsync(pipeClient, OperationIds.ListRoutes, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("routes", "test") or ("route", "test") => await ExecuteRouteActionAsync(pipeClient, OperationIds.TestRoute, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("routes", "drain") or ("route", "drain") => await ExecuteRouteDrainAsync(pipeClient, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("sessions", "list") or ("session", "list") => await SendPagedListAsync(pipeClient, OperationIds.ListSessions, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("sessions", "terminate") or ("session", "terminate") => await ExecuteSessionTerminateAsync(pipeClient, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("certs", "list") or ("cert", "list") or ("certificates", "list") => await SendPagedListAsync(pipeClient, OperationIds.ListCertificates, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("logs", "list") or ("log", "list") => await ExecuteLogsListAsync(pipeClient, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("logs", "export") or ("log", "export") => await ExecuteLogsExportAsync(pipeClient, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("profiles", "preview") or ("profile", "preview") => await ExecuteProfilePreviewAsync(pipeClient, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("profiles", "export") or ("profile", "export") => await ExecuteProfileExportAsync(pipeClient, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("support", "export") => await ExecuteZipExportAsync(pipeClient, paths, OperationIds.ExportSupport, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                ("audit", "export") => await ExecuteZipExportAsync(pipeClient, paths, OperationIds.ExportAudit, args, cli, stdout, stderr, cancellationToken).ConfigureAwait(false),
                _ => UsageError($"Unknown admin command '{string.Join(' ', args)}'. Run with --help for usage.", cli.JsonOutput, stderr)
            };
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            ErrorCode code = ErrorCode.GatewayUnreachable;
            WriteError(cli.JsonOutput, code, $"Unable to communicate with client management pipe '{pipeClient.PipeName}': {ex.Message}", null, stderr);
            return string.Equals(area, "status", StringComparison.Ordinal)
                ? (int)CliExitCode.ServiceStoppedOrDegraded
                : (int)CliExitCode.ConnectivityFailure;
        }
        catch (UnauthorizedAccessException ex)
        {
            WriteError(cli.JsonOutput, ErrorCode.AccessDenied, $"Access denied on management pipe '{pipeClient.PipeName}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }
    }

    private static async Task<int> ExecuteConfigSetAsync(
        NamedPipeManagementClient pipeClient,
        ClientCliOptions cli,
        IReadOnlyList<string> args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError("admin config set requires <file>.", cli.JsonOutput, stderr);
        }

        string filePath = Path.GetFullPath(args[2]);
        if (!File.Exists(filePath))
        {
            return UsageError($"Configuration file not found: '{filePath}'.", cli.JsonOutput, stderr);
        }

        JsonElement body;
        try
        {
            byte[] bytes = await File.ReadAllBytesAsync(filePath, cancellationToken).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(bytes);
            body = doc.RootElement.Clone();
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            return UsageError($"Unable to parse configuration file '{filePath}': {ex.Message}", cli.JsonOutput, stderr);
        }

        long? revision = cli.Revision;
        if (!revision.HasValue &&
            body.ValueKind == JsonValueKind.Object &&
            body.TryGetProperty("revision", out JsonElement revEl) &&
            revEl.TryGetInt64(out long parsedRev) &&
            parsedRev >= 1)
        {
            revision = parsedRev;
        }

        if (!revision.HasValue)
        {
            return UsageError("Expected revision is required via --revision <n> or inside the candidate JSON.", cli.JsonOutput, stderr);
        }

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.PutConfig,
            Body: body,
            ExpectedRevision: $"\"{revision.Value.ToString(CultureInfo.InvariantCulture)}\"",
            ConfirmProduction: cli.ConfirmProduction);

        return await SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<int> ExecuteConfigValidateOverPipeAsync(
        NamedPipeManagementClient pipeClient,
        ClientCliOptions cli,
        IReadOnlyList<string> args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError("admin config validate requires <file>.", cli.JsonOutput, stderr);
        }

        string filePath = Path.GetFullPath(args[2]);
        if (!File.Exists(filePath))
        {
            return UsageError($"Configuration file not found: '{filePath}'.", cli.JsonOutput, stderr);
        }

        JsonElement body;
        try
        {
            byte[] bytes = await File.ReadAllBytesAsync(filePath, cancellationToken).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(bytes);
            body = doc.RootElement.Clone();
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            return UsageError($"Unable to parse configuration file '{filePath}': {ex.Message}", cli.JsonOutput, stderr);
        }

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.ValidateConfig,
            Body: body);

        NamedPipeResponseDto response = await pipeClient.SendAsync(request, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.Status != 200 || response.Body is null)
        {
            return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
        }

        ImportPreviewDto? preview = response.Body.Value.Deserialize<ImportPreviewDto>(TunnelJsonOptions.Default);
        PrintResponseBody(response, cli.JsonOutput, stdout);
        return preview is { Valid: true } ? (int)CliExitCode.Success : (int)CliExitCode.UsageOrValidation;
    }

    private static Task<int> SendPagedListAsync(
        NamedPipeManagementClient pipeClient,
        string operationId,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        if (cli.Limit.HasValue)
        {
            parameters["limit"] = cli.Limit.Value.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(cli.Cursor))
        {
            parameters["cursor"] = cli.Cursor;
        }

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            operationId,
            Parameters: parameters.Count > 0 ? parameters : null);

        return SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken);
    }

    private static Task<int> ExecuteRouteActionAsync(
        NamedPipeManagementClient pipeClient,
        string operationId,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return Task.FromResult(UsageError("Route ID is required.", cli.JsonOutput, stderr));
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = args[2]
        };

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            operationId,
            Parameters: parameters);

        return SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken);
    }

    private static Task<int> ExecuteRouteDrainAsync(
        NamedPipeManagementClient pipeClient,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return Task.FromResult(UsageError("admin routes drain requires <id> and --seconds <n>.", cli.JsonOutput, stderr));
        }

        int? seconds = cli.Seconds;
        if (!seconds.HasValue && args.Count >= 4 &&
            int.TryParse(args[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out int positionalSeconds))
        {
            seconds = positionalSeconds;
        }

        if (!seconds.HasValue || seconds.Value < 1 || seconds.Value > 3600)
        {
            return Task.FromResult(UsageError("Drain duration must be between 1 and 3600 seconds (--seconds <n>).", cli.JsonOutput, stderr));
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = args[2],
            ["seconds"] = seconds.Value.ToString(CultureInfo.InvariantCulture)
        };

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.DrainRoute,
            Parameters: parameters);

        return SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken);
    }

    private static Task<int> ExecuteSessionTerminateAsync(
        NamedPipeManagementClient pipeClient,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || !Guid.TryParse(args[2], out Guid sessionId))
        {
            return Task.FromResult(UsageError("admin sessions terminate requires a valid UUID <id>.", cli.JsonOutput, stderr));
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = sessionId.ToString("D")
        };

        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.TerminateSession,
            Parameters: parameters);

        return SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken);
    }

    private static Task<int> ExecuteLogsListAsync(
        NamedPipeManagementClient pipeClient,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        Dictionary<string, string> parameters = BuildLogFilterParameters(cli, includePaging: true);
        var request = new NamedPipeRequestDto(
            NamedPipeConstants.ProtocolVersion,
            OperationIds.ListLogs,
            Parameters: parameters.Count > 0 ? parameters : null);

        return SendAndPrintAsync(pipeClient, request, cli, stdout, stderr, isStatusCommand: false, cancellationToken);
    }

    private static async Task<int> ExecuteLogsExportAsync(
        NamedPipeManagementClient pipeClient,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError("admin logs export requires <directory>.", cli.JsonOutput, stderr);
        }

        string targetDirectory = Path.GetFullPath(args[2]);
        try
        {
            Directory.CreateDirectory(targetDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteError(cli.JsonOutput, ErrorCode.AccessDenied, $"Cannot create export directory '{targetDirectory}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }

        var collected = new List<LogEventDto>();
        string? cursor = null;
        int pageCount = 0;

        while (pageCount++ < 50 && collected.Count < 10_000)
        {
            Dictionary<string, string> parameters = BuildLogFilterParameters(cli, includePaging: false);
            parameters["limit"] = "200";
            if (!string.IsNullOrEmpty(cursor))
            {
                parameters["cursor"] = cursor;
            }

            NamedPipeResponseDto response = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListLogs, Parameters: parameters),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (response.Status != 200 || response.Body is null)
            {
                return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
            }

            LogPageDto? page = response.Body.Value.Deserialize<LogPageDto>(TunnelJsonOptions.Default);
            if (page is null)
            {
                break;
            }

            collected.AddRange(page.Items);
            if (string.IsNullOrWhiteSpace(page.NextCursor) || page.Items.Count == 0)
            {
                break;
            }

            cursor = page.NextCursor;
        }

        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
        string outputPath = Path.Combine(targetDirectory, $"sqltunnel-client-logs-{stamp}.jsonl");

        try
        {
            await using var writer = new StreamWriter(outputPath, append: false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            foreach (LogEventDto entry in collected)
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(entry, TunnelJsonOptions.Default)).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteError(cli.JsonOutput, ErrorCode.AccessDenied, $"Failed writing exported logs to '{outputPath}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }

        if (cli.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { path = outputPath, count = collected.Count }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Exported {collected.Count} sanitized diagnostic log record(s) to '{outputPath}'.");
        }

        return (int)CliExitCode.Success;
    }

    private static async Task<int> ExecuteProfilePreviewAsync(
        NamedPipeManagementClient pipeClient,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError("admin profiles preview requires <file>.", cli.JsonOutput, stderr);
        }

        string filePath = Path.GetFullPath(args[2]);
        if (!File.Exists(filePath))
        {
            return UsageError($"Profile file not found: '{filePath}'.", cli.JsonOutput, stderr);
        }

        JsonElement body;
        try
        {
            byte[] bytes = await File.ReadAllBytesAsync(filePath, cancellationToken).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(bytes);
            body = doc.RootElement.Clone();
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            return UsageError($"Unable to parse profile JSON '{filePath}': {ex.Message}", cli.JsonOutput, stderr);
        }

        NamedPipeResponseDto response = await pipeClient.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.PreviewImport, Body: body),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status != 200 || response.Body is null)
        {
            return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
        }

        ImportPreviewDto? preview = response.Body.Value.Deserialize<ImportPreviewDto>(TunnelJsonOptions.Default);
        PrintResponseBody(response, cli.JsonOutput, stdout);
        return preview is { Valid: true } ? (int)CliExitCode.Success : (int)CliExitCode.UsageOrValidation;
    }

    private static async Task<int> ExecuteProfileExportAsync(
        NamedPipeManagementClient pipeClient,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError("admin profiles export requires <file>.", cli.JsonOutput, stderr);
        }

        string outputPath = Path.GetFullPath(args[2]);
        NamedPipeResponseDto response = await pipeClient.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ExportProfiles),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status != 200 || response.Body is null)
        {
            return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
        }

        try
        {
            string? dir = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string json = JsonSerializer.Serialize(response.Body.Value, TunnelJsonOptions.Indented);
            await File.WriteAllTextAsync(outputPath, json, new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteError(cli.JsonOutput, ErrorCode.AccessDenied, $"Failed writing profile export '{outputPath}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }

        if (cli.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { path = outputPath }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Exported sanitized client profile configuration to '{outputPath}'.");
        }

        return (int)CliExitCode.Success;
    }

    private static async Task<int> ExecuteZipExportAsync(
        NamedPipeManagementClient pipeClient,
        ClientPaths paths,
        string operationId,
        IReadOnlyList<string> args,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        if (args.Count < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            return UsageError($"admin {(operationId == OperationIds.ExportAudit ? "audit" : "support")} export requires <zip>.", cli.JsonOutput, stderr);
        }

        string outputZipPath = Path.GetFullPath(args[2]);

        // Attempt bounded export over the protected named pipe first (supports management.enabled=false).
        NamedPipeResponseDto pipeResponse = await pipeClient.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, operationId),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (pipeResponse.Status == 200)
        {
            if (!TryExtractPipeZipArchive(pipeResponse.Body, out byte[]? pipeZipBytes, out string? extractError) ||
                pipeZipBytes is null)
            {
                WriteError(cli.JsonOutput, ErrorCode.InternalError, extractError ?? "Export response did not include archive payload.", pipeResponse.CorrelationId, stderr);
                return (int)CliExitCode.InternalFailure;
            }

            return await WriteZipAndReportAsync(outputZipPath, pipeZipBytes, cli.JsonOutput, stdout, stderr, cancellationToken).ConfigureAwait(false);
        }

        TunnelProblem? pipeProblem = pipeResponse.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        if (!IsPipeBinarySizeLimitProblem(pipeResponse.Status, pipeProblem))
        {
            return HandleProblemResponse(pipeResponse, cli.JsonOutput, stdout, stderr);
        }

        // Archive exceeded the 1 MiB named-pipe envelope limit; fall back to local management HTTP only if enabled.
        (string bindAddress, int port, bool httpEnabled) = await ResolveManagementHttpEndpointAsync(pipeClient, paths, cancellationToken).ConfigureAwait(false);
        if (!httpEnabled)
        {
            WriteError(
                cli.JsonOutput,
                ErrorCode.InternalError,
                "Export archive exceeds the 1 MiB named-pipe limit and the local management HTTP endpoint is disabled.",
                pipeResponse.CorrelationId,
                stderr);
            return (int)CliExitCode.InternalFailure;
        }

        string hostAuthority = bindAddress.Contains(':', StringComparison.Ordinal)
            ? $"[{bindAddress}]:{port}"
            : $"{bindAddress}:{port}";
        string baseOrigin = $"http://{hostAuthority}";
        string relativeEndpoint = operationId == OperationIds.ExportAudit
            ? "/api/v1/audit/export"
            : "/api/v1/support/export";

        using var handler = new HttpClientHandler
        {
            UseDefaultCredentials = true,
            AllowAutoRedirect = false
        };
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri(baseOrigin),
            Timeout = TimeSpan.FromSeconds(NamedPipeConstants.MutationOrProbeDeadlineSeconds)
        };

        using HttpResponseMessage csrfResponse = await http.GetAsync("/api/v1/csrf", cancellationToken).ConfigureAwait(false);
        if (!csrfResponse.IsSuccessStatusCode)
        {
            return await HandleHttpProblemAsync(csrfResponse, cli.JsonOutput, stderr, cancellationToken).ConfigureAwait(false);
        }

        CsrfDto? csrf = await JsonSerializer.DeserializeAsync<CsrfDto>(
            await csrfResponse.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false),
            TunnelJsonOptions.Default,
            cancellationToken).ConfigureAwait(false);

        if (csrf is null || string.IsNullOrWhiteSpace(csrf.Token))
        {
            WriteError(cli.JsonOutput, ErrorCode.InternalError, "Failed to obtain anti-CSRF token from local management endpoint.", null, stderr);
            return (int)CliExitCode.InternalFailure;
        }

        using var exportRequest = new HttpRequestMessage(HttpMethod.Post, relativeEndpoint);
        exportRequest.Headers.TryAddWithoutValidation("Origin", baseOrigin);
        exportRequest.Headers.TryAddWithoutValidation("X-CSRF-Token", csrf.Token);

        using HttpResponseMessage exportResponse = await http.SendAsync(
            exportRequest,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
        if (!exportResponse.IsSuccessStatusCode)
        {
            return await HandleHttpProblemAsync(exportResponse, cli.JsonOutput, stderr, cancellationToken).ConfigureAwait(false);
        }

        const int maxZipExportBytes = 10 * 1024 * 1024;
        if (exportResponse.Content.Headers.ContentLength is > maxZipExportBytes)
        {
            WriteError(cli.JsonOutput, ErrorCode.InvalidRequest, $"Export archive exceeds maximum allowed size of {maxZipExportBytes} bytes.", null, stderr);
            return (int)CliExitCode.UsageOrValidation;
        }

        byte[] zipBytes;
        try
        {
            zipBytes = await ReadBoundedBytesAsync(exportResponse.Content, maxZipExportBytes, cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidOperationException ex)
        {
            WriteError(cli.JsonOutput, ErrorCode.InvalidRequest, ex.Message, null, stderr);
            return (int)CliExitCode.UsageOrValidation;
        }

        return await WriteZipAndReportAsync(outputZipPath, zipBytes, cli.JsonOutput, stdout, stderr, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsPipeBinarySizeLimitProblem(int status, TunnelProblem? problem) =>
        status == 500 &&
        problem is { Code: ErrorCode.InternalError } &&
        (problem.Detail.Contains("exceeds 1 MiB named-pipe response limit", StringComparison.OrdinalIgnoreCase) ||
         problem.Detail.Contains("exceeded maximum pipe response size", StringComparison.OrdinalIgnoreCase));

    private static bool TryExtractPipeZipArchive(
        JsonElement? body,
        out byte[]? zipBytes,
        out string? errorMessage)
    {
        zipBytes = null;
        errorMessage = null;

        if (!body.HasValue || body.Value.ValueKind != JsonValueKind.Object)
        {
            errorMessage = "Export response did not include an archive envelope.";
            return false;
        }

        if (!body.Value.TryGetProperty("archiveBase64", out JsonElement b64El) ||
            b64El.ValueKind != JsonValueKind.String)
        {
            errorMessage = "Export response did not include archiveBase64 payload.";
            return false;
        }

        string? rawBase64 = b64El.GetString();
        if (string.IsNullOrEmpty(rawBase64))
        {
            errorMessage = "Export response archiveBase64 payload was empty.";
            return false;
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(rawBase64);
        }
        catch (FormatException)
        {
            errorMessage = "Export response archive encoding was invalid.";
            return false;
        }

        if (body.Value.TryGetProperty("byteLength", out JsonElement lenEl) &&
            lenEl.ValueKind == JsonValueKind.Number &&
            lenEl.TryGetInt32(out int declaredLength) &&
            declaredLength != decoded.Length)
        {
            errorMessage = $"Export response byteLength ({declaredLength}) did not match decoded length ({decoded.Length}).";
            return false;
        }

        zipBytes = decoded;
        return true;
    }

    private static async Task<int> WriteZipAndReportAsync(
        string outputZipPath,
        byte[] zipBytes,
        bool jsonOutput,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        try
        {
            string? dir = Path.GetDirectoryName(outputZipPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            await File.WriteAllBytesAsync(outputZipPath, zipBytes, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteError(jsonOutput, ErrorCode.AccessDenied, $"Failed writing ZIP export '{outputZipPath}': {ex.Message}", null, stderr);
            return (int)CliExitCode.AccessDenied;
        }

        if (jsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { path = outputZipPath, bytes = zipBytes.Length }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Exported {zipBytes.Length} bytes to '{outputZipPath}'.");
        }

        return (int)CliExitCode.Success;
    }

    private static async Task<(string BindAddress, int Port, bool Enabled)> ResolveManagementHttpEndpointAsync(
        NamedPipeManagementClient pipeClient,
        ClientPaths paths,
        CancellationToken cancellationToken)
    {
        try
        {
            NamedPipeResponseDto cfgResponse = await pipeClient.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetConfig),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (cfgResponse.Status == 200 && cfgResponse.Body.HasValue)
            {
                ClientConfig? cfg = cfgResponse.Body.Value.Deserialize<ClientConfig>(TunnelJsonOptions.Default);
                if (cfg is not null)
                {
                    return (cfg.Management.BindAddress, cfg.Management.Port, cfg.Management.Enabled);
                }
            }
        }
        catch
        {
        }

        string? localCfg = paths.ExplicitConfigPath ?? Path.Combine(paths.DataRoot, AtomicFileConfigStore.ActiveConfigFileName);
        if (!string.IsNullOrWhiteSpace(localCfg) && File.Exists(localCfg))
        {
            try
            {
                byte[] bytes = await File.ReadAllBytesAsync(localCfg, cancellationToken).ConfigureAwait(false);
                ClientConfig? cfg = JsonSerializer.Deserialize<ClientConfig>(bytes, TunnelJsonOptions.Default);
                if (cfg is not null)
                {
                    return (cfg.Management.BindAddress, cfg.Management.Port, cfg.Management.Enabled);
                }
            }
            catch
            {
            }
        }

        return ("127.0.0.1", 8788, true);
    }

    private static async Task<int> SendAndPrintAsync(
        NamedPipeManagementClient pipeClient,
        NamedPipeRequestDto request,
        ClientCliOptions cli,
        TextWriter stdout,
        TextWriter stderr,
        bool isStatusCommand,
        CancellationToken cancellationToken)
    {
        NamedPipeResponseDto response = await pipeClient.SendAsync(request, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.Status != 200)
        {
            return HandleProblemResponse(response, cli.JsonOutput, stdout, stderr);
        }

        PrintResponseBody(response, cli.JsonOutput, stdout);

        if (isStatusCommand && response.Body.HasValue)
        {
            StatusDto? status = response.Body.Value.Deserialize<StatusDto>(TunnelJsonOptions.Default);
            if (status is not null &&
                (status.ServiceState != ServiceState.Running || status.Readiness != ReadinessState.Ready))
            {
                return (int)CliExitCode.ServiceStoppedOrDegraded;
            }
        }

        return (int)CliExitCode.Success;
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(
        HttpContent content,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int totalRead = 0;

        while (true)
        {
            int read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException($"Export archive exceeds maximum allowed size of {maxBytes} bytes.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static void PrintResponseBody(NamedPipeResponseDto response, bool jsonOutput, TextWriter stdout)
    {
        if (!response.Body.HasValue)
        {
            if (jsonOutput)
            {
                stdout.WriteLine("{}");
            }
            else
            {
                stdout.WriteLine($"OK (correlationId={response.CorrelationId:D})");
            }

            return;
        }

        stdout.WriteLine(JsonSerializer.Serialize(response.Body.Value, TunnelJsonOptions.Indented));
    }

    private static int HandleProblemResponse(
        NamedPipeResponseDto response,
        bool jsonOutput,
        TextWriter stdout,
        TextWriter stderr)
    {
        TunnelProblem? problem = response.Body?.Deserialize<TunnelProblem>(TunnelJsonOptions.Default);
        if (problem is not null)
        {
            if (jsonOutput)
            {
                stdout.WriteLine(JsonSerializer.Serialize(problem, TunnelJsonOptions.Indented));
            }
            else
            {
                stderr.WriteLine($"Error [{problem.Code}] (HTTP {problem.Status}, correlationId={problem.CorrelationId:D}): {problem.Detail}");
                if (problem.FieldErrors is { Count: > 0 })
                {
                    foreach (FieldValidationError err in problem.FieldErrors)
                    {
                        stderr.WriteLine($"  - {err.Field}: {err.Message}");
                    }
                }
            }

            return (int)MapErrorCodeToExitCode(problem.Code, problem.Status);
        }

        WriteError(jsonOutput, ErrorCode.InternalError, $"Management command failed with HTTP {response.Status}.", response.CorrelationId, stderr);
        return (int)CliExitCode.InternalFailure;
    }

    private static async Task<int> HandleHttpProblemAsync(
        HttpResponseMessage response,
        bool jsonOutput,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        try
        {
            TunnelProblem? problem = await JsonSerializer.DeserializeAsync<TunnelProblem>(
                await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false),
                TunnelJsonOptions.Default,
                cancellationToken).ConfigureAwait(false);
            if (problem is not null)
            {
                WriteError(jsonOutput, problem.Code, problem.Detail, problem.CorrelationId, stderr);
                return (int)MapErrorCodeToExitCode(problem.Code, problem.Status);
            }
        }
        catch
        {
        }

        ErrorCode fallback = response.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => ErrorCode.AccessDenied,
            HttpStatusCode.Conflict => ErrorCode.Conflict,
            _ => ErrorCode.InternalError
        };
        WriteError(jsonOutput, fallback, $"Local management HTTP request failed ({(int)response.StatusCode}).", null, stderr);
        return (int)MapErrorCodeToExitCode(fallback, (int)response.StatusCode);
    }

    public static CliExitCode MapErrorCodeToExitCode(ErrorCode code, int httpStatus = 500)
    {
        try
        {
            return ErrorCatalog.Get(code).CliExitCode;
        }
        catch (ArgumentOutOfRangeException)
        {
            return httpStatus is 401 or 403 ? CliExitCode.AccessDenied : CliExitCode.GeneralError;
        }
    }

    private static Dictionary<string, string> BuildLogFilterParameters(ClientCliOptions cli, bool includePaging)
    {
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(cli.Level))
        {
            parameters["level"] = cli.Level;
        }

        if (!string.IsNullOrWhiteSpace(cli.RouteId))
        {
            parameters["routeId"] = cli.RouteId;
        }

        if (!string.IsNullOrWhiteSpace(cli.Since))
        {
            parameters["from"] = cli.Since;
        }

        if (!string.IsNullOrWhiteSpace(cli.Until))
        {
            parameters["to"] = cli.Until;
        }

        if (includePaging)
        {
            if (cli.Limit.HasValue)
            {
                parameters["limit"] = cli.Limit.Value.ToString(CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrWhiteSpace(cli.Cursor))
            {
                parameters["cursor"] = cli.Cursor;
            }
        }

        return parameters;
    }

    private static NamedPipeManagementClient CreatePipeClient(ClientPaths paths) =>
        new(
            TunnelRole.Client,
            paths.InstanceId,
            requireCurrentUserServer: paths.IsPortable && OperatingSystem.IsWindows());

    private static string? ResolveValidationConfigPath(ClientCliOptions cli, ClientPaths paths)
    {
        if (!string.IsNullOrWhiteSpace(cli.ConfigPath))
        {
            return Path.GetFullPath(cli.ConfigPath);
        }

        string activePath = Path.Combine(paths.DataRoot, AtomicFileConfigStore.ActiveConfigFileName);
        if (File.Exists(activePath))
        {
            return activePath;
        }

        string settingsPath = Path.Combine(paths.DataRoot, "settings.json");
        return File.Exists(settingsPath) ? settingsPath : activePath;
    }

    private static int UsageError(string message, bool jsonOutput, TextWriter stderr)
    {
        WriteError(jsonOutput, ErrorCode.InvalidRequest, message, null, stderr);
        return (int)CliExitCode.UsageOrValidation;
    }

    private static void WriteError(
        bool jsonOutput,
        ErrorCode code,
        string message,
        Guid? correlationId,
        TextWriter stderr)
    {
        if (jsonOutput)
        {
            TunnelProblem problem = ErrorCatalog.ToProblem(code, correlationId ?? Guid.NewGuid(), message);
            stderr.WriteLine(JsonSerializer.Serialize(problem, TunnelJsonOptions.Indented));
        }
        else
        {
            stderr.WriteLine($"Error [{code}]: {message}");
        }
    }
}
