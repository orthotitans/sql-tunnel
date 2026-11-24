namespace SqlTunnel.Gateway.Cli;

using System.Globalization;
using System.Text;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Pipe;

public interface IGatewayPipeClient
{
    string PipeName { get; }

    Task<NamedPipeResponseDto> SendAsync(
        NamedPipeRequestDto request,
        TimeSpan? timeoutOverride = null,
        CancellationToken cancellationToken = default);
}

public sealed class NamedPipeManagementClientAdapter(NamedPipeManagementClient inner) : IGatewayPipeClient
{
    private readonly NamedPipeManagementClient _inner = inner ?? throw new ArgumentNullException(nameof(inner));

    public string PipeName => _inner.PipeName;

    public Task<NamedPipeResponseDto> SendAsync(
        NamedPipeRequestDto request,
        TimeSpan? timeoutOverride = null,
        CancellationToken cancellationToken = default) =>
        _inner.SendAsync(request, timeoutOverride, cancellationToken);
}

public sealed class AdminPipeCliHandler
{
    private const int MaxLogExportPages = 50;
    private static readonly TimeSpan PipeConnectTimeout = TimeSpan.FromSeconds(2);

    private readonly Func<string, IGatewayPipeClient> _clientFactory;

    public AdminPipeCliHandler(Func<string, IGatewayPipeClient>? clientFactory = null)
    {
        _clientFactory = clientFactory ?? (instanceId =>
            new NamedPipeManagementClientAdapter(new NamedPipeManagementClient(TunnelRole.Gateway, instanceId)));
    }

    public async Task<CliExitCode> ExecuteStatusAsync(
        GatewayCliOptions options,
        string instanceId,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceId);

        IGatewayPipeClient client = _clientFactory(instanceId);
        NamedPipeResponseDto response;
        try
        {
            response = await client.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus),
                PipeConnectTimeout,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            if (options.JsonOutput)
            {
                stdout.WriteLine(JsonSerializer.Serialize(new
                {
                    instanceId,
                    serviceState = "stopped",
                    readiness = "not-ready",
                    reachable = false
                }, TunnelJsonOptions.Indented));
            }
            else
            {
                stdout.WriteLine($"Gateway '{instanceId}': stopped (pipe '{client.PipeName}' timed out).");
            }

            return CliExitCode.ServiceStoppedOrDegraded;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or FileNotFoundException or UnauthorizedAccessException)
        {
            if (ex is UnauthorizedAccessException)
            {
                stderr.WriteLine($"ACCESS_DENIED: Cannot access gateway pipe '{client.PipeName}'.");
                return CliExitCode.AccessDenied;
            }

            if (options.JsonOutput)
            {
                stdout.WriteLine(JsonSerializer.Serialize(new
                {
                    instanceId,
                    serviceState = "stopped",
                    readiness = "not-ready",
                    reachable = false
                }, TunnelJsonOptions.Indented));
            }
            else
            {
                stdout.WriteLine($"Gateway '{instanceId}': stopped (pipe '{client.PipeName}' unreachable).");
            }

            return CliExitCode.ServiceStoppedOrDegraded;
        }

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, options.JsonOutput);
        }

        StatusDto? status = DeserializeBody<StatusDto>(response.Body);
        if (status is null)
        {
            stderr.WriteLine("INTERNAL_ERROR: Invalid status payload returned from gateway.");
            return CliExitCode.InternalFailure;
        }

        WriteJsonOrFormatted(stdout, options.JsonOutput, response.Body, () =>
        {
            stdout.WriteLine($"Gateway '{status.InstanceId}' v{status.Version}");
            stdout.WriteLine($"  ServiceState : {status.ServiceState}");
            stdout.WriteLine($"  Readiness    : {status.Readiness}");
            stdout.WriteLine($"  Revision     : {status.Revision}");
            stdout.WriteLine($"  Sessions     : {status.ActiveSessions} active, {status.PendingSessions} pending");
            stdout.WriteLine($"  Traffic      : up={status.BytesUp} B, down={status.BytesDown} B");
            stdout.WriteLine($"  Health       : mgmt={status.ManagementHealthy}, audit={status.AuditHealthy}, log={status.LoggingHealthy}");
        });

        return status.ServiceState == ServiceState.Running && status.Readiness == ReadinessState.Ready
            ? CliExitCode.Success
            : CliExitCode.ServiceStoppedOrDegraded;
    }

    public async Task<CliExitCode> ExecuteAdminAsync(
        GatewayCliOptions options,
        string instanceId,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceId);

        IGatewayPipeClient client = _clientFactory(instanceId);

        try
        {
            return options.AdminSubcommand switch
            {
                AdminSubcommandKind.Status => await ExecuteAdminStatusAsync(client, options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.ConfigGet => await SendSimpleAsync(client, OperationIds.GetConfig, null, options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.ConfigSet => await ExecuteConfigSetAsync(client, options, stdout, stderr, cancellationToken),
                AdminSubcommandKind.ConfigValidate => await ExecuteConfigValidateAsync(client, options, stdout, stderr, cancellationToken),
                AdminSubcommandKind.RoutesList => await SendSimpleAsync(client, OperationIds.ListRoutes, BuildPaginationParams(options), options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.RoutesTest => await SendSimpleAsync(client, OperationIds.TestRoute, new Dictionary<string, string>(StringComparer.Ordinal) { ["id"] = options.TargetId! }, options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.RoutesDrain => await ExecuteRoutesDrainAsync(client, options, stdout, stderr, cancellationToken),
                AdminSubcommandKind.SessionsList => await SendSimpleAsync(client, OperationIds.ListSessions, BuildPaginationParams(options), options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.SessionsTerminate => await SendSimpleAsync(client, OperationIds.TerminateSession, new Dictionary<string, string>(StringComparer.Ordinal) { ["id"] = options.TargetId! }, options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.CertsList => await SendSimpleAsync(client, OperationIds.ListCertificates, BuildPaginationParams(options), options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.LogsList => await SendSimpleAsync(client, OperationIds.ListLogs, BuildLogParams(options, includePagination: true), options.JsonOutput, stdout, stderr, cancellationToken),
                AdminSubcommandKind.LogsExport => await ExecuteLogsExportAsync(client, instanceId, options, stdout, stderr, cancellationToken),
                AdminSubcommandKind.SupportExport => await ExecuteZipExportAsync(client, OperationIds.ExportSupport, options, stdout, stderr, cancellationToken),
                AdminSubcommandKind.AuditExport => await ExecuteZipExportAsync(client, OperationIds.ExportAudit, options, stdout, stderr, cancellationToken),
                _ => CliExitCode.UsageOrValidation
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            stderr.WriteLine($"CONNECTIVITY_FAILURE: Timed out communicating with gateway pipe '{client.PipeName}'.");
            return CliExitCode.ConnectivityFailure;
        }
        catch (UnauthorizedAccessException)
        {
            stderr.WriteLine($"ACCESS_DENIED: Not authorized to connect to gateway pipe '{client.PipeName}'.");
            return CliExitCode.AccessDenied;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or FileNotFoundException)
        {
            stderr.WriteLine($"CONNECTIVITY_FAILURE: Failed to communicate with gateway pipe '{client.PipeName}': {ex.Message}");
            return CliExitCode.ConnectivityFailure;
        }
    }

    private static async Task<CliExitCode> ExecuteAdminStatusAsync(
        IGatewayPipeClient client,
        bool jsonOutput,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        NamedPipeResponseDto response = await client.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.GetStatus),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, jsonOutput);
        }

        StatusDto? status = DeserializeBody<StatusDto>(response.Body);
        if (status is null)
        {
            stderr.WriteLine("INTERNAL_ERROR: Invalid status payload returned from gateway.");
            return CliExitCode.InternalFailure;
        }

        WriteJsonBody(stdout, response.Body, jsonOutput);
        return status.ServiceState == ServiceState.Running && status.Readiness == ReadinessState.Ready
            ? CliExitCode.Success
            : CliExitCode.ServiceStoppedOrDegraded;
    }

    private static async Task<CliExitCode> SendSimpleAsync(
        IGatewayPipeClient client,
        string operation,
        IReadOnlyDictionary<string, string>? parameters,
        bool jsonOutput,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        NamedPipeResponseDto response = await client.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, operation, parameters),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, jsonOutput);
        }

        WriteJsonBody(stdout, response.Body, jsonOutput);
        return CliExitCode.Success;
    }

    private static async Task<CliExitCode> ExecuteConfigSetAsync(
        IGatewayPipeClient client,
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        string filePath = Path.GetFullPath(options.TargetPath!);
        if (!File.Exists(filePath))
        {
            stderr.WriteLine($"INVALID_CONFIG: File '{filePath}' was not found.");
            return CliExitCode.UsageOrValidation;
        }

        if (!TryReadJsonElement(filePath, out JsonElement body, out string? parseError))
        {
            stderr.WriteLine($"INVALID_CONFIG: {parseError}");
            return CliExitCode.UsageOrValidation;
        }

        long? revision = options.ExpectedRevision;
        if (!revision.HasValue &&
            body.TryGetProperty("revision", out JsonElement revProp) &&
            revProp.ValueKind == JsonValueKind.Number &&
            revProp.TryGetInt64(out long parsedRev) &&
            parsedRev >= 1)
        {
            revision = parsedRev;
        }

        string? expectedRevHeader = revision.HasValue
            ? $"\"{revision.Value.ToString(CultureInfo.InvariantCulture)}\""
            : null;

        NamedPipeResponseDto response = await client.SendAsync(
            new NamedPipeRequestDto(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.PutConfig,
                Parameters: null,
                Body: body,
                ExpectedRevision: expectedRevHeader,
                ConfirmProduction: options.ConfirmProduction),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, options.JsonOutput);
        }

        WriteJsonBody(stdout, response.Body, options.JsonOutput);
        return CliExitCode.Success;
    }

    private static async Task<CliExitCode> ExecuteConfigValidateAsync(
        IGatewayPipeClient client,
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        string filePath = Path.GetFullPath(options.TargetPath!);
        if (!File.Exists(filePath))
        {
            stderr.WriteLine($"INVALID_CONFIG: File '{filePath}' was not found.");
            return CliExitCode.UsageOrValidation;
        }

        if (!TryReadJsonElement(filePath, out JsonElement body, out string? parseError))
        {
            stderr.WriteLine($"INVALID_CONFIG: {parseError}");
            return CliExitCode.UsageOrValidation;
        }

        NamedPipeResponseDto response = await client.SendAsync(
            new NamedPipeRequestDto(
                NamedPipeConstants.ProtocolVersion,
                OperationIds.ValidateConfig,
                Body: body),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, options.JsonOutput);
        }

        ImportPreviewDto? preview = DeserializeBody<ImportPreviewDto>(response.Body);
        WriteJsonBody(stdout, response.Body, options.JsonOutput);
        if (preview is not null && !preview.Valid)
        {
            foreach (FieldValidationError err in preview.FieldErrors)
            {
                stderr.WriteLine($"INVALID_CONFIG {err.Field}: {err.Message}");
            }

            return CliExitCode.UsageOrValidation;
        }

        return CliExitCode.Success;
    }

    private static async Task<CliExitCode> ExecuteRoutesDrainAsync(
        IGatewayPipeClient client,
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        int seconds = options.DrainSeconds ?? 60;
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["id"] = options.TargetId!,
            ["seconds"] = seconds.ToString(CultureInfo.InvariantCulture)
        };

        return await SendSimpleAsync(client, OperationIds.DrainRoute, parameters, options.JsonOutput, stdout, stderr, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<CliExitCode> ExecuteLogsExportAsync(
        IGatewayPipeClient client,
        string instanceId,
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        string targetDir = Path.GetFullPath(options.TargetPath!);
        Directory.CreateDirectory(targetDir);

        var allLogs = new List<LogEventDto>();
        string? cursor = null;

        for (int pageIndex = 0; pageIndex < MaxLogExportPages; pageIndex++)
        {
            Dictionary<string, string> parameters = BuildLogParams(options, includePagination: false);
            parameters["limit"] = "200";
            if (!string.IsNullOrEmpty(cursor))
            {
                parameters["cursor"] = cursor;
            }

            NamedPipeResponseDto response = await client.SendAsync(
                new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, OperationIds.ListLogs, parameters),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (response.Status >= 400)
            {
                return WriteProblemAndMapExitCode(response, stderr, options.JsonOutput);
            }

            LogPageDto? page = DeserializeBody<LogPageDto>(response.Body);
            if (page is null)
            {
                stderr.WriteLine("INTERNAL_ERROR: Invalid log page payload.");
                return CliExitCode.InternalFailure;
            }

            allLogs.AddRange(page.Items);
            if (string.IsNullOrEmpty(page.NextCursor))
            {
                break;
            }

            cursor = page.NextCursor;
        }

        string fileName = $"sqltunnel-gateway-logs-{instanceId}-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.jsonl";
        string outPath = Path.Combine(targetDir, fileName);

        await using (var writer = new StreamWriter(outPath, append: false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
        {
            foreach (LogEventDto entry in allLogs)
            {
                string line = JsonSerializer.Serialize(entry, TunnelJsonOptions.Default);
                await writer.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
        }

        if (options.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { exportedCount = allLogs.Count, outputPath = outPath }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Exported {allLogs.Count} diagnostic log record(s) to '{outPath}'.");
        }

        return CliExitCode.Success;
    }

    private static async Task<CliExitCode> ExecuteZipExportAsync(
        IGatewayPipeClient client,
        string operationId,
        GatewayCliOptions options,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken)
    {
        string targetZip = Path.GetFullPath(options.TargetPath!);
        string? parent = Path.GetDirectoryName(targetZip);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        NamedPipeResponseDto response = await client.SendAsync(
            new NamedPipeRequestDto(NamedPipeConstants.ProtocolVersion, operationId),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (response.Status >= 400)
        {
            return WriteProblemAndMapExitCode(response, stderr, options.JsonOutput);
        }

        if (response.Body is null ||
            !response.Body.Value.TryGetProperty("archiveBase64", out JsonElement b64El) ||
            b64El.ValueKind != JsonValueKind.String)
        {
            stderr.WriteLine("INTERNAL_ERROR: Export response did not include archive payload.");
            return CliExitCode.InternalFailure;
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(b64El.GetString() ?? string.Empty);
        }
        catch (FormatException)
        {
            stderr.WriteLine("INTERNAL_ERROR: Export response archive encoding was invalid.");
            return CliExitCode.InternalFailure;
        }

        await File.WriteAllBytesAsync(targetZip, bytes, cancellationToken).ConfigureAwait(false);

        if (options.JsonOutput)
        {
            stdout.WriteLine(JsonSerializer.Serialize(new { outputPath = targetZip, bytes = bytes.Length }, TunnelJsonOptions.Indented));
        }
        else
        {
            stdout.WriteLine($"Wrote {bytes.Length} byte(s) to '{targetZip}'.");
        }

        return CliExitCode.Success;
    }

    private static Dictionary<string, string>? BuildPaginationParams(GatewayCliOptions options)
    {
        if (!options.Limit.HasValue && string.IsNullOrWhiteSpace(options.Cursor))
        {
            return null;
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        if (options.Limit.HasValue)
        {
            parameters["limit"] = options.Limit.Value.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(options.Cursor))
        {
            parameters["cursor"] = options.Cursor;
        }

        return parameters;
    }

    private static Dictionary<string, string> BuildLogParams(GatewayCliOptions options, bool includePagination)
    {
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(options.LogLevel))
        {
            parameters["level"] = options.LogLevel;
        }

        if (!string.IsNullOrWhiteSpace(options.RouteFilter))
        {
            parameters["routeId"] = options.RouteFilter;
        }

        if (!string.IsNullOrWhiteSpace(options.FromUtc))
        {
            parameters["from"] = options.FromUtc;
        }

        if (!string.IsNullOrWhiteSpace(options.ToUtc))
        {
            parameters["to"] = options.ToUtc;
        }

        if (includePagination)
        {
            if (options.Limit.HasValue)
            {
                parameters["limit"] = options.Limit.Value.ToString(CultureInfo.InvariantCulture);
            }

            if (!string.IsNullOrWhiteSpace(options.Cursor))
            {
                parameters["cursor"] = options.Cursor;
            }
        }

        return parameters;
    }

    private static bool TryReadJsonElement(string filePath, out JsonElement element, out string? error)
    {
        element = default;
        error = null;
        try
        {
            byte[] bytes = File.ReadAllBytes(filePath);
            using JsonDocument doc = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowDuplicateProperties = false,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                error = "Configuration JSON root must be an object.";
                return false;
            }

            element = doc.RootElement.Clone();
            return true;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
    }

    private static T? DeserializeBody<T>(JsonElement? body) =>
        body.HasValue ? body.Value.Deserialize<T>(TunnelJsonOptions.Default) : default;

    private static void WriteJsonBody(TextWriter stdout, JsonElement? body, bool indented)
    {
        if (!body.HasValue)
        {
            return;
        }

        string json = JsonSerializer.Serialize(body.Value, indented ? TunnelJsonOptions.Indented : TunnelJsonOptions.Indented);
        stdout.WriteLine(json);
    }

    private static void WriteJsonOrFormatted(TextWriter stdout, bool jsonOutput, JsonElement? body, Action writeFormatted)
    {
        if (jsonOutput)
        {
            WriteJsonBody(stdout, body, indented: true);
        }
        else
        {
            writeFormatted();
        }
    }

    private static CliExitCode WriteProblemAndMapExitCode(NamedPipeResponseDto response, TextWriter stderr, bool jsonOutput)
    {
        TunnelProblem? problem = DeserializeBody<TunnelProblem>(response.Body);
        if (problem is null)
        {
            stderr.WriteLine($"ERROR: Gateway returned status {response.Status} (correlationId={response.CorrelationId:D}).");
            return response.Status == 403 || response.Status == 401
                ? CliExitCode.AccessDenied
                : CliExitCode.InternalFailure;
        }

        if (jsonOutput)
        {
            stderr.WriteLine(JsonSerializer.Serialize(problem, TunnelJsonOptions.Indented));
        }
        else
        {
            ErrorDescriptor descriptor = ErrorCatalog.Get(problem.Code);
            stderr.WriteLine($"{descriptor.CodeString} ({problem.Status}): {problem.Detail} [correlationId={problem.CorrelationId:D}]");
            if (problem.FieldErrors is { Count: > 0 })
            {
                foreach (FieldValidationError err in problem.FieldErrors)
                {
                    stderr.WriteLine($"  {err.Field}: {err.Message}");
                }
            }
        }

        return ErrorCatalog.Get(problem.Code).CliExitCode;
    }
}
