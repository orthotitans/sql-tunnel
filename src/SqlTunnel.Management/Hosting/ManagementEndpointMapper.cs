namespace SqlTunnel.Management.Hosting;

using System.Globalization;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;

public static class ManagementEndpointMapper
{
    private static readonly FileExtensionContentTypeProvider ContentTypeProvider = new();
    private static readonly TimeSpan BodyReadTimeout = TimeSpan.FromSeconds(NamedPipeConstants.ReadCommandDeadlineSeconds);

    public static IEndpointRouteBuilder MapSqlTunnelManagementEndpoints(
        this IEndpointRouteBuilder endpoints,
        ManagementHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(options);

        RouteGroupBuilder api = endpoints.MapGroup("/api/v1");

        api.MapGet("/status", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.GetStatus, dispatcher, resolver, hasBody: false));

        api.MapGet("/csrf", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.GetCsrf, dispatcher, resolver, hasBody: false));

        api.MapGet("/config/summary", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.GetConfigSummary, dispatcher, resolver, hasBody: false));

        api.MapGet("/config", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.GetConfig, dispatcher, resolver, hasBody: false));

        api.MapPut("/config", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.PutConfig, dispatcher, resolver, hasBody: true));

        api.MapPost("/config/validate", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ValidateConfig, dispatcher, resolver, hasBody: true));

        api.MapGet("/routes", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ListRoutes, dispatcher, resolver, hasBody: false));

        api.MapPost("/routes/{id}/test", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.TestRoute, dispatcher, resolver, hasBody: false));

        api.MapPost("/routes/{id}/drain", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.DrainRoute, dispatcher, resolver, hasBody: false));

        api.MapGet("/sessions", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ListSessions, dispatcher, resolver, hasBody: false));

        api.MapPost("/sessions/{id}/terminate", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.TerminateSession, dispatcher, resolver, hasBody: false));

        api.MapGet("/certificates", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ListCertificates, dispatcher, resolver, hasBody: false));

        api.MapGet("/logs", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ListLogs, dispatcher, resolver, hasBody: false));

        api.MapPost("/profiles/import-preview", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.PreviewImport, dispatcher, resolver, hasBody: true));

        api.MapGet("/profiles/export", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ExportProfiles, dispatcher, resolver, hasBody: false));

        api.MapPost("/support/export", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ExportSupport, dispatcher, resolver, hasBody: false));

        api.MapPost("/audit/export", (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
            ExecuteAsync(ctx, options, OperationIds.ExportAudit, dispatcher, resolver, hasBody: false));

        return endpoints;
    }

    public static IApplicationBuilder UseSqlTunnelManagementFallback(
        this IApplicationBuilder app,
        ManagementHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);

        app.Use(async (ctx, next) =>
        {
            if (ctx.GetEndpoint() is not null)
            {
                await next(ctx);
                return;
            }

            Guid correlationId = ResolveCorrelationId(ctx);
            DefaultManagementSecurityMiddleware.ApplySecurityHeaders(ctx.Response, correlationId);

            if (ctx.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
            {
                await DefaultManagementSecurityMiddleware.WriteProblemAsync(
                    ctx,
                    ErrorCatalog.ToProblem(ErrorCode.NotFound, correlationId, "API endpoint was not found."));
                return;
            }

            if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
            {
                TunnelProblem problem = ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "HTTP method not allowed.");
                await DefaultManagementSecurityMiddleware.WriteProblemAsync(
                    ctx,
                    problem with { Status = StatusCodes.Status405MethodNotAllowed });
                return;
            }

            await ServeSpaOrStaticAssetAsync(ctx, options, correlationId);
        });

        return app;
    }

    private static async Task ExecuteAsync(
        HttpContext ctx,
        ManagementHostOptions options,
        string operationId,
        IManagementCommandDispatcher dispatcher,
        IManagementIdentityResolver identityResolver,
        bool hasBody)
    {
        Guid correlationId = ResolveCorrelationId(ctx);

        AuthIdentity? caller = ctx.Items.TryGetValue(ManagementHttpConstants.AuthIdentityItemKey, out object? item)
            ? item as AuthIdentity
            : identityResolver.ResolveCaller(ctx, options.ManagementConfig);

        if (caller is null)
        {
            ErrorCode authCode = ctx.User.Identity?.IsAuthenticated == true
                ? ErrorCode.AccessDenied
                : ErrorCode.AuthRequired;
            await DefaultManagementSecurityMiddleware.WriteProblemAsync(
                ctx,
                ErrorCatalog.ToProblem(authCode, correlationId));
            return;
        }

        string? expectedRevision = null;
        bool confirmProduction = false;

        if (string.Equals(operationId, OperationIds.PutConfig, StringComparison.Ordinal))
        {
            if (ctx.Request.Headers.TryGetValue("If-Match", out StringValues ifMatchValues))
            {
                expectedRevision = ifMatchValues.ToString();
            }

            if (ctx.Request.Headers.TryGetValue(ManagementHttpConstants.ConfirmProductionHeaderName, out StringValues confirmValues))
            {
                string rawConfirm = confirmValues.ToString();
                if (!string.IsNullOrWhiteSpace(rawConfirm))
                {
                    if (!bool.TryParse(rawConfirm, out confirmProduction))
                    {
                        await DefaultManagementSecurityMiddleware.WriteProblemAsync(
                            ctx,
                            ErrorCatalog.ToProblem(
                                ErrorCode.InvalidRequest,
                                correlationId,
                                $"Header '{ManagementHttpConstants.ConfirmProductionHeaderName}' must be a boolean."));
                        return;
                    }
                }
            }
        }

        JsonElement? parsedBody = null;
        if (hasBody)
        {
            (bool ok, JsonElement? body, TunnelProblem? bodyProblem) = await ReadJsonBodyAsync(ctx, correlationId);
            if (!ok)
            {
                await DefaultManagementSecurityMiddleware.WriteProblemAsync(ctx, bodyProblem!);
                return;
            }

            parsedBody = body;
        }

        Dictionary<string, string> parameters = ExtractParameters(ctx);

        var commandRequest = new ManagementCommandRequest(
            NamedPipeConstants.ProtocolVersion,
            operationId,
            parameters,
            parsedBody,
            expectedRevision,
            confirmProduction);

        ManagementCommandResponse commandResponse = await dispatcher.DispatchAsync(
            commandRequest,
            caller,
            ctx.RequestAborted);

        await WriteCommandResponseAsync(ctx, options, operationId, commandResponse);
    }

    private static async Task<(bool Ok, JsonElement? Body, TunnelProblem? Problem)> ReadJsonBodyAsync(
        HttpContext ctx,
        Guid correlationId)
    {
        using var timeoutCts = new CancellationTokenSource(BodyReadTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted, timeoutCts.Token);

        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        long totalRead = 0;

        try
        {
            while (true)
            {
                int read = await ctx.Request.Body.ReadAsync(chunk, linkedCts.Token);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > ManagementHttpConstants.MaxRequestBodyBytes)
                {
                    TunnelProblem tooLarge = ErrorCatalog.ToProblem(
                        ErrorCode.InvalidRequest,
                        correlationId,
                        $"Request body exceeds maximum allowed size of {ManagementHttpConstants.MaxRequestBodyBytes} bytes.");
                    return (false, null, tooLarge with { Status = StatusCodes.Status413PayloadTooLarge });
                }

                buffer.Write(chunk, 0, read);
            }
        }
        catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
        {
            return (false, null, ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Request body read timed out."));
        }

        if (buffer.Length == 0)
        {
            return (false, null, ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Request body is required."));
        }

        try
        {
            var docOptions = new JsonDocumentOptions
            {
                AllowDuplicateProperties = false,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            };

            using JsonDocument doc = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length), docOptions);
            return (true, doc.RootElement.Clone(), null);
        }
        catch (JsonException ex)
        {
            return (false, null, ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, $"Malformed JSON request body: {ex.Message}"));
        }
    }

    private static Dictionary<string, string> ExtractParameters(HttpContext ctx)
    {
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (KeyValuePair<string, object?> routeValue in ctx.Request.RouteValues)
        {
            if (routeValue.Value is not null && !string.Equals(routeValue.Key, "catchAll", StringComparison.Ordinal))
            {
                parameters[routeValue.Key] = Convert.ToString(routeValue.Value, CultureInfo.InvariantCulture) ?? string.Empty;
            }
        }

        foreach (KeyValuePair<string, StringValues> queryParam in ctx.Request.Query)
        {
            if (!string.IsNullOrEmpty(queryParam.Key) && queryParam.Value.Count > 0)
            {
                parameters[queryParam.Key] = queryParam.Value[0] ?? string.Empty;
            }
        }

        return parameters;
    }

    private static async Task WriteCommandResponseAsync(
        HttpContext ctx,
        ManagementHostOptions options,
        string operationId,
        ManagementCommandResponse response)
    {
        ctx.Response.Headers[ManagementHttpConstants.CorrelationHeaderName] = response.CorrelationId.ToString("D");

        if (!string.IsNullOrEmpty(response.Etag))
        {
            ctx.Response.Headers.ETag = response.Etag;
        }

        if (response.BinaryPayload is not null)
        {
            ctx.Response.StatusCode = response.Status;
            ctx.Response.ContentType = response.ContentType ?? "application/zip";
            string fileName = string.Equals(operationId, OperationIds.ExportAudit, StringComparison.Ordinal)
                ? $"sqltunnel-audit-{options.InstanceId}.zip"
                : $"sqltunnel-support-{options.InstanceId}.zip";
            ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{fileName}\"";
            ctx.Response.ContentLength = response.BinaryPayload.Length;
            await ctx.Response.Body.WriteAsync(response.BinaryPayload, ctx.RequestAborted);
            return;
        }

        if (response.Body is TunnelProblem problem)
        {
            await DefaultManagementSecurityMiddleware.WriteProblemAsync(ctx, problem);
            return;
        }

        ctx.Response.StatusCode = response.Status;
        ctx.Response.ContentType = response.ContentType ?? "application/json; charset=utf-8";
        if (response.Body is not null)
        {
            await JsonSerializer.SerializeAsync(ctx.Response.Body, response.Body, TunnelJsonOptions.Default, ctx.RequestAborted);
        }
    }

    private static async Task ServeSpaOrStaticAssetAsync(
        HttpContext ctx,
        ManagementHostOptions options,
        Guid correlationId)
    {
        string rawPath = ctx.Request.Path.Value ?? "/";
        string relativePath = rawPath.TrimStart('/');
        if (string.IsNullOrEmpty(relativePath))
        {
            relativePath = "index.html";
        }

        if (relativePath.Contains("..", StringComparison.Ordinal) || relativePath.Contains('\\', StringComparison.Ordinal))
        {
            await DefaultManagementSecurityMiddleware.WriteProblemAsync(
                ctx,
                ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Invalid static asset path."));
            return;
        }

        string? wwwroot = ResolveWwwRootPath(options);
        if (wwwroot is not null)
        {
            string fullRoot = Path.GetFullPath(wwwroot);
            string candidatePath = Path.GetFullPath(Path.Combine(fullRoot, relativePath.Replace('/', Path.DirectorySeparatorChar)));

            if (candidatePath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) && File.Exists(candidatePath))
            {
                await WritePhysicalFileAsync(ctx, candidatePath);
                return;
            }

            if (!Path.HasExtension(relativePath))
            {
                string indexPath = Path.Combine(fullRoot, "index.html");
                if (File.Exists(indexPath))
                {
                    await WritePhysicalFileAsync(ctx, indexPath);
                    return;
                }
            }
        }

        if (await TryWriteEmbeddedAssetAsync(ctx, relativePath))
        {
            return;
        }

        if (!Path.HasExtension(relativePath) && await TryWriteEmbeddedAssetAsync(ctx, "index.html"))
        {
            return;
        }

        await DefaultManagementSecurityMiddleware.WriteProblemAsync(
            ctx,
            ErrorCatalog.ToProblem(ErrorCode.NotFound, correlationId, "UI asset was not found."));
    }

    private static string? ResolveWwwRootPath(ManagementHostOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.StaticAssetsPath) && Directory.Exists(options.StaticAssetsPath))
        {
            return options.StaticAssetsPath;
        }

        string defaultWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        return Directory.Exists(defaultWwwRoot) ? defaultWwwRoot : null;
    }

    private static async Task WritePhysicalFileAsync(HttpContext ctx, string filePath)
    {
        ctx.Response.StatusCode = StatusCodes.Status200OK;
        ctx.Response.ContentType = GetContentType(filePath);
        if (HttpMethods.IsHead(ctx.Request.Method))
        {
            ctx.Response.ContentLength = new FileInfo(filePath).Length;
            return;
        }

        await ctx.Response.SendFileAsync(filePath, ctx.RequestAborted);
    }

    private static async Task<bool> TryWriteEmbeddedAssetAsync(HttpContext ctx, string relativePath)
    {
        Assembly assembly = typeof(ManagementEndpointMapper).Assembly;
        string normalized = relativePath.Replace('/', '.');
        string resourceName = $"SqlTunnel.Management.wwwroot.{normalized}";

        await using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return false;
        }

        ctx.Response.StatusCode = StatusCodes.Status200OK;
        ctx.Response.ContentType = GetContentType(relativePath);
        if (HttpMethods.IsHead(ctx.Request.Method))
        {
            ctx.Response.ContentLength = stream.Length;
            return true;
        }

        await stream.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
        return true;
    }

    private static string GetContentType(string path)
    {
        if (ContentTypeProvider.TryGetContentType(path, out string? contentType))
        {
            return contentType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
                ? $"{contentType}; charset=utf-8"
                : contentType;
        }

        return "application/octet-stream";
    }

    private static Guid ResolveCorrelationId(HttpContext ctx) =>
        ctx.Items.TryGetValue(ManagementHttpConstants.CorrelationIdItemKey, out object? raw) && raw is Guid g
            ? g
            : Guid.NewGuid();
}
