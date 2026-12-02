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
using SqlTunnel.Management.Auth;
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

        MapGet(api, "/status", OperationIds.GetStatus, options, hasBody: false);
        MapGet(api, "/csrf", OperationIds.GetCsrf, options, hasBody: false);
        MapGet(api, "/config/summary", OperationIds.GetConfigSummary, options, hasBody: false);
        MapGet(api, "/config", OperationIds.GetConfig, options, hasBody: false);
        MapPut(api, "/config", OperationIds.PutConfig, options, hasBody: true);
        MapPost(api, "/config/validate", OperationIds.ValidateConfig, options, hasBody: true);
        MapGet(api, "/routes", OperationIds.ListRoutes, options, hasBody: false);
        MapPost(api, "/routes/{id}/test", OperationIds.TestRoute, options, hasBody: false);
        MapPost(api, "/routes/{id}/drain", OperationIds.DrainRoute, options, hasBody: false);
        MapGet(api, "/sessions", OperationIds.ListSessions, options, hasBody: false);
        MapPost(api, "/sessions/{id}/terminate", OperationIds.TerminateSession, options, hasBody: false);
        MapGet(api, "/certificates", OperationIds.ListCertificates, options, hasBody: false);
        MapGet(api, "/logs", OperationIds.ListLogs, options, hasBody: false);
        MapPost(api, "/profiles/import-preview", OperationIds.PreviewImport, options, hasBody: true);
        MapGet(api, "/profiles/export", OperationIds.ExportProfiles, options, hasBody: false);
        MapPost(api, "/support/export", OperationIds.ExportSupport, options, hasBody: false);
        MapPost(api, "/audit/export", OperationIds.ExportAudit, options, hasBody: false);

        return endpoints;
    }

    private static void MapGet(
        RouteGroupBuilder api,
        string pattern,
        string operationId,
        ManagementHostOptions options,
        bool hasBody) =>
        ApplyPolicyMetadata(
            api.MapGet(pattern, (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
                ExecuteAsync(ctx, options, operationId, dispatcher, resolver, hasBody)),
            operationId);

    private static void MapPost(
        RouteGroupBuilder api,
        string pattern,
        string operationId,
        ManagementHostOptions options,
        bool hasBody) =>
        ApplyPolicyMetadata(
            api.MapPost(pattern, (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
                ExecuteAsync(ctx, options, operationId, dispatcher, resolver, hasBody)),
            operationId);

    private static void MapPut(
        RouteGroupBuilder api,
        string pattern,
        string operationId,
        ManagementHostOptions options,
        bool hasBody) =>
        ApplyPolicyMetadata(
            api.MapPut(pattern, (HttpContext ctx, IManagementCommandDispatcher dispatcher, IManagementIdentityResolver resolver) =>
                ExecuteAsync(ctx, options, operationId, dispatcher, resolver, hasBody)),
            operationId);

    private static void ApplyPolicyMetadata(RouteHandlerBuilder builder, string operationId)
    {
        OperationPolicy policy = OperationAuthorizationCatalog.GetPolicy(operationId);
        builder.WithMetadata(new RequiredRoleAttribute(policy.RequiredRole));
        if (policy.RequiredFeature is not null)
        {
            builder.WithMetadata(new RequiredFeatureAttribute(policy.RequiredFeature));
        }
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
            ManagementSecurityMiddleware.ApplySecurityHeaders(ctx.Response, correlationId);

            if (ctx.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
            {
                await ManagementSecurityMiddleware.WriteProblemAsync(
                    ctx,
                    ErrorCatalog.ToProblem(ErrorCode.NotFound, correlationId, "API endpoint was not found."));
                return;
            }

            if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
            {
                TunnelProblem problem = ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "HTTP method not allowed.");
                await ManagementSecurityMiddleware.WriteProblemAsync(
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

        AuthIdentity? caller = ctx.GetManagementIdentity()
            ?? identityResolver.ResolveCaller(ctx, options.ManagementConfig);

        if (caller is null)
        {
            ErrorCode authCode = ctx.User.Identity?.IsAuthenticated == true
                ? ErrorCode.AccessDenied
                : ErrorCode.AuthRequired;
            await ManagementSecurityMiddleware.WriteProblemAsync(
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

            if (ctx.Request.Headers.TryGetValue(ManagementSecurityMiddleware.ConfirmProductionHeaderName, out StringValues confirmValues))
            {
                string rawConfirm = confirmValues.ToString();
                if (!string.IsNullOrWhiteSpace(rawConfirm))
                {
                    if (!bool.TryParse(rawConfirm, out confirmProduction))
                    {
                        await ManagementSecurityMiddleware.WriteProblemAsync(
                            ctx,
                            ErrorCatalog.ToProblem(
                                ErrorCode.InvalidRequest,
                                correlationId,
                                $"Header '{ManagementSecurityMiddleware.ConfirmProductionHeaderName}' must be a boolean."));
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
                await ManagementSecurityMiddleware.WriteProblemAsync(ctx, bodyProblem!);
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

        ManagementCommandResponse commandResponse;
        using (ManagementCorrelationContext.Push(correlationId))
        {
            commandResponse = await dispatcher.DispatchAsync(
                commandRequest,
                caller,
                ctx.RequestAborted);
        }

        await WriteCommandResponseAsync(ctx, options, operationId, correlationId, commandResponse);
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
                if (totalRead > ManagementSecurityOptions.DefaultMaxRequestBodyBytes)
                {
                    TunnelProblem tooLarge = ErrorCatalog.ToProblem(
                        ErrorCode.InvalidRequest,
                        correlationId,
                        $"PAYLOAD_TOO_LARGE: Request body exceeds maximum allowed size of {ManagementSecurityOptions.DefaultMaxRequestBodyBytes} bytes.");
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
        Guid correlationId,
        ManagementCommandResponse response)
    {
        ctx.Response.Headers[ManagementSecurityMiddleware.CorrelationIdHeaderName] = correlationId.ToString("D");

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
            TunnelProblem alignedProblem = problem.CorrelationId == correlationId
                ? problem
                : problem with { CorrelationId = correlationId };
            await ManagementSecurityMiddleware.WriteProblemAsync(ctx, alignedProblem);
            return;
        }

        ctx.Response.StatusCode = response.Status;
        ctx.Response.ContentType = response.ContentType ?? "application/json; charset=utf-8";
        if (response.Body is not null)
        {
            await JsonSerializer.SerializeAsync(ctx.Response.Body, response.Body, ManagementJsonOptions.Default, ctx.RequestAborted);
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
            await ManagementSecurityMiddleware.WriteProblemAsync(
                ctx,
                ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Invalid static asset path."));
            return;
        }

        string? wwwroot = ResolveWwwRootPath(options);
        if (wwwroot is not null)
        {
            string fullRoot = Path.GetFullPath(wwwroot);
            string fullRootWithSeparator = Path.EndsInDirectorySeparator(fullRoot)
                ? fullRoot
                : fullRoot + Path.DirectorySeparatorChar;
            string candidatePath = Path.GetFullPath(Path.Combine(fullRoot, relativePath.Replace('/', Path.DirectorySeparatorChar)));

            StringComparison pathComparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

            if (candidatePath.StartsWith(fullRootWithSeparator, pathComparison) && File.Exists(candidatePath))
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

        await ManagementSecurityMiddleware.WriteProblemAsync(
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

    private static Guid ResolveCorrelationId(HttpContext ctx)
    {
        Guid correlationId = ctx.GetManagementCorrelationId();
        return correlationId != Guid.Empty ? correlationId : Guid.NewGuid();
    }
}
