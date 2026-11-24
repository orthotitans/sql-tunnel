namespace SqlTunnel.Management.Hosting;

using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Endpoints;

internal static class ManagementHttpConstants
{
    public const string CorrelationIdItemKey = "SqlTunnel.Management.CorrelationId";
    public const string AuthIdentityItemKey = "SqlTunnel.Management.AuthIdentity";
    public const int MaxRequestBodyBytes = 1024 * 1024;
    public const string CsrfHeaderName = "X-CSRF-Token";
    public const string CorrelationHeaderName = "X-Correlation-ID";
    public const string ConfirmProductionHeaderName = "X-Confirm-Production";
    public const string CspHeaderValue =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
}

internal sealed class DefaultManagementSecurityConfigurer : IManagementSecurityConfigurer
{
    public void ConfigureServices(IServiceCollection services, ManagementHostOptions options)
    {
        if (options.EnableNegotiateAuthentication)
        {
            services.AddAuthentication(NegotiateDefaults.AuthenticationScheme)
                .AddNegotiate();
        }

        services.AddAuthorization();
    }

    public void ConfigureMiddleware(IApplicationBuilder app, ManagementHostOptions options)
    {
        app.UseAuthentication();
        app.UseMiddleware<DefaultManagementSecurityMiddleware>(options);
        app.UseAuthorization();
    }
}

internal sealed class DefaultManagementSecurityMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ManagementHostOptions _options;
    private readonly IManagementIdentityResolver _identityResolver;
    private readonly ICsrfTokenIssuer _csrfTokenIssuer;
    private readonly string _expectedHost;
    private readonly string _expectedOrigin;

    public DefaultManagementSecurityMiddleware(
        RequestDelegate next,
        ManagementHostOptions options,
        IManagementIdentityResolver identityResolver,
        ICsrfTokenIssuer csrfTokenIssuer)
    {
        _next = next;
        _options = options;
        _identityResolver = identityResolver;
        _csrfTokenIssuer = csrfTokenIssuer;

        string hostPart = IPAddress.TryParse(options.ManagementConfig.BindAddress, out IPAddress? ip) &&
                          ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{ip}]"
            : options.ManagementConfig.BindAddress;

        _expectedHost = string.Create(CultureInfo.InvariantCulture, $"{hostPart}:{options.ManagementConfig.Port}");
        _expectedOrigin = $"http://{_expectedHost}";
    }

    public async Task InvokeAsync(HttpContext context)
    {
        Guid correlationId = Guid.NewGuid();
        context.Items[ManagementHttpConstants.CorrelationIdItemKey] = correlationId;

        ApplySecurityHeaders(context.Response, correlationId);

        if (!_options.UseTestServer)
        {
            IPAddress? remoteIp = context.Connection.RemoteIpAddress;
            if (remoteIp is null || !IPAddress.IsLoopback(remoteIp))
            {
                await WriteProblemAsync(
                    context,
                    ErrorCatalog.ToProblem(ErrorCode.OriginDenied, correlationId, "Remote management connections are prohibited."));
                return;
            }
        }

        string? hostHeader = context.Request.Host.Value;
        if (!string.Equals(hostHeader, _expectedHost, StringComparison.OrdinalIgnoreCase))
        {
            await WriteProblemAsync(
                context,
                ErrorCatalog.ToProblem(ErrorCode.OriginDenied, correlationId, "Invalid Host header."));
            return;
        }

        if (context.Request.ContentLength is > ManagementHttpConstants.MaxRequestBodyBytes)
        {
            TunnelProblem problem = ErrorCatalog.ToProblem(
                ErrorCode.InvalidRequest,
                correlationId,
                $"Request body exceeds maximum allowed size of {ManagementHttpConstants.MaxRequestBodyBytes} bytes.");
            await WriteProblemAsync(context, problem with { Status = StatusCodes.Status413PayloadTooLarge });
            return;
        }

        if (context.User.Identity is null || !context.User.Identity.IsAuthenticated)
        {
            if (_options.EnableNegotiateAuthentication)
            {
                context.Response.Headers.Append("WWW-Authenticate", "Negotiate");
            }

            await WriteProblemAsync(
                context,
                ErrorCatalog.ToProblem(ErrorCode.AuthRequired, correlationId));
            return;
        }

        AuthIdentity? caller = _identityResolver.ResolveCaller(context, _options.ManagementConfig);
        if (caller is null)
        {
            await WriteProblemAsync(
                context,
                ErrorCatalog.ToProblem(ErrorCode.AccessDenied, correlationId, "Caller is not a member of an approved management group."));
            return;
        }

        context.Items[ManagementHttpConstants.AuthIdentityItemKey] = caller;

        if (IsMutatingMethod(context.Request.Method))
        {
            string origin = context.Request.Headers.Origin.ToString();
            if (string.IsNullOrWhiteSpace(origin) ||
                !string.Equals(origin, _expectedOrigin, StringComparison.OrdinalIgnoreCase))
            {
                await WriteProblemAsync(
                    context,
                    ErrorCatalog.ToProblem(ErrorCode.OriginDenied, correlationId, "Missing or untrusted Origin header."));
                return;
            }

            string csrfToken = context.Request.Headers[ManagementHttpConstants.CsrfHeaderName].ToString();
            if (!_csrfTokenIssuer.ValidateToken(caller, csrfToken))
            {
                await WriteProblemAsync(
                    context,
                    ErrorCatalog.ToProblem(ErrorCode.AccessDenied, correlationId, "Missing, expired, or invalid anti-CSRF token."));
                return;
            }
        }

        await _next(context);
    }

    internal static void ApplySecurityHeaders(HttpResponse response, Guid correlationId)
    {
        response.Headers[ManagementHttpConstants.CorrelationHeaderName] = correlationId.ToString("D");
        response.Headers.CacheControl = "no-store";
        response.Headers.ContentSecurityPolicy = ManagementHttpConstants.CspHeaderValue;
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers.XFrameOptions = "DENY";
    }

    internal static async Task WriteProblemAsync(HttpContext context, TunnelProblem problem)
    {
        context.Response.StatusCode = problem.Status;
        context.Response.ContentType = "application/problem+json; charset=utf-8";
        await JsonSerializer.SerializeAsync(context.Response.Body, problem, TunnelJsonOptions.Default, context.RequestAborted);
    }

    private static bool IsMutatingMethod(string method) =>
        HttpMethods.IsPost(method) ||
        HttpMethods.IsPut(method) ||
        HttpMethods.IsDelete(method) ||
        HttpMethods.IsPatch(method);
}
