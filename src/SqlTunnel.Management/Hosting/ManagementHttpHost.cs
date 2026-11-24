namespace SqlTunnel.Management.Hosting;

using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;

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
        app.UseMiddleware<ManagementSecurityMiddleware>(options);
        app.UseAuthorization();
    }
}

public static class ManagementServiceCollectionExtensions
{
    public static IServiceCollection AddSqlTunnelManagement(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<IClock>(SystemClock.Instance);
        services.TryAddSingleton(sp => ManagementAuthPipeFactories.CreateCsrfTokenService(sp.GetRequiredService<IClock>()));
        services.TryAddSingleton<ICsrfTokenIssuer>(sp => new CsrfTokenServiceAdapter(sp.GetRequiredService<CsrfTokenService>()));
        services.TryAddSingleton(sp =>
        {
            ManagementHostOptions? hostOptions = sp.GetService<ManagementHostOptions>();
            if (hostOptions is not null)
            {
                return ManagementAuthPipeFactories.CreateRoleResolver(hostOptions);
            }

            ManagementConfig config = sp.GetRequiredService<ManagementConfig>();
            return new WindowsSidRoleResolver(WindowsRoleResolverOptions.FromConfig(config));
        });
        services.TryAddSingleton<WindowsClaimsIdentityResolver>();
        services.TryAddSingleton<IManagementIdentityResolver, CompositeWindowsManagementIdentityResolver>();
        services.TryAddSingleton<IManagementCommandDispatcher, ManagementCommandDispatcher>();
        services.TryAddSingleton<IManagementSecurityConfigurer, DefaultManagementSecurityConfigurer>();

        return services;
    }
}

public static class ManagementHttpHost
{
    public static IPAddress ValidateLoopbackBindAddress(ManagementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        if (config.Port < 1 || config.Port > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(config), config.Port, "Management port must be between 1 and 65535.");
        }

        if (!string.Equals(config.BindAddress, "127.0.0.1", StringComparison.Ordinal) &&
            !string.Equals(config.BindAddress, "::1", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Management bindAddress '{config.BindAddress}' must be strictly '127.0.0.1' or '::1'.",
                nameof(config));
        }

        return IPAddress.Parse(config.BindAddress);
    }

    public static WebApplication Build(ManagementHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        IPAddress bindIp = ValidateLoopbackBindAddress(options.ManagementConfig);

        WebApplicationBuilder builder = WebApplication.CreateBuilder();

        if (options.UseTestServer)
        {
            if (options.ConfigureWebHost is null)
            {
                throw new InvalidOperationException("ConfigureWebHost must be supplied when UseTestServer is true.");
            }

            options.ConfigureWebHost(builder.WebHost);
        }
        else
        {
            builder.WebHost.UseKestrel(kestrel =>
            {
                kestrel.AddServerHeader = false;
                kestrel.Limits.MaxRequestBodySize = ManagementSecurityOptions.DefaultMaxRequestBodyBytes;
                kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(NamedPipeConstants.ReadCommandDeadlineSeconds);
                kestrel.Listen(bindIp, options.ManagementConfig.Port);
            });
            options.ConfigureWebHost?.Invoke(builder.WebHost);
        }

        builder.Services.ConfigureHttpJsonOptions(json =>
        {
            json.SerializerOptions.PropertyNamingPolicy = ManagementJsonOptions.Default.PropertyNamingPolicy;
            json.SerializerOptions.DefaultIgnoreCondition = ManagementJsonOptions.Default.DefaultIgnoreCondition;
            json.SerializerOptions.UnmappedMemberHandling = ManagementJsonOptions.Default.UnmappedMemberHandling;
            foreach (JsonConverter converter in ManagementJsonOptions.Default.Converters)
            {
                json.SerializerOptions.Converters.Add(converter);
            }
        });

        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(options.ManagementConfig);
        options.ConfigureAdditionalServices?.Invoke(builder.Services);
        builder.Services.AddSqlTunnelManagement();

        using ServiceProvider tempProvider = builder.Services.BuildServiceProvider();
        IManagementSecurityConfigurer securityConfigurer = tempProvider.GetRequiredService<IManagementSecurityConfigurer>();
        securityConfigurer.ConfigureServices(builder.Services, options);

        WebApplication app = builder.Build();
        ConfigurePipeline(app, options, app.Services.GetRequiredService<IManagementSecurityConfigurer>());
        return app;
    }

    public static void ConfigurePipeline(
        WebApplication app,
        ManagementHostOptions options,
        IManagementSecurityConfigurer? securityConfigurer = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);

        IManagementSecurityConfigurer resolvedConfigurer =
            securityConfigurer ?? app.Services.GetRequiredService<IManagementSecurityConfigurer>();

        app.UseStatusCodePages(async statusContext =>
        {
            HttpContext httpContext = statusContext.HttpContext;
            if (!httpContext.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (httpContext.Response.HasStarted)
            {
                return;
            }

            Guid correlationId = httpContext.GetManagementCorrelationId();
            if (correlationId == Guid.Empty)
            {
                correlationId = Guid.NewGuid();
            }

            ManagementSecurityMiddleware.ApplySecurityHeaders(httpContext.Response, correlationId);

            int status = httpContext.Response.StatusCode;
            ErrorCode code = status switch
            {
                StatusCodes.Status401Unauthorized => ErrorCode.AuthRequired,
                StatusCodes.Status403Forbidden => ErrorCode.AccessDenied,
                StatusCodes.Status404NotFound => ErrorCode.NotFound,
                _ => ErrorCode.InvalidRequest
            };

            TunnelProblem problem = ErrorCatalog.ToProblem(code, correlationId);
            if (status == StatusCodes.Status405MethodNotAllowed)
            {
                problem = problem with
                {
                    Status = StatusCodes.Status405MethodNotAllowed,
                    Detail = "HTTP method is not supported on this endpoint."
                };
            }

            httpContext.Response.ContentType = "application/problem+json; charset=utf-8";
            await JsonSerializer.SerializeAsync(httpContext.Response.Body, problem, ManagementJsonOptions.Default, httpContext.RequestAborted);
        });

        app.UseRouting();
        resolvedConfigurer.ConfigureMiddleware(app, options);
        app.UseSqlTunnelManagementFallback(options);
        app.MapSqlTunnelManagementEndpoints(options);
    }
}
