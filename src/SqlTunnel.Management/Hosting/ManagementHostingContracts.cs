namespace SqlTunnel.Management.Hosting;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public sealed class ManagementHostOptions
{
    public required ManagementConfig ManagementConfig { get; init; }

    public TunnelRole Role { get; init; } = TunnelRole.Gateway;

    public string InstanceId { get; init; } = "default";

    public string? StaticAssetsPath { get; init; }

    public bool UseTestServer { get; init; }

    public bool EnableNegotiateAuthentication { get; init; } = true;

    public bool PortableMode { get; init; }

    public string? PortableOwnerSid { get; init; }

    public Action<IWebHostBuilder>? ConfigureWebHost { get; init; }

    public Action<IServiceCollection>? ConfigureAdditionalServices { get; init; }
}

public interface IManagementSecurityConfigurer
{
    void ConfigureServices(IServiceCollection services, ManagementHostOptions options);

    void ConfigureMiddleware(IApplicationBuilder app, ManagementHostOptions options);
}

public interface IManagementIdentityResolver
{
    AuthIdentity? ResolveCaller(HttpContext httpContext, ManagementConfig managementConfig);
}
