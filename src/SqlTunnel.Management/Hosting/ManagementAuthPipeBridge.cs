namespace SqlTunnel.Management.Hosting;

using System.Security.Principal;
using Microsoft.AspNetCore.Http;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Endpoints;

internal sealed class CsrfTokenServiceAdapter(CsrfTokenService inner) : ICsrfTokenIssuer
{
    public string IssueToken(AuthIdentity caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return inner.IssueToken(caller.ActorSid);
    }

    public bool ValidateToken(AuthIdentity caller, string? token)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return inner.ValidateToken(token, caller.ActorSid).IsValid;
    }
}

internal sealed class CompositeWindowsManagementIdentityResolver(
    IWindowsRoleResolver windowsRoleResolver,
    WindowsClaimsIdentityResolver claimsFallback) : IManagementIdentityResolver
{
    public AuthIdentity? ResolveCaller(HttpContext httpContext, ManagementConfig managementConfig)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(managementConfig);

        if (OperatingSystem.IsWindows() && httpContext.User.Identity is WindowsIdentity)
        {
            RoleResolutionResult resolved = windowsRoleResolver.Resolve(httpContext.User);
            return resolved.IsAuthorized ? resolved.Identity : null;
        }

        return claimsFallback.ResolveCaller(httpContext, managementConfig);
    }
}

public static class ManagementAuthPipeFactories
{
    public static IWindowsRoleResolver CreateRoleResolver(ManagementHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new WindowsSidRoleResolver(
            WindowsRoleResolverOptions.FromConfig(
                options.ManagementConfig,
                options.PortableMode,
                options.PortableOwnerSid));
    }

    public static CsrfTokenService CreateCsrfTokenService(IClock clock) => new(clock);
}
