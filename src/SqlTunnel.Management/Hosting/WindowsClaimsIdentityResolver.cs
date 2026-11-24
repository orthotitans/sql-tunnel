namespace SqlTunnel.Management.Hosting;

using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public sealed class WindowsClaimsIdentityResolver : IManagementIdentityResolver
{
    public AuthIdentity? ResolveCaller(HttpContext httpContext, ManagementConfig managementConfig)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(managementConfig);

        ClaimsPrincipal user = httpContext.User;
        if (user.Identity is null || !user.Identity.IsAuthenticated)
        {
            return null;
        }

        string? sid = user.FindFirst(ClaimTypes.PrimarySid)?.Value
            ?? user.FindFirst(ClaimTypes.Sid)?.Value
            ?? user.FindFirst("actor_sid")?.Value
            ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? user.Identity.Name;

        if (string.IsNullOrWhiteSpace(sid))
        {
            return null;
        }

        string accountName = user.Identity.Name ?? sid;
        bool isLocalOwner = user.HasClaim(static c => c.Type == "sqltunnel:local_owner" && c.Value == "true");

        ManagementRole? role = ResolveRole(user, managementConfig);
        if (role is null)
        {
            return null;
        }

        return new AuthIdentity(sid, accountName, role.Value, isLocalOwner);
    }

    private static ManagementRole? ResolveRole(ClaimsPrincipal user, ManagementConfig managementConfig)
    {
        if (HasRoleOrGroup(user, managementConfig.AdminGroup) ||
            user.IsInRole("Admin") ||
            user.IsInRole("admin"))
        {
            return ManagementRole.Admin;
        }

        if (HasRoleOrGroup(user, managementConfig.OperatorGroup) ||
            user.IsInRole("Operator") ||
            user.IsInRole("operator"))
        {
            return ManagementRole.Operator;
        }

        return null;
    }

    private static bool HasRoleOrGroup(ClaimsPrincipal user, string groupName)
    {
        if (string.IsNullOrWhiteSpace(groupName))
        {
            return false;
        }

        if (user.IsInRole(groupName))
        {
            return true;
        }

        foreach (Claim claim in user.Claims)
        {
            if ((claim.Type == ClaimTypes.Role || claim.Type == ClaimTypes.GroupSid) &&
                string.Equals(claim.Value, groupName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
