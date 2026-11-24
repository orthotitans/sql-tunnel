namespace SqlTunnel.Security.Tests.Management;

using System.Security.Claims;
using System.Security.Principal;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Management.Auth;
using Xunit;

public sealed class WindowsRoleResolverTests
{
    private const string AdminGroupSid = "S-1-5-21-1000-2000-3000-1001";
    private const string OperatorGroupSid = "S-1-5-21-1000-2000-3000-1002";
    private const string OwnerSid = "S-1-5-21-1000-2000-3000-500";
    private const string OtherUserSid = "S-1-5-21-1000-2000-3000-999";

    [Fact]
    public void ResolveSnapshot_AdminGroupMember_ReturnsAdminAndInheritsOperator()
    {
        WindowsSidRoleResolver resolver = CreateResolver();
        WindowsPrincipalSnapshot caller = new(
            OtherUserSid,
            @"DOMAIN\alice",
            [AdminGroupSid, OperatorGroupSid]);

        RoleResolutionResult result = resolver.ResolveSnapshot(caller);

        Assert.True(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.Admin, result.Role);
        Assert.NotNull(result.Identity);
        Assert.Equal(ManagementRole.Admin, result.Identity.Role);
        Assert.Equal(OtherUserSid, result.Identity.ActorSid);
        Assert.False(result.Identity.IsLocalOwner);
        Assert.True(OperationAuthorizationCatalog.IsAuthorizedForRole(result.Identity.Role, ManagementRole.Operator));
        Assert.True(OperationAuthorizationCatalog.IsAuthorizedForRole(result.Identity.Role, ManagementRole.Admin));
    }

    [Fact]
    public void ResolveSnapshot_OperatorGroupMember_ReturnsOperatorAndDeniedAdminActions()
    {
        WindowsSidRoleResolver resolver = CreateResolver();
        WindowsPrincipalSnapshot caller = new(
            OtherUserSid,
            @"DOMAIN\bob",
            [OperatorGroupSid]);

        RoleResolutionResult result = resolver.ResolveSnapshot(caller);

        Assert.True(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.Operator, result.Role);
        Assert.NotNull(result.Identity);
        Assert.Equal(ManagementRole.Operator, result.Identity.Role);
        Assert.True(OperationAuthorizationCatalog.IsAuthorizedForRole(result.Identity.Role, ManagementRole.Operator));
        Assert.False(OperationAuthorizationCatalog.IsAuthorizedForRole(result.Identity.Role, ManagementRole.Admin));
    }

    [Fact]
    public void ResolveSnapshot_NonMember_ReturnsDenied()
    {
        WindowsSidRoleResolver resolver = CreateResolver();
        WindowsPrincipalSnapshot caller = new(
            OtherUserSid,
            @"DOMAIN\eve",
            ["S-1-5-21-1000-2000-3000-7777"]);

        RoleResolutionResult result = resolver.ResolveSnapshot(caller);

        Assert.False(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.None, result.Role);
        Assert.Null(result.Identity);
    }

    [Fact]
    public void ResolveSnapshot_Unauthenticated_ReturnsDenied()
    {
        WindowsSidRoleResolver resolver = CreateResolver();
        WindowsPrincipalSnapshot caller = new(
            OtherUserSid,
            @"DOMAIN\alice",
            [AdminGroupSid],
            IsAuthenticated: false);

        RoleResolutionResult result = resolver.ResolveSnapshot(caller);

        Assert.False(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.None, result.Role);
    }

    [Fact]
    public void ResolveSnapshot_PortableMode_GrantsOnlyOwnerAndDeniesOtherUsers()
    {
        WindowsSidRoleResolver resolver = new(
            new WindowsRoleResolverOptions
            {
                AdminGroup = AdminGroupSid,
                OperatorGroup = OperatorGroupSid,
                PortableMode = true,
                PortableOwnerSid = OwnerSid
            },
            new TestPrincipalEvaluator());

        RoleResolutionResult ownerResult = resolver.ResolveSnapshot(
            new WindowsPrincipalSnapshot(OwnerSid, @"HOST\owner", []));
        RoleResolutionResult otherResult = resolver.ResolveSnapshot(
            new WindowsPrincipalSnapshot(OtherUserSid, @"HOST\other", [AdminGroupSid]));

        Assert.True(ownerResult.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.Admin, ownerResult.Role);
        Assert.True(ownerResult.Identity!.IsLocalOwner);

        Assert.False(otherResult.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.None, otherResult.Role);
        Assert.Null(otherResult.Identity);
    }

    [Fact]
    public void ProductionResolver_RejectsNonWindowsClaimsPrincipal_NoBypass()
    {
        WindowsSidRoleResolver productionResolver = new(
            WindowsRoleResolverOptions.FromConfig(
                new ManagementConfig(true, "127.0.0.1", 8787, AdminGroupSid, OperatorGroupSid)));

        ClaimsIdentity spoofedIdentity = new(
            [
                new Claim(ClaimTypes.PrimarySid, OwnerSid),
                new Claim(ClaimTypes.GroupSid, AdminGroupSid),
                new Claim(ClaimTypes.Name, @"DOMAIN\spoof")
            ],
            "FakeScheme");
        ClaimsPrincipal spoofedPrincipal = new(spoofedIdentity);

        RoleResolutionResult result = productionResolver.Resolve(spoofedPrincipal);

        Assert.False(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.None, result.Role);
    }

    [Fact]
    public void ProductionResolver_OnWindows_ResolvesRealCurrentWindowsIdentity()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        string currentSid = current.User!.Value;

        WindowsSidRoleResolver resolver = new(new WindowsRoleResolverOptions
        {
            AdminGroup = currentSid,
            OperatorGroup = currentSid,
            PortableMode = true,
            PortableOwnerSid = currentSid
        });

        RoleResolutionResult result = resolver.ResolveCurrentWindowsIdentity();

        Assert.True(result.IsAuthorized);
        Assert.Equal(ResolvedManagementRole.Admin, result.Role);
        Assert.Equal(currentSid, result.Identity!.ActorSid);
        Assert.True(result.Identity.IsLocalOwner);
    }

    private static WindowsSidRoleResolver CreateResolver() =>
        new(
            new WindowsRoleResolverOptions
            {
                AdminGroup = AdminGroupSid,
                OperatorGroup = OperatorGroupSid
            },
            new TestPrincipalEvaluator());

    private sealed class TestPrincipalEvaluator : IWindowsPrincipalEvaluator
    {
        public WindowsPrincipalSnapshot? ExtractFromClaimsPrincipal(ClaimsPrincipal? principal) => null;

        public WindowsPrincipalSnapshot? GetCurrentWindowsIdentity() => null;

        public bool IsMemberOfGroup(WindowsPrincipalSnapshot snapshot, string groupSid) =>
            snapshot.GroupSids.Contains(groupSid, StringComparer.OrdinalIgnoreCase);

        public string? ResolveGroupToSid(string? groupNameOrSid) => groupNameOrSid;
    }
}
