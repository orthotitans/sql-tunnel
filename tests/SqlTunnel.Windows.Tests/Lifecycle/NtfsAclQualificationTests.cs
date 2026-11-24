namespace SqlTunnel.Windows.Tests.Lifecycle;

using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

/// <summary>
/// Qualifies strict NTFS ACL isolation requirements (WIN-02, WIN-04).
/// </summary>
public sealed class NtfsAclQualificationTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly List<string> _lockedDirectories = [];

    public NtfsAclQualificationTests()
    {
        _tempRoot = LifecycleTestFixture.CreateTempDirectory("NtfsAcl");
    }

    public void Dispose()
    {
        SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
        foreach (string lockedDir in _lockedDirectories)
        {
            try
            {
                if (Directory.Exists(lockedDir) && currentUser is not null)
                {
                    var dirInfo = new DirectoryInfo(lockedDir);
                    DirectorySecurity recoveryAcl = new();
                    recoveryAcl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    recoveryAcl.AddAccessRule(new FileSystemAccessRule(
                        currentUser,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    dirInfo.SetAccessControl(recoveryAcl);
                }
            }
            catch (UnauthorizedAccessException)
            {
            }
            catch (IOException)
            {
            }
        }

        LifecycleTestFixture.TryDeleteDirectory(_tempRoot);
    }

    [Fact]
    public void RestrictedDirectoryAcl_DisablesInheritanceAndExcludesUsersAndEveryone()
    {
        string restrictedDir = Path.Combine(_tempRoot, "GatewayData");
        Directory.CreateDirectory(restrictedDir);

        SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
        SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Current Windows identity has no SID.");

        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        acl.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));

        if (!currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid))
        {
            acl.AddAccessRule(new FileSystemAccessRule(
                currentUserSid,
                FileSystemRights.FullControl,
                inheritAll,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        var dirInfo = new DirectoryInfo(restrictedDir);
        dirInfo.SetAccessControl(acl);

        DirectorySecurity effectiveAcl = dirInfo.GetAccessControl();
        Assert.True(effectiveAcl.AreAccessRulesProtected, "NTFS inheritance must be disabled.");

        AuthorizationRuleCollection rules = effectiveAcl.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));

        SecurityIdentifier usersSid = new(WellKnownSidType.BuiltinUsersSid, null);
        SecurityIdentifier everyoneSid = new(WellKnownSidType.WorldSid, null);
        SecurityIdentifier authUsersSid = new(WellKnownSidType.AuthenticatedUserSid, null);

        var allowedSids = new HashSet<SecurityIdentifier>();
        foreach (FileSystemAccessRule rule in rules)
        {
            Assert.False(rule.IsInherited, $"Unexpected inherited rule for {rule.IdentityReference.Value}.");
            Assert.NotEqual(usersSid, rule.IdentityReference);
            Assert.NotEqual(everyoneSid, rule.IdentityReference);
            Assert.NotEqual(authUsersSid, rule.IdentityReference);

            if (rule.AccessControlType == AccessControlType.Allow && rule.IdentityReference is SecurityIdentifier sid)
            {
                allowedSids.Add(sid);
            }
        }

        Assert.Contains(systemSid, allowedSids);
        Assert.Contains(adminsSid, allowedSids);

        // Verify child file created under the restricted root inherits protection and excludes Users/Everyone.
        string childSettings = Path.Combine(restrictedDir, "settings.json");
        File.WriteAllText(childSettings, "{}");

        FileSecurity childAcl = new FileInfo(childSettings).GetAccessControl();
        AuthorizationRuleCollection childRules = childAcl.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));

        foreach (FileSystemAccessRule rule in childRules)
        {
            Assert.NotEqual(usersSid, rule.IdentityReference);
            Assert.NotEqual(everyoneSid, rule.IdentityReference);
            Assert.NotEqual(authUsersSid, rule.IdentityReference);
        }
    }

    [Fact]
    public void RestrictedDirectoryAcl_WithOnlySystemAndAdmins_DeniesNonPrivilegedAccess()
    {
        string lockedDir = Path.Combine(_tempRoot, "AdminOnlyData");
        Directory.CreateDirectory(lockedDir);
        _lockedDirectories.Add(lockedDir);

        SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
        SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier usersSid = new(WellKnownSidType.BuiltinUsersSid, null);
        SecurityIdentifier everyoneSid = new(WellKnownSidType.WorldSid, null);

        const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(
            usersSid,
            FileSystemRights.FullControl,
            inheritAll,
            PropagationFlags.None,
            AccessControlType.Deny));

        var dirInfo = new DirectoryInfo(lockedDir);
        dirInfo.SetAccessControl(acl);

        DirectorySecurity effectiveAcl = dirInfo.GetAccessControl();
        Assert.True(effectiveAcl.AreAccessRulesProtected);

        AuthorizationRuleCollection rules = effectiveAcl.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));

        bool hasUsersDeny = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            Assert.False(rule.IsInherited);
            Assert.NotEqual(everyoneSid, rule.IdentityReference);
            if (rule.IdentityReference.Equals(usersSid))
            {
                Assert.Equal(AccessControlType.Deny, rule.AccessControlType);
                hasUsersDeny = true;
            }
        }

        Assert.True(hasUsersDeny, "Expected explicit Deny rule for BUILTIN\\Users.");

        if (!LifecycleTestFixture.IsCurrentProcessElevated())
        {
            string probeFile = Path.Combine(lockedDir, "unprivileged-write.txt");
            Assert.Throws<UnauthorizedAccessException>(() => File.WriteAllText(probeFile, "denied"));
        }
    }
}
