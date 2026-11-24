namespace SqlTunnel.Management.Auth;

using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Principal;
using System.Text.RegularExpressions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public enum ResolvedManagementRole
{
    None = 0,
    Operator = 1,
    Admin = 2
}

public sealed record RoleResolutionResult(
    ResolvedManagementRole Role,
    AuthIdentity? Identity)
{
    public static RoleResolutionResult Denied { get; } = new(ResolvedManagementRole.None, null);

    public bool IsAuthorized =>
        Role is ResolvedManagementRole.Admin or ResolvedManagementRole.Operator && Identity is not null;
}

public sealed record WindowsRoleResolverOptions
{
    public required string AdminGroup { get; init; }

    public required string OperatorGroup { get; init; }

    public bool PortableMode { get; init; }

    public string? PortableOwnerSid { get; init; }

    public static WindowsRoleResolverOptions FromConfig(
        ManagementConfig config,
        bool portableMode = false,
        string? portableOwnerSid = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new WindowsRoleResolverOptions
        {
            AdminGroup = config.AdminGroup,
            OperatorGroup = config.OperatorGroup,
            PortableMode = portableMode,
            PortableOwnerSid = portableOwnerSid
        };
    }
}

public sealed record WindowsPrincipalSnapshot(
    string ActorSid,
    string AccountName,
    IReadOnlyCollection<string> GroupSids,
    bool IsAuthenticated = true);

public interface IWindowsPrincipalEvaluator
{
    WindowsPrincipalSnapshot? ExtractFromClaimsPrincipal(ClaimsPrincipal? principal);

    WindowsPrincipalSnapshot? GetCurrentWindowsIdentity();

    bool IsMemberOfGroup(WindowsPrincipalSnapshot snapshot, string groupSid);

    string? ResolveGroupToSid(string? groupNameOrSid);
}

public interface IWindowsRoleResolver
{
    RoleResolutionResult Resolve(ClaimsPrincipal? principal);

    RoleResolutionResult ResolveCurrentWindowsIdentity();
}

public sealed partial class WindowsSidRoleResolver : IWindowsRoleResolver
{
    private readonly IWindowsPrincipalEvaluator _evaluator;
    private readonly bool _portableMode;
    private readonly string? _portableOwnerSid;
    private readonly string? _adminGroupSid;
    private readonly string? _operatorGroupSid;

    public WindowsSidRoleResolver(WindowsRoleResolverOptions options)
        : this(options, SystemWindowsPrincipalEvaluator.Instance)
    {
    }

    public WindowsSidRoleResolver(
        WindowsRoleResolverOptions options,
        IWindowsPrincipalEvaluator evaluator)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(evaluator);

        _evaluator = evaluator;
        _portableMode = options.PortableMode;
        _portableOwnerSid = NormalizeSidOrResolveOwner(options.PortableOwnerSid, options.PortableMode, evaluator);
        _adminGroupSid = evaluator.ResolveGroupToSid(options.AdminGroup);
        _operatorGroupSid = evaluator.ResolveGroupToSid(options.OperatorGroup);
    }

    public RoleResolutionResult Resolve(ClaimsPrincipal? principal)
    {
        WindowsPrincipalSnapshot? snapshot = _evaluator.ExtractFromClaimsPrincipal(principal);
        return ResolveSnapshot(snapshot);
    }

    public RoleResolutionResult ResolveCurrentWindowsIdentity()
    {
        WindowsPrincipalSnapshot? snapshot = _evaluator.GetCurrentWindowsIdentity();
        return ResolveSnapshot(snapshot);
    }

    public RoleResolutionResult ResolveSnapshot(WindowsPrincipalSnapshot? snapshot)
    {
        if (snapshot is null ||
            !snapshot.IsAuthenticated ||
            string.IsNullOrWhiteSpace(snapshot.ActorSid) ||
            string.IsNullOrWhiteSpace(snapshot.AccountName))
        {
            return RoleResolutionResult.Denied;
        }

        if (_portableMode)
        {
            if (_portableOwnerSid is not null &&
                string.Equals(snapshot.ActorSid, _portableOwnerSid, StringComparison.OrdinalIgnoreCase))
            {
                return new RoleResolutionResult(
                    ResolvedManagementRole.Admin,
                    new AuthIdentity(snapshot.ActorSid, snapshot.AccountName, ManagementRole.Admin, IsLocalOwner: true));
            }

            return RoleResolutionResult.Denied;
        }

        if (_adminGroupSid is not null && _evaluator.IsMemberOfGroup(snapshot, _adminGroupSid))
        {
            return new RoleResolutionResult(
                ResolvedManagementRole.Admin,
                new AuthIdentity(snapshot.ActorSid, snapshot.AccountName, ManagementRole.Admin, IsLocalOwner: false));
        }

        if (_operatorGroupSid is not null && _evaluator.IsMemberOfGroup(snapshot, _operatorGroupSid))
        {
            return new RoleResolutionResult(
                ResolvedManagementRole.Operator,
                new AuthIdentity(snapshot.ActorSid, snapshot.AccountName, ManagementRole.Operator, IsLocalOwner: false));
        }

        return RoleResolutionResult.Denied;
    }

    internal static bool IsSidFormat(string value) => SidRegex().IsMatch(value);

    private static string? NormalizeSidOrResolveOwner(
        string? configuredOwnerSid,
        bool portableMode,
        IWindowsPrincipalEvaluator evaluator)
    {
        if (!portableMode)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(configuredOwnerSid))
        {
            string trimmed = configuredOwnerSid.Trim();
            return IsSidFormat(trimmed) ? trimmed : evaluator.ResolveGroupToSid(trimmed);
        }

        return evaluator.GetCurrentWindowsIdentity()?.ActorSid;
    }

    [GeneratedRegex("^S-1-\\d+(?:-\\d+)+$", RegexOptions.CultureInvariant)]
    private static partial Regex SidRegex();

    internal sealed class SystemWindowsPrincipalEvaluator : IWindowsPrincipalEvaluator
    {
        public static SystemWindowsPrincipalEvaluator Instance { get; } = new();

        private SystemWindowsPrincipalEvaluator()
        {
        }

        public WindowsPrincipalSnapshot? ExtractFromClaimsPrincipal(ClaimsPrincipal? principal)
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            if (principal?.Identity is not WindowsIdentity winIdentity)
            {
                return null;
            }

            return ExtractFromWindowsIdentity(winIdentity);
        }

        public WindowsPrincipalSnapshot? GetCurrentWindowsIdentity()
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            using WindowsIdentity current = WindowsIdentity.GetCurrent();
            return ExtractFromWindowsIdentity(current);
        }

        public bool IsMemberOfGroup(WindowsPrincipalSnapshot snapshot, string groupSid)
        {
            if (string.Equals(snapshot.ActorSid, groupSid, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            foreach (string sid in snapshot.GroupSids)
            {
                if (string.Equals(sid, groupSid, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public string? ResolveGroupToSid(string? groupNameOrSid)
        {
            if (string.IsNullOrWhiteSpace(groupNameOrSid))
            {
                return null;
            }

            string trimmed = groupNameOrSid.Trim();
            if (IsSidFormat(trimmed))
            {
                if (!OperatingSystem.IsWindows())
                {
                    return trimmed;
                }

                try
                {
                    return new SecurityIdentifier(trimmed).Value;
                }
                catch (ArgumentException)
                {
                    return null;
                }
            }

            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            return TranslateNtAccountToSid(trimmed);
        }

        [SupportedOSPlatform("windows")]
        private static WindowsPrincipalSnapshot? ExtractFromWindowsIdentity(WindowsIdentity identity)
        {
            if (!identity.IsAuthenticated || identity.IsAnonymous || identity.User is null)
            {
                return null;
            }

            string actorSid = identity.User.Value;
            string accountName = string.IsNullOrWhiteSpace(identity.Name) ? actorSid : identity.Name;

            WindowsPrincipal principal = new(identity);
            HashSet<string> enabledGroups = new(StringComparer.OrdinalIgnoreCase);

            if (identity.Groups is not null)
            {
                foreach (IdentityReference reference in identity.Groups)
                {
                    if (reference is SecurityIdentifier sid && principal.IsInRole(sid))
                    {
                        enabledGroups.Add(sid.Value);
                    }
                }
            }

            return new WindowsPrincipalSnapshot(
                actorSid,
                accountName,
                enabledGroups.ToArray(),
                IsAuthenticated: true);
        }

        [SupportedOSPlatform("windows")]
        private static string? TranslateNtAccountToSid(string accountName)
        {
            try
            {
                NTAccount account = new(accountName);
                IdentityReference sid = account.Translate(typeof(SecurityIdentifier));
                return sid.Value;
            }
            catch (IdentityNotMappedException)
            {
                return null;
            }
            catch (SystemException)
            {
                return null;
            }
        }
    }
}
