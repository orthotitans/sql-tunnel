namespace SqlTunnel.Tray;

using System.Diagnostics;
using SqlTunnel.Management.Contracts;

public sealed record SsmsLaunchSpec(
    string ExecutablePath,
    IReadOnlyList<string> Arguments,
    string DisplayCommand,
    string ServerArgument);

public sealed record SsmsLaunchResult(
    bool Succeeded,
    string? ErrorMessage,
    SsmsLaunchSpec? LaunchSpec = null)
{
    public static SsmsLaunchResult Success(SsmsLaunchSpec spec) => new(true, null, spec);

    public static SsmsLaunchResult Failure(string errorMessage) => new(false, errorMessage);
}

public interface IProcessLauncher
{
    void LaunchExecutable(string fileName, IReadOnlyList<string> arguments);

    void OpenUri(Uri uri);
}

public sealed class SystemProcessLauncher : IProcessLauncher
{
    public static SystemProcessLauncher Instance { get; } = new();

    public void LaunchExecutable(string fileName, IReadOnlyList<string> arguments)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(arguments);

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false
        };

        foreach (string arg in arguments)
        {
            startInfo.ArgumentList.Add(arg);
        }

        using Process? process = Process.Start(startInfo);
        if (process is null)
        {
            throw new InvalidOperationException($"Failed to start process '{fileName}'.");
        }
    }

    public void OpenUri(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);

        var startInfo = new ProcessStartInfo
        {
            FileName = uri.AbsoluteUri,
            UseShellExecute = true
        };

        using Process? _ = Process.Start(startInfo);
    }
}

public sealed class SsmsLaunchHelper
{
    private readonly IProcessLauncher _processLauncher;
    private readonly Func<string, bool> _fileExists;
    private readonly IReadOnlyList<string> _candidatePaths;

    public SsmsLaunchHelper(
        IProcessLauncher? processLauncher = null,
        Func<string, bool>? fileExists = null,
        IReadOnlyList<string>? candidatePaths = null)
    {
        _processLauncher = processLauncher ?? SystemProcessLauncher.Instance;
        _fileExists = fileExists ?? File.Exists;
        _candidatePaths = candidatePaths ?? GetDefaultCandidatePaths();
    }

    public static SsmsLaunchSpec BuildLaunchSpec(RouteSummaryDto route, string executablePath = "ssms.exe")
    {
        ArgumentNullException.ThrowIfNull(route);
        if (!ConnectionEndpoint.TryParse(route.LocalEndpoint, out ConnectionEndpoint? endpoint) || endpoint is null)
        {
            throw new InvalidOperationException(
                $"Route '{route.Id}' does not have a valid local loopback endpoint.");
        }

        return BuildLaunchSpec(endpoint, executablePath);
    }

    public static SsmsLaunchSpec BuildLaunchSpec(ConnectionEndpoint endpoint, string executablePath = "ssms.exe")
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);

        ConnectionEndpoint validated = ConnectionEndpoint.CreateValidated(endpoint.BindAddress, endpoint.LocalPort);
        string serverArg = ValidateServerArgument(validated.SsmsServerToken);
        string[] arguments = ["-S", serverArg];
        string displayCommand = $"ssms.exe -S {serverArg}";

        return new SsmsLaunchSpec(executablePath, arguments, displayCommand, serverArg);
    }

    public static string ValidateServerArgument(string serverArgument)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverArgument);
        string trimmed = serverArgument.Trim();

        foreach (char ch in trimmed)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) ||
                ch is '"' or '\'' or '&' or '|' or ';' or '<' or '>' or '$' or '`' or '(' or ')' or '{' or '}')
            {
                throw new ArgumentException(
                    "SSMS server target contains disallowed characters.",
                    nameof(serverArgument));
            }
        }

        if (!ConnectionEndpoint.TryParse(trimmed, out ConnectionEndpoint? parsed) || parsed is null)
        {
            throw new ArgumentException(
                "SSMS server target must be a validated local loopback endpoint (127.0.0.1,<port> or [::1],<port>).",
                nameof(serverArgument));
        }

        return parsed.SsmsServerToken;
    }

    public static Uri ValidateManagementUiUri(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);

        if (!uri.IsAbsoluteUri || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Management UI URI must be an absolute HTTP URI.", nameof(uri));
        }

        if (!string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal) &&
            !string.Equals(uri.Host, "::1", StringComparison.Ordinal) &&
            !string.Equals(uri.Host, "[::1]", StringComparison.Ordinal))
        {
            throw new ArgumentException("Management UI URI host must strictly be 127.0.0.1 or ::1.", nameof(uri));
        }

        if (uri.Port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(uri), "Management UI port must be between 1 and 65535.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ArgumentException("Management UI URI cannot contain user info, query, or fragment.", nameof(uri));
        }

        return uri;
    }

    public string? ResolveSsmsExecutable()
    {
        foreach (string path in _candidatePaths)
        {
            if (!string.IsNullOrWhiteSpace(path) && _fileExists(path))
            {
                return path;
            }
        }

        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                try
                {
                    string candidate = Path.Combine(dir, "ssms.exe");
                    if (_fileExists(candidate))
                    {
                        return candidate;
                    }
                }
                catch (ArgumentException)
                {
                    // Ignore malformed PATH segments.
                }
            }
        }

        return null;
    }

    public SsmsLaunchResult Launch(RouteSummaryDto route)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (!route.Enabled)
        {
            return SsmsLaunchResult.Failure($"Mapping '{route.Label}' is disabled.");
        }

        if (!ConnectionEndpoint.TryParse(route.LocalEndpoint, out ConnectionEndpoint? endpoint) || endpoint is null)
        {
            return SsmsLaunchResult.Failure($"Mapping '{route.Label}' has no active local loopback endpoint.");
        }

        return Launch(endpoint);
    }

    public SsmsLaunchResult Launch(ConnectionEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        string? executablePath = ResolveSsmsExecutable();
        if (executablePath is null)
        {
            return SsmsLaunchResult.Failure(
                "SQL Server Management Studio (ssms.exe) was not found on this workstation. Copy the connection string or server address instead.");
        }

        SsmsLaunchSpec spec = BuildLaunchSpec(endpoint, executablePath);
        try
        {
            _processLauncher.LaunchExecutable(spec.ExecutablePath, spec.Arguments);
            return SsmsLaunchResult.Success(spec);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return SsmsLaunchResult.Failure($"Unable to launch SSMS: {ex.Message}");
        }
    }

    public void OpenManagementUi(Uri managementUiUri)
    {
        Uri validated = ValidateManagementUiUri(managementUiUri);
        _processLauncher.OpenUri(validated);
    }

    private static List<string> GetDefaultCandidatePaths()
    {
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

        List<string> candidates = [];
        string[] roots = [programFiles, programFilesX86];
        string[] versions = ["21", "20", "19", "18"];

        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            foreach (string version in versions)
            {
                candidates.Add(Path.Combine(
                    root,
                    $"Microsoft SQL Server Management Studio {version}",
                    "Common7",
                    "IDE",
                    "Ssms.exe"));
            }

            candidates.Add(Path.Combine(
                root,
                "Microsoft SQL Server Management Studio",
                "Common7",
                "IDE",
                "Ssms.exe"));
        }

        return candidates;
    }
}
