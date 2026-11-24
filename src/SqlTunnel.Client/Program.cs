namespace SqlTunnel.Client;

using SqlTunnel.Client.Cli;
using SqlTunnel.Client.Hosting;
using SqlTunnel.Core.Errors;

/// <summary>
/// Entry point and slim composition root for <c>SqlTunnel.Client.exe</c>.
/// </summary>
public static class Program
{
    public static Task<int> Main(string[] args) =>
        RunCliAsync(args, Console.Out, Console.Error, Console.In);

    internal static async Task<int> RunCliAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        TextReader stdin,
        CancellationToken cancellationToken = default)
    {
        if (!ClientCliParser.TryParse(args, out ClientCliOptions cli, out string? parseError))
        {
            stderr.WriteLine(parseError);
            return (int)CliExitCode.UsageOrValidation;
        }

        if (cli.Command == ClientCommandKind.Version)
        {
            stdout.WriteLine($"SqlTunnel.Client {ClientLifecycleController.ProductVersion}");
            return (int)CliExitCode.Success;
        }

        if (cli.Command == ClientCommandKind.Help)
        {
            stdout.WriteLine(ClientCliParser.GetHelpText());
            return (int)CliExitCode.Success;
        }

        ClientPaths paths = ClientPaths.Resolve(cli);

        return cli.Command switch
        {
            ClientCommandKind.ValidateConfig => await ClientAdminCommands.ExecuteValidateConfigAsync(cli, paths, stdout, stderr, cancellationToken).ConfigureAwait(false),
            ClientCommandKind.Status => await ClientAdminCommands.ExecuteStatusAsync(cli, paths, stdout, stderr, cancellationToken).ConfigureAwait(false),
            ClientCommandKind.Install => await WindowsServiceInstaller.InstallAsync(cli, paths, stdout, stderr, cancellationToken).ConfigureAwait(false),
            ClientCommandKind.Uninstall => await WindowsServiceInstaller.UninstallAsync(cli, paths, stdout, stderr, stdin, cancellationToken).ConfigureAwait(false),
            ClientCommandKind.Admin => await ClientAdminCommands.ExecuteAdminAsync(cli, paths, stdout, stderr, cancellationToken).ConfigureAwait(false),
            ClientCommandKind.RunHost => await ClientHostBuilder.RunAsync(paths, cancellationToken: cancellationToken).ConfigureAwait(false),
            _ => (int)CliExitCode.UsageOrValidation
        };
    }
}
