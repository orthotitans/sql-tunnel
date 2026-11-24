namespace SqlTunnel.Tray;

using System.Windows.Forms;
using SqlTunnel.Core.Errors;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        TrayCliParseResult parseResult = TrayCliParser.Parse(args);
        if (!parseResult.IsSuccess || parseResult.Options is null)
        {
            Console.Error.WriteLine(parseResult.ErrorMessage ?? "Invalid arguments.");
            return (int)parseResult.ExitCode;
        }

        TrayCliOptions options = parseResult.Options;
        if (options.ShowVersion)
        {
            Console.WriteLine(TrayCliParser.GetVersionString());
            return (int)CliExitCode.Success;
        }

        if (options.ShowHelp)
        {
            Console.WriteLine(TrayCliParser.GetUsageText());
            return (int)CliExitCode.Success;
        }

        ApplicationConfiguration.Initialize();

        using HttpTrayClientApi httpApi = new(options.ManagementUiUri);
        NamedPipeTrayClientApi pipeApi = new(options.InstanceId);
        CompositeTrayClientApi compositeApi = new(pipeApi, httpApi, options.PreferPipe);
        SsmsLaunchHelper ssmsLauncher = new();

        using TrayController controller = new(
            options,
            compositeApi,
            WinFormsClipboardService.Instance,
            ssmsLauncher);

        using TrayApplicationContext context = new(controller);
        Application.Run(context);
        return (int)CliExitCode.Success;
    }
}
