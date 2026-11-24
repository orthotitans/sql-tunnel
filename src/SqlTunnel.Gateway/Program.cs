namespace SqlTunnel.Gateway;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Gateway.Cli;
using SqlTunnel.Gateway.Hosting;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        GatewayCliParseResult parsed = GatewayCliParser.Parse(args);
        if (!parsed.IsSuccess || parsed.Options is null)
        {
            await Console.Error.WriteLineAsync($"INVALID_REQUEST: {parsed.ErrorMessage}").ConfigureAwait(false);
            return (int)CliExitCode.UsageOrValidation;
        }

        GatewayCliOptions options = parsed.Options;

        if (options.Command is not (GatewayCommandKind.RunConsole or GatewayCommandKind.RunService))
        {
            var cliRunner = new GatewayCliRunner();
            CliExitCode cliExit = await cliRunner.ExecuteAsync(
                options,
                Console.Out,
                Console.Error,
                Console.In,
                CancellationToken.None).ConfigureAwait(false);
            return (int)cliExit;
        }

        bool consoleMode = options.Command == GatewayCommandKind.RunConsole;
        if (!consoleMode && Environment.UserInteractive)
        {
            await Console.Error.WriteLineAsync("Specify --console to run in foreground mode, or --help for usage.").ConfigureAwait(false);
            return (int)CliExitCode.UsageOrValidation;
        }

        return (int)await RunHostAsync(options, consoleMode).ConfigureAwait(false);
    }

    public static async Task<CliExitCode> RunHostAsync(
        GatewayCliOptions options,
        bool consoleMode,
        Action<IServiceCollection>? configureTestServices = null,
        Func<GatewayHostOptions, GatewayHostOptions>? configureHostOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        GatewayPaths paths = GatewayPaths.Resolve(options.ConfigPath, options.DataRoot, consoleMode, options.InstanceId);
        GatewayHostOptions hostOptions = new()
        {
            Paths = paths,
            ConsoleMode = consoleMode
        };
        if (configureHostOptions is not null)
        {
            hostOptions = configureHostOptions(hostOptions);
        }

        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Services.Configure<HostOptions>(host =>
        {
            host.ShutdownTimeout = TimeSpan.FromSeconds(15);
        });

        if (!consoleMode)
        {
            string serviceName = Install.WindowsServiceInstaller.ResolveServiceName(
                options.ServiceName,
                options.InstanceId ?? "default");
            builder.Services.AddWindowsService(svc =>
            {
                svc.ServiceName = serviceName;
            });
        }

        configureTestServices?.Invoke(builder.Services);
        builder.Services.AddSqlTunnelGateway(hostOptions);

        using IHost host = builder.Build();
        GatewayHostedService hostedService = host.Services.GetRequiredService<GatewayHostedService>();

        try
        {
            await host.RunAsync(cancellationToken).ConfigureAwait(false);
            return hostedService.StartupExitCode;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return CliExitCode.Success;
        }
        catch (Exception ex) when (hostedService.StartupExitCode != CliExitCode.Success)
        {
            _ = ex;
            return hostedService.StartupExitCode;
        }
        catch (Exception ex)
        {
            IGatewayEventLogSink? eventLog = host.Services.GetService<IGatewayEventLogSink>();
            FatalFailureReporter.Report(
                TunnelRole.Gateway,
                ErrorCode.InternalError,
                $"Unhandled gateway host failure: {ex.Message}",
                exception: ex,
                platformSink: eventLog is null ? null : eventLog.WriteFatal);
            return CliExitCode.InternalFailure;
        }
    }
}
