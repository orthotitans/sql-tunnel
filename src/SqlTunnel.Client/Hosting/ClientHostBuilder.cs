namespace SqlTunnel.Client.Hosting;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;

/// <summary>
/// Builds and executes the SQL Tunnel Client host across Windows Service (SCM),
/// explicit <c>--console</c>, and <c>--portable</c> modes using a single engine (<c>WIN-01</c>).
/// </summary>
public static class ClientHostBuilder
{
    public static IHost BuildHost(ClientPaths paths, ClientHostOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(paths);

        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services.Configure<HostOptions>(host =>
        {
            host.ShutdownTimeout = TimeSpan.FromSeconds(15);
        });

        if (!paths.IsPortable && !paths.IsConsole && OperatingSystem.IsWindows())
        {
            builder.Services.AddWindowsService(svc => svc.ServiceName = paths.ServiceName);
        }

        builder.Services.AddSingleton(paths);
        builder.Services.AddSingleton(options ?? new ClientHostOptions());
        builder.Services.AddSingleton<ClientLifecycleController>();
        builder.Services.AddHostedService<ClientHostedService>();

        return builder.Build();
    }

    public static async Task<int> RunAsync(
        ClientPaths paths,
        ClientHostOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using IHost host = BuildHost(paths, options);
            await host.RunAsync(cancellationToken).ConfigureAwait(false);
            return (int)CliExitCode.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return (int)CliExitCode.Success;
        }
        catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException)
        {
            return (int)CliExitCode.UsageOrValidation;
        }
        catch (Exception ex)
        {
            var eventSink = new WindowsEventLogSink(WindowsEventLogSink.DefaultEventSource, paths.IsPortable);
            FatalFailureReporter.Report(
                SqlTunnel.Core.Configuration.Models.TunnelRole.Client,
                ErrorCode.InternalError,
                ex.Message,
                exception: ex,
                platformSink: eventSink.TryWriteStartupFailure);
            return (int)CliExitCode.InternalFailure;
        }
    }

    private sealed class ClientHostedService(ClientLifecycleController controller) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) =>
            controller.StartAsync(cancellationToken);

        public Task StopAsync(CancellationToken cancellationToken) =>
            controller.StopAsync(cancellationToken);
    }
}
