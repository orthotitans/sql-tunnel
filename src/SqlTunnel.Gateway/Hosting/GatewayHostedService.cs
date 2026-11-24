namespace SqlTunnel.Gateway.Hosting;

using Microsoft.Extensions.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;

public sealed class GatewayHostedService : IHostedService
{
    private readonly IServiceLifecycleController _lifecycle;
    private readonly IHostApplicationLifetime _appLifetime;
    private readonly IGatewayEventLogSink _eventLog;
    private readonly IClock _clock;

    public GatewayHostedService(
        IServiceLifecycleController lifecycle,
        IHostApplicationLifetime appLifetime,
        IGatewayEventLogSink eventLog,
        IClock? clock = null)
    {
        _lifecycle = lifecycle ?? throw new ArgumentNullException(nameof(lifecycle));
        _appLifetime = appLifetime ?? throw new ArgumentNullException(nameof(appLifetime));
        _eventLog = eventLog ?? throw new ArgumentNullException(nameof(eventLog));
        _clock = clock ?? SystemClock.Instance;
    }

    public CliExitCode StartupExitCode { get; private set; } = CliExitCode.Success;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        _ = _appLifetime;

        try
        {
            await _lifecycle.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException)
        {
            StartupExitCode = CliExitCode.UsageOrValidation;
            FatalFailureReporter.Report(
                TunnelRole.Gateway,
                ErrorCode.InvalidConfig,
                ex.Message,
                exception: ex,
                clock: _clock,
                platformSink: _eventLog.WriteFatal);
            throw;
        }
        catch (Exception ex)
        {
            StartupExitCode = CliExitCode.InternalFailure;
            FatalFailureReporter.Report(
                TunnelRole.Gateway,
                ErrorCode.InternalError,
                $"Gateway failed to start: {ex.Message}",
                exception: ex,
                clock: _clock,
                platformSink: _eventLog.WriteFatal);
            throw;
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) =>
        _lifecycle.StopAsync(cancellationToken);
}
