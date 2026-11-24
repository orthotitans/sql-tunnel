namespace SqlTunnel.Gateway.Hosting;

using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Gateway.Cli;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;
using SqlTunnel.Management.Pipe;
using SqlTunnel.Transport.Health;

public sealed class GatewayLifecycleController : IServiceLifecycleController, IAsyncDisposable
{
    private static readonly TimeSpan MaintenanceInterval = TimeSpan.FromSeconds(60);

    private readonly GatewayHostOptions _hostOptions;
    private readonly IClock _clock;
    private readonly AtomicFileConfigStore _rawConfigStore;
    private readonly GatewayConfigStoreCoordinator _configStore;
    private readonly IConfigValidator _configValidator;
    private readonly ConfigValidationContext _validationContext;
    private readonly IPolicyStore _policyStore;
    private readonly IRouteRegistry _routeRegistry;
    private readonly ISessionRegistry _sessionRegistry;
    private readonly WindowsCertificateInventory _certificateInventory;
    private readonly StructuredLogEventStore _logStore;
    private readonly IAuditSink _auditSink;
    private readonly DiagnosticProbeService _diagnosticProbe;
    private readonly TunnelMetricsRegistry _metrics;
    private readonly GatewayListenerManager _listenerManager;
    private readonly IGatewayEventLogSink _eventLog;
    private readonly CertificateExpiryTracker _certExpiryTracker = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);

    private WebApplication? _managementWebApp;
    private NamedPipeManagementServer? _namedPipeServer;
    private ManagementConfig? _activeManagementConfig;
    private string? _activeInstanceId;
    private NetworkChangeMonitor? _networkChangeMonitor;
    private CancellationTokenSource? _maintenanceCts;
    private Task? _maintenanceTask;

    private volatile ServiceState _state = ServiceState.Stopped;
    private volatile bool _httpManagementHealthy = true;
    private volatile bool _pipeManagementHealthy = true;
    private DateTimeOffset _startedAtUtc;
    private int _disposed;

    public GatewayLifecycleController(
        GatewayHostOptions hostOptions,
        IClock clock,
        AtomicFileConfigStore rawConfigStore,
        GatewayConfigStoreCoordinator configStore,
        IConfigValidator configValidator,
        ConfigValidationContext validationContext,
        IPolicyStore policyStore,
        IRouteRegistry routeRegistry,
        ISessionRegistry sessionRegistry,
        WindowsCertificateInventory certificateInventory,
        StructuredLogEventStore logStore,
        IAuditSink auditSink,
        DiagnosticProbeService diagnosticProbe,
        TunnelMetricsRegistry metrics,
        GatewayListenerManager listenerManager,
        IGatewayEventLogSink eventLog)
    {
        _hostOptions = hostOptions ?? throw new ArgumentNullException(nameof(hostOptions));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _rawConfigStore = rawConfigStore ?? throw new ArgumentNullException(nameof(rawConfigStore));
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _configValidator = configValidator ?? throw new ArgumentNullException(nameof(configValidator));
        _validationContext = validationContext ?? throw new ArgumentNullException(nameof(validationContext));
        _policyStore = policyStore ?? throw new ArgumentNullException(nameof(policyStore));
        _routeRegistry = routeRegistry ?? throw new ArgumentNullException(nameof(routeRegistry));
        _sessionRegistry = sessionRegistry ?? throw new ArgumentNullException(nameof(sessionRegistry));
        _certificateInventory = certificateInventory ?? throw new ArgumentNullException(nameof(certificateInventory));
        _logStore = logStore ?? throw new ArgumentNullException(nameof(logStore));
        _auditSink = auditSink ?? throw new ArgumentNullException(nameof(auditSink));
        _diagnosticProbe = diagnosticProbe ?? throw new ArgumentNullException(nameof(diagnosticProbe));
        _metrics = metrics ?? throw new ArgumentNullException(nameof(metrics));
        _listenerManager = listenerManager ?? throw new ArgumentNullException(nameof(listenerManager));
        _eventLog = eventLog ?? throw new ArgumentNullException(nameof(eventLog));

        _configStore.AttachCommitHandler(ApplyCommittedConfigAsync);
    }

    public ServiceState State => _state;

    public ReadinessState Readiness
    {
        get
        {
            if (_state is ServiceState.Starting or ServiceState.Stopping or ServiceState.Stopped)
            {
                return ReadinessState.NotReady;
            }

            if (!_listenerManager.IsBound)
            {
                return ReadinessState.NotReady;
            }

            if (!IsManagementHealthy || !_auditSink.IsHealthy || !_logStore.IsHealthy)
            {
                return ReadinessState.Degraded;
            }

            return ReadinessState.Ready;
        }
    }

    public DateTimeOffset StartedAtUtc => _startedAtUtc;

    public bool IsDataPlaneActive => _listenerManager.IsBound;

    private bool IsManagementHealthy =>
        (_activeManagementConfig is { Enabled: false } || _httpManagementHealthy) &&
        _pipeManagementHealthy;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state is ServiceState.Running or ServiceState.Degraded)
            {
                return;
            }

            _state = ServiceState.Starting;
            _startedAtUtc = _clock.UtcNow;

            await SeedConfigIfStoreEmptyAsync(cancellationToken).ConfigureAwait(false);

            TunnelConfig loaded = await _configStore.LoadInitialAsync(cancellationToken).ConfigureAwait(false);
            if (loaded is not GatewayConfig gatewayConfig)
            {
                throw new InvalidDataException($"Loaded configuration role '{loaded.Role}' is not 'gateway'.");
            }

            await ApplyActiveConfigLockedAsync(gatewayConfig, isStartup: true, cancellationToken).ConfigureAwait(false);

            _maintenanceCts = new CancellationTokenSource();
            _maintenanceTask = RunMaintenanceLoopAsync(_maintenanceCts.Token);

            _state = ComputeOperationalState();
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_SERVICE_STARTED",
                LogSeverity.Info,
                $"Gateway service started (instance={gatewayConfig.InstanceId}, revision={gatewayConfig.Revision}, state={_state}).",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));
            _eventLog.WriteInformation(1000, $"SQL Tunnel Gateway started (instance={gatewayConfig.InstanceId}, state={_state}).");
        }
        catch
        {
            _state = ServiceState.Stopped;
            throw;
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await _lifecycleGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (_state == ServiceState.Stopped)
            {
                return;
            }

            _state = ServiceState.Stopping;
            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_SERVICE_STOPPING",
                LogSeverity.Info,
                "Gateway service stopping; draining active sessions.",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));

            if (_maintenanceCts is not null)
            {
                await _maintenanceCts.CancelAsync().ConfigureAwait(false);
                _maintenanceCts.Dispose();
                _maintenanceCts = null;
            }

            if (_maintenanceTask is not null)
            {
                try
                {
                    await _maintenanceTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }

                _maintenanceTask = null;
            }

            await _diagnosticProbe.StopPeriodicProbingAsync().ConfigureAwait(false);
            if (_networkChangeMonitor is not null)
            {
                await _networkChangeMonitor.DisposeAsync().ConfigureAwait(false);
                _networkChangeMonitor = null;
            }

            int stopSeconds = _policyStore.CurrentConfig?.Limits.StopDrainSeconds ?? 10;
            TimeSpan drainTimeout = _hostOptions.StopDrainTimeoutOverride
                ?? TimeSpan.FromSeconds(Math.Clamp(stopSeconds, 1, 60));

            await _listenerManager.StopAsync(drainTimeout, cancellationToken).ConfigureAwait(false);

            if (_policyStore.CurrentConfig is GatewayConfig gw)
            {
                foreach (RouteConfig route in gw.Routes)
                {
                    await _sessionRegistry.RevokeByRouteAsync(route.Id, CancellationToken.None).ConfigureAwait(false);
                }
            }

            await StopManagementServersLockedAsync(cancellationToken).ConfigureAwait(false);

            _state = ServiceState.Stopped;
            _eventLog.WriteInformation(1004, "SQL Tunnel Gateway stopped.");
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public StatusSnapshot GetStatus()
    {
        TunnelConfig? cfg = _configStore.Current ?? _policyStore.CurrentConfig;
        string instanceId = cfg?.InstanceId ?? "default";
        long revision = _configStore.CurrentRevision > 0 ? _configStore.CurrentRevision : cfg?.Revision ?? 0;
        FeaturesConfig features = cfg?.Features ?? FeaturesConfig.DefaultP0;
        ServiceState currentState = ComputeLiveServiceState();

        return new StatusSnapshot(
            Role: TunnelRole.Gateway,
            Version: GatewayCliRunner.GetProductVersion(),
            InstanceId: instanceId,
            Revision: revision,
            ServiceState: currentState,
            Readiness: Readiness,
            ManagementHealthy: IsManagementHealthy,
            AuditHealthy: _auditSink.IsHealthy,
            LoggingHealthy: _logStore.IsHealthy,
            StartedAt: _startedAtUtc,
            ObservedAt: _clock.UtcNow,
            ActiveSessions: _sessionRegistry.ActiveCount,
            PendingSessions: _sessionRegistry.PendingCount,
            BytesUp: _sessionRegistry.TotalBytesUp,
            BytesDown: _sessionRegistry.TotalBytesDown,
            Features: features,
            CanMutate: _auditSink.IsHealthy);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        await _listenerManager.DisposeAsync().ConfigureAwait(false);
        await _diagnosticProbe.DisposeAsync().ConfigureAwait(false);
        _rawConfigStore.Dispose();
        _logStore.Dispose();
        if (_auditSink is IAsyncDisposable asyncAudit)
        {
            await asyncAudit.DisposeAsync().ConfigureAwait(false);
        }
        else if (_auditSink is IDisposable dispAudit)
        {
            dispAudit.Dispose();
        }

        _metrics.Dispose();
        _lifecycleGate.Dispose();
    }

    private async Task ApplyCommittedConfigAsync(GatewayConfig committed, CancellationToken cancellationToken)
    {
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state is ServiceState.Stopping or ServiceState.Stopped)
            {
                return;
            }

            await ApplyActiveConfigLockedAsync(committed, isStartup: false, cancellationToken).ConfigureAwait(false);
            UpdateOverallServiceState();
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private async Task ApplyActiveConfigLockedAsync(GatewayConfig config, bool isStartup, CancellationToken cancellationToken)
    {
        GatewayConfig? previousConfig = _policyStore.CurrentConfig as GatewayConfig;

        using (await _policyStore.AcquireWriteBarrierAsync(cancellationToken).ConfigureAwait(false))
        {
            long nextGeneration = _policyStore.CurrentGeneration + 1;
            _policyStore.Publish(config, nextGeneration);
        }

        _logStore.UpdateLoggingConfig(config.Logging);
        _metrics.SetConfigRevision(config.Revision);
        _metrics.SetActiveRoutes(config.Routes.Count(static r => r.Enabled));
        _metrics.SetActiveSessions(_sessionRegistry.ActiveCount);
        _metrics.SetPendingSessions(_sessionRegistry.PendingCount);

        try
        {
            // Start/reconcile data-plane listener before management servers.
            await _listenerManager.ReconcileAsync(config, throwOnFailure: !isStartup, cancellationToken).ConfigureAwait(false);
        }
        catch when (!isStartup)
        {
            if (previousConfig is not null)
            {
                using (await _policyStore.AcquireWriteBarrierAsync(CancellationToken.None).ConfigureAwait(false))
                {
                    long rollbackGen = _policyStore.CurrentGeneration + 1;
                    _policyStore.Publish(previousConfig, rollbackGen);
                }

                _logStore.UpdateLoggingConfig(previousConfig.Logging);
                _metrics.SetConfigRevision(previousConfig.Revision);
                _metrics.SetActiveRoutes(previousConfig.Routes.Count(static r => r.Enabled));
            }

            throw;
        }

        bool managementChanged = isStartup ||
                                 !string.Equals(_activeInstanceId, config.InstanceId, StringComparison.Ordinal) ||
                                 _activeManagementConfig != config.Management;

        if (managementChanged)
        {
            await ReconcileManagementServersLockedAsync(config, cancellationToken).ConfigureAwait(false);
            _activeManagementConfig = config.Management;
            _activeInstanceId = config.InstanceId;
        }

        if (config.Features.PeriodicProbes)
        {
            _diagnosticProbe.StartPeriodicProbing(CancellationToken.None);
        }
        else
        {
            await _diagnosticProbe.StopPeriodicProbingAsync().ConfigureAwait(false);
        }

        if (config.Features.NetworkChangeMonitoring)
        {
            _networkChangeMonitor ??= new NetworkChangeMonitor(
                _ =>
                {
                    _listenerManager.TriggerEarlyRecovery();
                    return Task.CompletedTask;
                });
            _networkChangeMonitor.Start(enabled: true);
        }
        else if (_networkChangeMonitor is not null)
        {
            _networkChangeMonitor.SetEnabled(false);
        }
    }

    private async Task ReconcileManagementServersLockedAsync(GatewayConfig config, CancellationToken cancellationToken)
    {
        await StopManagementServersLockedAsync(cancellationToken).ConfigureAwait(false);

        // 1. Named Pipe management server (local authenticated admin/operator fallback)
        try
        {
            NamedPipeServerOptions pipeOptions = NamedPipeServerOptions.FromConfig(config, portableMode: false);
            IWindowsRoleResolver roleResolver = new WindowsSidRoleResolver(
                WindowsRoleResolverOptions.FromConfig(config.Management, portableMode: false));

            IManagementCommandDispatcher dispatcher = CreateDispatcher();
            var pipeDispatcher = new PipeBinaryExportDispatcher(dispatcher);
            var pipeServer = new NamedPipeManagementServer(pipeOptions, roleResolver, pipeDispatcher);
            await pipeServer.StartAsync(cancellationToken).ConfigureAwait(false);
            _namedPipeServer = pipeServer;
            _pipeManagementHealthy = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _pipeManagementHealthy = false;
            string msg = $"Named pipe management server failed to start: {ex.Message}";
            _logStore.Record(new LogEventRecord(_clock.UtcNow, "GW_MGMT_PIPE_FAILED", LogSeverity.Error, msg, null, null, ErrorCode.BindFailed));
            _eventLog.WriteError(1005, msg);
        }

        // 2. Local loopback HTTP management host (failure must NOT interrupt data plane per REL-04)
        if (!config.Management.Enabled)
        {
            _httpManagementHealthy = true;
            return;
        }

        try
        {
            ManagementHostOptions mgmtOptions = new()
            {
                ManagementConfig = config.Management,
                Role = TunnelRole.Gateway,
                InstanceId = config.InstanceId,
                StaticAssetsPath = _hostOptions.StaticAssetsPath,
                EnableNegotiateAuthentication = _hostOptions.EnableNegotiateAuthentication,
                PortableMode = false,
                ConfigureAdditionalServices = services =>
                {
                    services.AddSingleton(_clock);
                    services.AddSingleton<IConfigStore>(_configStore);
                    services.AddSingleton(_configValidator);
                    services.AddSingleton(_validationContext);
                    services.AddSingleton(_policyStore);
                    services.AddSingleton(_routeRegistry);
                    services.AddSingleton(_sessionRegistry);
                    services.AddSingleton<ICertificateInventory>(_certificateInventory);
                    services.AddSingleton<ILogEventStore>(_logStore);
                    services.AddSingleton(_auditSink);
                    services.AddSingleton<IDiagnosticProbe>(_diagnosticProbe);
                    services.AddSingleton<IServiceLifecycleController>(this);
                }
            };

            _hostOptions.ConfigureManagementHostOptions?.Invoke(mgmtOptions);

            WebApplication webApp = ManagementHttpHost.Build(mgmtOptions);
            await webApp.StartAsync(cancellationToken).ConfigureAwait(false);
            _managementWebApp = webApp;
            _httpManagementHealthy = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _httpManagementHealthy = false;
            string msg = $"Management HTTP host failed to bind {config.Management.BindAddress}:{config.Management.Port}: {ex.Message}";
            _logStore.Record(new LogEventRecord(_clock.UtcNow, "GW_MGMT_HTTP_FAILED", LogSeverity.Error, msg, null, null, ErrorCode.BindFailed));
            _eventLog.WriteError(1006, msg);
        }
    }

    private async Task StopManagementServersLockedAsync(CancellationToken cancellationToken)
    {
        if (_managementWebApp is not null)
        {
            WebApplication webApp = _managementWebApp;
            _managementWebApp = null;
            try
            {
                await webApp.StopAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                await webApp.DisposeAsync().ConfigureAwait(false);
            }
        }

        if (_namedPipeServer is not null)
        {
            NamedPipeManagementServer pipeServer = _namedPipeServer;
            _namedPipeServer = null;
            try
            {
                await pipeServer.StopAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                await pipeServer.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private ManagementCommandDispatcher CreateDispatcher()
    {
        var csrfService = new CsrfTokenService(_clock);
        var csrfAdapter = new PipeCsrfIssuerAdapter(csrfService);
        return new ManagementCommandDispatcher(
            _clock,
            _configStore,
            _configValidator,
            _policyStore,
            _routeRegistry,
            _sessionRegistry,
            _certificateInventory,
            _logStore,
            _auditSink,
            _diagnosticProbe,
            this,
            csrfAdapter,
            _validationContext);
    }

    private async Task SeedConfigIfStoreEmptyAsync(CancellationToken cancellationToken)
    {
        if (File.Exists(_rawConfigStore.ConfigFilePath) || File.Exists(_rawConfigStore.LkgFilePath))
        {
            return;
        }

        string? seedPath = _hostOptions.Paths.SeedConfigPath;
        if (string.IsNullOrWhiteSpace(seedPath))
        {
            string settingsFallback = Path.Combine(_hostOptions.Paths.DataRoot, "settings.json");
            if (File.Exists(settingsFallback))
            {
                seedPath = settingsFallback;
            }
        }

        if (string.IsNullOrWhiteSpace(seedPath) || !File.Exists(seedPath))
        {
            throw new FileNotFoundException(
                $"Gateway configuration file was not found in '{_hostOptions.Paths.DataRoot}' and no valid --config file was supplied.",
                seedPath ?? _rawConfigStore.ConfigFilePath);
        }

        byte[] seedBytes = await File.ReadAllBytesAsync(seedPath, cancellationToken).ConfigureAwait(false);
        ConfigValidationResult validation = _configValidator.ValidateJson(
            seedBytes,
            TunnelRole.Gateway,
            out TunnelConfig? parsed,
            _validationContext);

        if (!validation.IsValid || parsed is not GatewayConfig)
        {
            string details = validation.FieldErrors.Count > 0
                ? string.Join("; ", validation.FieldErrors.Select(static e => $"{e.Field}: {e.Message}"))
                : "Configuration failed schema or semantic validation.";
            throw new InvalidDataException($"Invalid gateway configuration '{seedPath}': {details}");
        }

        Directory.CreateDirectory(_rawConfigStore.DataRootPath);
        string tempPath = Path.Combine(_rawConfigStore.DataRootPath, $".config.seed.{Guid.NewGuid():N}.tmp");
        try
        {
            await File.WriteAllBytesAsync(tempPath, seedBytes, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, _rawConfigStore.ConfigFilePath, overwrite: true);
        }
        catch
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }

            throw;
        }
    }

    private async Task RunMaintenanceLoopAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(MaintenanceInterval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
                {
                    break;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (_sessionRegistry is SessionRegistry concreteSessions)
            {
                concreteSessions.EnforceExpiredDrains();
            }

            _metrics.SetActiveSessions(_sessionRegistry.ActiveCount);
            _metrics.SetPendingSessions(_sessionRegistry.PendingCount);
            UpdateOverallServiceState();

            if (_policyStore.CurrentConfig is GatewayConfig gw && gw.Features.CertificateAlerts)
            {
                await CheckCertificateExpiryAlertsAsync(gw, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    private async Task CheckCertificateExpiryAlertsAsync(GatewayConfig gw, CancellationToken cancellationToken)
    {
        try
        {
            CertificateMetadata? cert = await _certificateInventory.FindByFingerprintAsync(
                gw.Listener.Certificate.Store,
                gw.Listener.Certificate.FingerprintSha256,
                cancellationToken).ConfigureAwait(false);

            if (cert is not null &&
                _certExpiryTracker.TryGetPendingAlert(cert, _clock.UtcNow, out int thresholdDays, out CertificateExpiryLevel level))
            {
                LogSeverity severity = level == CertificateExpiryLevel.Expired ? LogSeverity.Critical : LogSeverity.Warning;
                string msg = level == CertificateExpiryLevel.Expired
                    ? $"Gateway server certificate '{cert.FingerprintSha256}' has expired (notAfter={cert.NotAfter:O})."
                    : $"Gateway server certificate '{cert.FingerprintSha256}' expires within {thresholdDays} day(s) (notAfter={cert.NotAfter:O}).";

                _logStore.Record(new LogEventRecord(_clock.UtcNow, "GW_CERT_EXPIRY", severity, msg, null, null, ErrorCode.TlsValidationFailed));
                _eventLog.WriteWarning(1007, msg);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
        }
    }

    private void UpdateOverallServiceState()
    {
        if (_state is ServiceState.Starting or ServiceState.Stopping or ServiceState.Stopped)
        {
            return;
        }

        _state = ComputeOperationalState();
    }

    private ServiceState ComputeLiveServiceState()
    {
        if (_state is ServiceState.Starting or ServiceState.Stopping or ServiceState.Stopped)
        {
            return _state;
        }

        return ComputeOperationalState();
    }

    private ServiceState ComputeOperationalState() =>
        _listenerManager.IsBound && IsManagementHealthy && _auditSink.IsHealthy && _logStore.IsHealthy
            ? ServiceState.Running
            : ServiceState.Degraded;

    private sealed class PipeCsrfIssuerAdapter(CsrfTokenService inner) : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => inner.IssueToken(caller.ActorSid);

        public bool ValidateToken(AuthIdentity caller, string? token) =>
            inner.ValidateToken(token, caller.ActorSid).IsValid;
    }
}
