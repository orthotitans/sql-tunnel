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
    private static readonly TimeSpan ManagementStopTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ManagementReloadSettleDelay = TimeSpan.FromMilliseconds(25);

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
    private readonly Lazy<CsrfTokenService> _csrfTokenService;
    private readonly Lazy<ICsrfTokenIssuer> _csrfTokenIssuer;
    private readonly Lazy<IManagementCommandDispatcher> _dispatcher;
    private readonly bool _ownsDispatcher;
    private readonly CertificateExpiryTracker _certExpiryTracker = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly SemaphoreSlim _managementGate = new(1, 1);
    private readonly Lock _stateGate = new();
    private readonly Lock _managementTransitionLock = new();

    private WebApplication? _managementWebApp;
    private NamedPipeManagementServer? _namedPipeServer;
    private ManagementConfig? _activeManagementConfig;
    private ManagementConfig? _appliedManagementConfig;
    private string? _appliedInstanceId;
    private GatewayConfig? _pendingManagementConfig;
    private CancellationTokenSource? _managementTransitionCts;
    private Task? _managementTransitionTask;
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
        IGatewayEventLogSink eventLog,
        Lazy<IManagementCommandDispatcher>? dispatcher = null,
        Lazy<CsrfTokenService>? csrfTokenService = null,
        Lazy<ICsrfTokenIssuer>? csrfTokenIssuer = null)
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

        _ownsDispatcher = dispatcher is null;
        _csrfTokenService = csrfTokenService ?? new Lazy<CsrfTokenService>(
            () => ManagementAuthPipeFactories.CreateCsrfTokenService(_clock),
            LazyThreadSafetyMode.ExecutionAndPublication);
        _csrfTokenIssuer = csrfTokenIssuer ?? new Lazy<ICsrfTokenIssuer>(
            () => new PipeCsrfIssuerAdapter(_csrfTokenService.Value),
            LazyThreadSafetyMode.ExecutionAndPublication);
        _dispatcher = dispatcher ?? new Lazy<IManagementCommandDispatcher>(
            CreateOwnedDispatcher,
            LazyThreadSafetyMode.ExecutionAndPublication);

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

    internal string? PipeName => _namedPipeServer?.PipeName;

    internal string? ManagementHttpBaseUri { get; private set; }

    private bool IsManagementHealthy =>
        (_activeManagementConfig is { Enabled: false } || _httpManagementHealthy) &&
        _pipeManagementHealthy;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_stateGate)
            {
                if (_state is ServiceState.Running or ServiceState.Degraded)
                {
                    return;
                }

                _state = ServiceState.Starting;
            }

            _startedAtUtc = _clock.UtcNow;

            await SeedConfigIfStoreEmptyAsync(cancellationToken).ConfigureAwait(false);

            TunnelConfig loaded = await _configStore.LoadInitialAsync(cancellationToken).ConfigureAwait(false);
            if (loaded is not GatewayConfig gatewayConfig)
            {
                throw new InvalidDataException($"Loaded configuration role '{loaded.Role}' is not 'gateway'.");
            }

            lock (_managementTransitionLock)
            {
                _managementTransitionCts?.Dispose();
                _managementTransitionCts = new CancellationTokenSource();
                _pendingManagementConfig = null;
                _managementTransitionTask = null;
            }

            await ApplyActiveConfigLockedAsync(gatewayConfig, isStartup: true, cancellationToken).ConfigureAwait(false);

            _maintenanceCts = new CancellationTokenSource();
            _maintenanceTask = RunMaintenanceLoopAsync(_maintenanceCts.Token);

            ServiceState startedState;
            lock (_stateGate)
            {
                startedState = ComputeOperationalState();
                _state = startedState;
            }

            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_SERVICE_STARTED",
                LogSeverity.Info,
                $"Gateway service started (instance={gatewayConfig.InstanceId}, revision={gatewayConfig.Revision}, state={startedState}).",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));
            _eventLog.WriteInformation(1000, $"SQL Tunnel Gateway started (instance={gatewayConfig.InstanceId}, state={startedState}).");
        }
        catch
        {
            CancellationTokenSource? transitionCts;
            lock (_managementTransitionLock)
            {
                transitionCts = _managementTransitionCts;
                _managementTransitionCts = null;
                _pendingManagementConfig = null;
                _managementTransitionTask = null;
            }

            transitionCts?.Dispose();

            lock (_stateGate)
            {
                _state = ServiceState.Stopped;
            }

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
            lock (_stateGate)
            {
                if (_state == ServiceState.Stopped)
                {
                    return;
                }

                _state = ServiceState.Stopping;
            }

            _logStore.Record(new LogEventRecord(
                _clock.UtcNow,
                "GW_SERVICE_STOPPING",
                LogSeverity.Info,
                "Gateway service stopping; draining active sessions.",
                RouteId: null,
                CorrelationId: null,
                ErrorCode: null));

            CancellationTokenSource? transitionCts;
            Task? transitionTask;
            lock (_managementTransitionLock)
            {
                transitionCts = _managementTransitionCts;
                transitionTask = _managementTransitionTask;
                _managementTransitionCts = null;
                _managementTransitionTask = null;
                _pendingManagementConfig = null;
                _appliedManagementConfig = null;
                _appliedInstanceId = null;
            }

            if (transitionCts is not null)
            {
                await transitionCts.CancelAsync().ConfigureAwait(false);
            }

            if (transitionTask is not null)
            {
                try
                {
                    await transitionTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }

            transitionCts?.Dispose();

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

            await _managementGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                using var mgmtStopCts = new CancellationTokenSource(ManagementStopTimeout);
                await StopPipeServerLockedAsync(mgmtStopCts.Token).ConfigureAwait(false);
                await StopHttpServerLockedAsync(mgmtStopCts.Token).ConfigureAwait(false);
            }
            finally
            {
                _managementGate.Release();
            }

            _activeManagementConfig = null;

            lock (_stateGate)
            {
                _state = ServiceState.Stopped;
            }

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

        if (_ownsDispatcher && _dispatcher.IsValueCreated && _dispatcher.Value is IDisposable dispDispatcher)
        {
            dispDispatcher.Dispose();
        }

        _metrics.Dispose();
        _managementGate.Dispose();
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

        _activeManagementConfig = config.Management;
        if (isStartup)
        {
            await StartManagementPlaneAsync(config, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            ScheduleManagementTransition(config);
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

    private async Task StartManagementPlaneAsync(GatewayConfig initialConfig, CancellationToken cancellationToken)
    {
        await _managementGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await ReconcileManagementServersLockedAsync(
                initialConfig,
                reconcilePipe: true,
                reconcileHttp: true,
                cancellationToken).ConfigureAwait(false);

            lock (_managementTransitionLock)
            {
                _appliedManagementConfig = initialConfig.Management;
                _appliedInstanceId = initialConfig.InstanceId;
            }
        }
        finally
        {
            _managementGate.Release();
        }
    }

    private void ScheduleManagementTransition(GatewayConfig config)
    {
        lock (_stateGate)
        {
            if (_state is ServiceState.Stopping or ServiceState.Stopped)
            {
                return;
            }
        }

        lock (_managementTransitionLock)
        {
            if (_managementTransitionCts is null || _managementTransitionCts.IsCancellationRequested)
            {
                return;
            }

            if (string.Equals(_appliedInstanceId, config.InstanceId, StringComparison.Ordinal) &&
                _appliedManagementConfig == config.Management &&
                _pendingManagementConfig is null)
            {
                return;
            }

            _pendingManagementConfig = config;
            if (_managementTransitionTask is null || _managementTransitionTask.IsCompleted)
            {
                _managementTransitionTask = RunManagementTransitionLoopAsync(_managementTransitionCts.Token);
            }
        }
    }

    private async Task RunManagementTransitionLoopAsync(CancellationToken transitionToken)
    {
        try
        {
            // Yield off the active HTTP/pipe request path so PUT /api/v1/config can write and flush before listeners recycle.
            await Task.Delay(ManagementReloadSettleDelay, transitionToken).ConfigureAwait(false);

            while (!transitionToken.IsCancellationRequested)
            {
                GatewayConfig? target;
                ManagementConfig? appliedMgmt;
                string? appliedInstance;

                lock (_managementTransitionLock)
                {
                    target = _pendingManagementConfig;
                    appliedMgmt = _appliedManagementConfig;
                    appliedInstance = _appliedInstanceId;
                }

                if (target is null)
                {
                    break;
                }

                bool pipeChanged = !string.Equals(appliedInstance, target.InstanceId, StringComparison.Ordinal) ||
                                   appliedMgmt is null ||
                                   !string.Equals(appliedMgmt.AdminGroup, target.Management.AdminGroup, StringComparison.Ordinal) ||
                                   !string.Equals(appliedMgmt.OperatorGroup, target.Management.OperatorGroup, StringComparison.Ordinal);

                bool httpChanged = !string.Equals(appliedInstance, target.InstanceId, StringComparison.Ordinal) ||
                                   appliedMgmt != target.Management;

                if (!pipeChanged && !httpChanged)
                {
                    lock (_managementTransitionLock)
                    {
                        if (ReferenceEquals(_pendingManagementConfig, target))
                        {
                            _pendingManagementConfig = null;
                        }
                    }

                    continue;
                }

                await _managementGate.WaitAsync(transitionToken).ConfigureAwait(false);
                try
                {
                    if (transitionToken.IsCancellationRequested)
                    {
                        break;
                    }

                    await ReconcileManagementServersLockedAsync(
                        target,
                        reconcilePipe: pipeChanged,
                        reconcileHttp: httpChanged,
                        transitionToken).ConfigureAwait(false);

                    lock (_managementTransitionLock)
                    {
                        _appliedManagementConfig = target.Management;
                        _appliedInstanceId = target.InstanceId;
                        if (ReferenceEquals(_pendingManagementConfig, target))
                        {
                            _pendingManagementConfig = null;
                        }
                    }

                    UpdateOverallServiceState();
                }
                finally
                {
                    _managementGate.Release();
                }
            }
        }
        catch (OperationCanceledException) when (transitionToken.IsCancellationRequested)
        {
        }
    }

    private async Task ReconcileManagementServersLockedAsync(
        GatewayConfig config,
        bool reconcilePipe,
        bool reconcileHttp,
        CancellationToken cancellationToken)
    {
        ManagementHostOptions mgmtOptions = BuildManagementHostOptions(config, roleResolver: null);
        IWindowsRoleResolver roleResolver = ManagementAuthPipeFactories.CreateRoleResolver(mgmtOptions);
        mgmtOptions = BuildManagementHostOptions(config, roleResolver);
        _hostOptions.ConfigureManagementHostOptions?.Invoke(mgmtOptions);

        if (reconcilePipe)
        {
            using var stopCts = new CancellationTokenSource(ManagementStopTimeout);
            await StopPipeServerLockedAsync(stopCts.Token).ConfigureAwait(false);

            if (!cancellationToken.IsCancellationRequested)
            {
                // 1. Named Pipe management server (local authenticated admin/operator fallback)
                try
                {
                    NamedPipeServerOptions pipeOptions = NamedPipeServerOptions.FromConfig(config, portableMode: false);
                    var pipeDispatcher = new PipeBinaryExportDispatcher(_dispatcher.Value);
                    var pipeServer = new NamedPipeManagementServer(pipeOptions, roleResolver, pipeDispatcher);
                    await pipeServer.StartAsync(cancellationToken).ConfigureAwait(false);
                    _namedPipeServer = pipeServer;
                    _pipeManagementHealthy = true;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _namedPipeServer = null;
                    _pipeManagementHealthy = false;
                    string msg = $"Named pipe management server failed to start: {ex.Message}";
                    _logStore.Record(new LogEventRecord(_clock.UtcNow, "GW_MGMT_PIPE_FAILED", LogSeverity.Error, msg, null, null, ErrorCode.BindFailed));
                    _eventLog.WriteError(1005, msg);
                }
            }
        }

        if (!reconcileHttp)
        {
            return;
        }

        using (var stopCts = new CancellationTokenSource(ManagementStopTimeout))
        {
            await StopHttpServerLockedAsync(stopCts.Token).ConfigureAwait(false);
        }

        // 2. Local loopback HTTP management host (failure must NOT interrupt data plane per REL-04)
        if (!config.Management.Enabled)
        {
            _httpManagementHealthy = true;
            ManagementHttpBaseUri = null;
            return;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        try
        {
            WebApplication webApp = ManagementHttpHost.Build(mgmtOptions);
            await webApp.StartAsync(cancellationToken).ConfigureAwait(false);
            _managementWebApp = webApp;
            ManagementHttpBaseUri = FormatLoopbackOrigin(config.Management.BindAddress, config.Management.Port);
            _httpManagementHealthy = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _managementWebApp = null;
            ManagementHttpBaseUri = null;
            _httpManagementHealthy = false;
            string msg = $"Management HTTP host failed to bind {config.Management.BindAddress}:{config.Management.Port}: {ex.Message}";
            _logStore.Record(new LogEventRecord(_clock.UtcNow, "GW_MGMT_HTTP_FAILED", LogSeverity.Error, msg, null, null, ErrorCode.BindFailed));
            _eventLog.WriteError(1006, msg);
        }
    }

    private ManagementHostOptions BuildManagementHostOptions(GatewayConfig config, IWindowsRoleResolver? roleResolver) =>
        new()
        {
            ManagementConfig = config.Management,
            Role = TunnelRole.Gateway,
            InstanceId = config.InstanceId,
            StaticAssetsPath = _hostOptions.StaticAssetsPath,
            EnableNegotiateAuthentication = _hostOptions.EnableNegotiateAuthentication,
            PortableMode = false,
            ConfigureAdditionalServices = roleResolver is null
                ? null
                : services =>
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
                    services.AddSingleton(_csrfTokenService.Value);
                    services.AddSingleton(_csrfTokenIssuer.Value);
                    services.AddSingleton(roleResolver);
                    services.AddSingleton(_dispatcher.Value);
                }
        };

    private static string FormatLoopbackOrigin(string bindAddress, int port) =>
        bindAddress.Contains(':', StringComparison.Ordinal)
            ? $"http://[{bindAddress}]:{port}"
            : $"http://{bindAddress}:{port}";

    private async Task StopPipeServerLockedAsync(CancellationToken cancellationToken)
    {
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

    private async Task StopHttpServerLockedAsync(CancellationToken cancellationToken)
    {
        if (_managementWebApp is not null)
        {
            WebApplication webApp = _managementWebApp;
            _managementWebApp = null;
            ManagementHttpBaseUri = null;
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
        else
        {
            ManagementHttpBaseUri = null;
        }
    }

    private ManagementCommandDispatcher CreateOwnedDispatcher() =>
        new(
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
            _csrfTokenIssuer.Value,
            _validationContext);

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
        lock (_stateGate)
        {
            if (_state is ServiceState.Starting or ServiceState.Stopping or ServiceState.Stopped)
            {
                return;
            }

            _state = ComputeOperationalState();
        }
    }

    private ServiceState ComputeLiveServiceState()
    {
        lock (_stateGate)
        {
            if (_state is ServiceState.Starting or ServiceState.Stopping or ServiceState.Stopped)
            {
                return _state;
            }

            return ComputeOperationalState();
        }
    }

    private ServiceState ComputeOperationalState() =>
        _listenerManager.IsBound && IsManagementHealthy && _auditSink.IsHealthy && _logStore.IsHealthy
            ? ServiceState.Running
            : ServiceState.Degraded;

    internal sealed class PipeCsrfIssuerAdapter(CsrfTokenService inner) : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller) => inner.IssueToken(caller.ActorSid);

        public bool ValidateToken(AuthIdentity caller, string? token) =>
            inner.ValidateToken(token, caller.ActorSid).IsValid;
    }
}
