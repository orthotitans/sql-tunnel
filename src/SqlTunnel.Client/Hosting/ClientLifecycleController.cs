namespace SqlTunnel.Client.Hosting;

using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;
using SqlTunnel.Management.Pipe;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Relay;
using SqlTunnel.Transport.Tls;

/// <summary>
/// Host configuration options for <see cref="ClientLifecycleController"/>.
/// </summary>
public sealed record ClientHostOptions
{
    public bool EnableHttpManagement { get; init; } = true;

    public bool EnableNamedPipeManagement { get; init; } = true;

    public bool EnableNegotiateAuthentication { get; init; } = true;

    public string? StaticAssetsPath { get; init; }

    public ITransportConnector? TransportConnectorOverride { get; init; }

    public INetworkChangeSource? NetworkChangeSourceOverride { get; init; }

    public ICertificateStoreReader? CertificateStoreReaderOverride { get; init; }

    public IDnsResolver? DnsResolverOverride { get; init; }

    public ClientForwardingOptions? ForwardingOptionsOverride { get; init; }

    public DiagnosticProbeOptions? DiagnosticProbeOptionsOverride { get; init; }

    public IClock? ClockOverride { get; init; }

    public TimeSpan? CertificateCheckIntervalOverride { get; init; }

    public int? ManagementPortOverride { get; init; }

    public bool AllowMarsQualified { get; init; }
}

/// <summary>
/// Coordinates the full lifecycle of the SQL Tunnel Client host across Windows Service,
/// console, and portable user modes (<c>WIN-01</c>, <c>WIN-03</c>, <c>WIN-05</c>, <c>WIN-06</c>).
/// </summary>
public sealed class ClientLifecycleController : IServiceLifecycleController, IAsyncDisposable
{
    private readonly ClientPaths _paths;
    private readonly ClientHostOptions _options;
    private readonly IClock _clock;
    private readonly WindowsEventLogSink _eventLogSink;
    private readonly ConfigValidator _validator;
    private readonly JsonlAuditSink _auditSink;
    private readonly ClientConfigStore _configStore;
    private readonly CircuitBreakerRegistry _circuitBreakerRegistry;
    private readonly RouteRegistry _routeRegistry;
    private readonly SessionRegistry _sessionRegistry;
    private readonly PolicyEngine _policyEngine;
    private readonly TunnelMetricsRegistry _metricsRegistry;
    private readonly WindowsCertificateInventory _certificateInventory;
    private readonly StructuredLogEventStore _logStore;
    private readonly ITransportConnector _connector;
    private readonly BoundedDuplexRelay _relay;
    private readonly ClientForwardingEngine _forwardingEngine;
    private readonly DiagnosticProbeService _diagnosticProbe;
    private readonly NetworkChangeMonitor _networkChangeMonitor;
    private readonly CertificateExpiryMonitor _certificateExpiryMonitor;
    private readonly CsrfTokenService _csrfTokenService;
    private readonly ICsrfTokenIssuer _csrfTokenIssuer;
    private readonly SemaphoreSlim _reloadGate = new(1, 1);
    private readonly Lock _stateGate = new();

    private IWindowsRoleResolver? _roleResolver;
    private ManagementCommandDispatcher? _dispatcher;
    private NamedPipeManagementServer? _pipeServer;
    private WebApplication? _httpApp;

    private ServiceState _lifecycleState = ServiceState.Starting;
    private bool _pipeHealthy = true;
    private bool _httpHealthy = true;
    private long _policyGeneration;
    private int _disposed;

    public ClientLifecycleController(
        ClientPaths paths,
        ClientHostOptions? options = null,
        ILoggerFactory? loggerFactory = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _options = options ?? new ClientHostOptions();
        _clock = _options.ClockOverride ?? SystemClock.Instance;
        _eventLogSink = new WindowsEventLogSink(WindowsEventLogSink.DefaultEventSource, paths.IsPortable);
        _validator = new ConfigValidator();
        _auditSink = new JsonlAuditSink(paths.AuditDirectory, clock: _clock);
        _configStore = new ClientConfigStore(
            paths,
            _validator,
            _clock,
            _auditSink,
            _options.ManagementPortOverride,
            _options.AllowMarsQualified);
        _circuitBreakerRegistry = new CircuitBreakerRegistry(enabled: false, clock: _clock);

        SessionRegistry? sessionRegistryRef = null;
        _routeRegistry = new RouteRegistry(
            _clock,
            _circuitBreakerRegistry,
            routeId => sessionRegistryRef?.GetRouteSessionCount(routeId) ?? 0);
        _sessionRegistry = new SessionRegistry(
            clock: _clock,
            routeRegistry: _routeRegistry);
        sessionRegistryRef = _sessionRegistry;

        _policyEngine = new PolicyEngine(
            _sessionRegistry,
            _routeRegistry,
            _circuitBreakerRegistry,
            _clock);

        _metricsRegistry = new TunnelMetricsRegistry(_clock, warning =>
        {
            _logStore?.Record(new LogEventRecord(
                _clock.UtcNow,
                "METRIC_OVERFLOW",
                LogSeverity.Warning,
                warning,
                null,
                null,
                null));
        });

        _certificateInventory = new WindowsCertificateInventory(
            _options.CertificateStoreReaderOverride ?? WindowsCertificateStoreReader.Instance,
            _clock,
            GetConfiguredCertificates);

        _logStore = new StructuredLogEventStore(
            new StructuredLogEventStoreOptions { LogDirectory = paths.LogsDirectory },
            _clock,
            _metricsRegistry,
            _certificateInventory,
            _routeRegistry);

        _connector = _options.TransportConnectorOverride ?? new ProfileRoutingTransportConnector(
            _policyEngine,
            _clock,
            _options.CertificateStoreReaderOverride);

        _relay = new BoundedDuplexRelay(_clock);
        _forwardingEngine = new ClientForwardingEngine(
            _connector,
            _routeRegistry,
            _relay,
            _options.DnsResolverOverride,
            _sessionRegistry,
            _clock,
            _logStore,
            _options.ForwardingOptionsOverride);

        _diagnosticProbe = new DiagnosticProbeService(
            _policyEngine,
            _routeRegistry,
            targetDialer: null,
            _connector,
            _clock,
            _options.DnsResolverOverride,
            _certificateInventory,
            _options.DiagnosticProbeOptionsOverride);

        _networkChangeMonitor = new NetworkChangeMonitor(
            OnNetworkChangedAsync,
            source: _options.NetworkChangeSourceOverride,
            enabled: false);

        _certificateExpiryMonitor = new CertificateExpiryMonitor(
            _policyEngine,
            _certificateInventory,
            _logStore,
            _eventLogSink,
            _clock,
            _options.CertificateCheckIntervalOverride);

        _csrfTokenService = new CsrfTokenService(_clock);
        _csrfTokenIssuer = new CsrfTokenIssuerAdapter(_csrfTokenService);
        _configStore.AttachCommitHandler(ApplyLiveConfigReloadAsync);

        _ = loggerFactory;
    }

    public static string ProductVersion =>
        typeof(ClientLifecycleController).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?.Split('+')[0]
        ?? typeof(ClientLifecycleController).Assembly.GetName().Version?.ToString(3)
        ?? "2.0.0";

    public DateTimeOffset StartedAtUtc { get; private set; }

    public string? PipeName => _pipeServer?.PipeName;

    public string? ManagementHttpBaseUri { get; private set; }

    public ServiceState State => GetStatus().ServiceState;

    public ReadinessState Readiness => GetStatus().Readiness;

    public bool IsDataPlaneActive
    {
        get
        {
            ServiceState current;
            lock (_stateGate)
            {
                current = _lifecycleState;
            }

            if (current is ServiceState.Stopped or ServiceState.Stopping or ServiceState.Starting)
            {
                return false;
            }

            return _configStore.IsConfigured &&
                   _policyEngine.CurrentConfig is ClientConfig { LocalTrustAccepted: true };
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        StartedAtUtc = _clock.UtcNow;

        ClientConfig initialConfig;
        try
        {
            TunnelConfig loaded = await _configStore.LoadInitialAsync(cancellationToken).ConfigureAwait(false);
            if (loaded is not ClientConfig clientConfig)
            {
                throw new InvalidDataException("Loaded configuration role is not 'client'.");
            }

            initialConfig = clientConfig;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorCode category = ex is FileNotFoundException or InvalidDataException
                ? ErrorCode.InvalidConfig
                : ErrorCode.InternalError;

            FatalFailureReporter.Report(
                TunnelRole.Client,
                category,
                ex.Message,
                exception: ex,
                clock: _clock,
                platformSink: _eventLogSink.TryWriteStartupFailure);

            lock (_stateGate)
            {
                _lifecycleState = ServiceState.Stopped;
            }

            throw;
        }

        _logStore.UpdateLoggingConfig(initialConfig.Logging);
        _circuitBreakerRegistry.SetEnabled(initialConfig.Features.CircuitBreaker);
        long gen = Interlocked.Increment(ref _policyGeneration);
        _policyEngine.Publish(initialConfig, gen);
        _metricsRegistry.SetConfigRevision(initialConfig.Revision);
        _metricsRegistry.SetActiveRoutes(initialConfig.Mappings.Count(static m => m.Enabled));

        ManagementHostOptions hostOptions = BuildManagementHostOptions(initialConfig);
        _roleResolver = ManagementAuthPipeFactories.CreateRoleResolver(hostOptions);
        _dispatcher = new ManagementCommandDispatcher(
            _clock,
            _configStore,
            _validator,
            _policyEngine,
            _routeRegistry,
            _sessionRegistry,
            _certificateInventory,
            _logStore,
            _auditSink,
            _diagnosticProbe,
            this,
            _csrfTokenIssuer,
            new ConfigValidationContext(
                ClientConfigStore.GetSupportedCapabilities(_options.AllowMarsQualified),
                RequireLocalTrustAccepted: true));

        await StartManagementPlaneAsync(initialConfig, hostOptions, cancellationToken).ConfigureAwait(false);

        await _forwardingEngine.StartAsync(initialConfig, cancellationToken).ConfigureAwait(false);

        _networkChangeMonitor.Start(initialConfig.Features.NetworkChangeMonitoring);
        if (initialConfig.Features.PeriodicProbes)
        {
            _diagnosticProbe.StartPeriodicProbing(CancellationToken.None);
        }

        _certificateExpiryMonitor.SetEnabled(initialConfig.Features.CertificateAlerts);

        lock (_stateGate)
        {
            _lifecycleState = ServiceState.Running;
        }

        _logStore.Record(new LogEventRecord(
            _clock.UtcNow,
            "CLIENT_STARTED",
            LogSeverity.Info,
            $"SQL Tunnel Client started (instance={initialConfig.InstanceId}, portable={_paths.IsPortable}, localTrustAccepted={initialConfig.LocalTrustAccepted}).",
            null,
            null,
            null));
        _eventLogSink.TryWriteInfo(
            "CLIENT_STARTED",
            $"SQL Tunnel Client started (instance={initialConfig.InstanceId}, revision={initialConfig.Revision}).");
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        lock (_stateGate)
        {
            if (_lifecycleState == ServiceState.Stopped)
            {
                return;
            }

            _lifecycleState = ServiceState.Stopping;
        }

        int drainSeconds = _policyEngine.CurrentConfig?.Limits.StopDrainSeconds ?? 10;
        TimeSpan drainBudget = TimeSpan.FromSeconds(Math.Clamp(drainSeconds, 1, 60));
        using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        drainCts.CancelAfter(drainBudget);

        await _certificateExpiryMonitor.StopAsync().ConfigureAwait(false);
        await _diagnosticProbe.StopPeriodicProbingAsync().ConfigureAwait(false);
        _networkChangeMonitor.SetEnabled(false);

        await _forwardingEngine.StopAsync(drainCts.Token).ConfigureAwait(false);

        using var mgmtStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));

        if (_pipeServer is not null)
        {
            try
            {
                await _pipeServer.StopAsync(mgmtStopCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            await _pipeServer.DisposeAsync().ConfigureAwait(false);
            _pipeServer = null;
        }

        if (_httpApp is not null)
        {
            try
            {
                await _httpApp.StopAsync(mgmtStopCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            await _httpApp.DisposeAsync().ConfigureAwait(false);
            _httpApp = null;
        }

        lock (_stateGate)
        {
            _lifecycleState = ServiceState.Stopped;
        }

        _logStore.Record(new LogEventRecord(
            _clock.UtcNow,
            "CLIENT_STOPPED",
            LogSeverity.Info,
            "SQL Tunnel Client stopped cleanly.",
            null,
            null,
            null));
    }

    public StatusSnapshot GetStatus()
    {
        ServiceState baseState;
        bool pipeHealthy;
        bool httpHealthy;
        lock (_stateGate)
        {
            baseState = _lifecycleState;
            pipeHealthy = _pipeHealthy;
            httpHealthy = _httpHealthy;
        }

        TunnelConfig? currentConfig = _policyEngine.CurrentConfig ?? _configStore.Current;
        ClientConfig? clientConfig = currentConfig as ClientConfig;
        FeaturesConfig features = currentConfig?.Features ?? FeaturesConfig.DefaultP0;
        long revision = _configStore.CurrentRevision > 0
            ? _configStore.CurrentRevision
            : currentConfig?.Revision ?? 0;

        bool managementHealthy = pipeHealthy && (_options.EnableHttpManagement && (currentConfig?.Management.Enabled ?? true) ? httpHealthy : true);
        bool auditHealthy = _auditSink.IsHealthy;
        bool loggingHealthy = _logStore.IsHealthy;

        bool hasBindFailure = false;
        if (clientConfig is { LocalTrustAccepted: true })
        {
            foreach (RouteRuntimeStatus route in _routeRegistry.GetAllRoutes())
            {
                if (route.Enabled && route.ListenerState == ListenerState.BindFailed)
                {
                    hasBindFailure = true;
                    break;
                }
            }
        }

        ReadinessState readiness;
        ServiceState effectiveState = baseState;

        if (baseState is ServiceState.Stopped or ServiceState.Stopping or ServiceState.Starting)
        {
            readiness = ReadinessState.NotReady;
        }
        else if (!_configStore.IsConfigured || clientConfig is null || !clientConfig.LocalTrustAccepted)
        {
            readiness = ReadinessState.NotReady;
            if (!managementHealthy || !auditHealthy || !loggingHealthy)
            {
                effectiveState = ServiceState.Degraded;
            }
        }
        else if (hasBindFailure || !managementHealthy || !auditHealthy || !loggingHealthy)
        {
            readiness = ReadinessState.Degraded;
            effectiveState = ServiceState.Degraded;
        }
        else
        {
            readiness = ReadinessState.Ready;
        }

        return new StatusSnapshot(
            Role: TunnelRole.Client,
            Version: ProductVersion,
            InstanceId: currentConfig?.InstanceId ?? _paths.InstanceId,
            Revision: revision,
            ServiceState: effectiveState,
            Readiness: readiness,
            ManagementHealthy: managementHealthy,
            AuditHealthy: auditHealthy,
            LoggingHealthy: loggingHealthy,
            StartedAt: StartedAtUtc == default ? _clock.UtcNow : StartedAtUtc,
            ObservedAt: _clock.UtcNow,
            ActiveSessions: _sessionRegistry.ActiveCount,
            PendingSessions: _sessionRegistry.PendingCount,
            BytesUp: _sessionRegistry.TotalBytesUp,
            BytesDown: _sessionRegistry.TotalBytesDown,
            Features: features,
            CanMutate: auditHealthy);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        await _certificateExpiryMonitor.DisposeAsync().ConfigureAwait(false);
        await _networkChangeMonitor.DisposeAsync().ConfigureAwait(false);
        await _diagnosticProbe.DisposeAsync().ConfigureAwait(false);
        await _forwardingEngine.DisposeAsync().ConfigureAwait(false);
        if (_options.TransportConnectorOverride is null && _connector is IDisposable disposableConnector)
        {
            disposableConnector.Dispose();
        }

        _dispatcher?.Dispose();
        _logStore.Dispose();
        _metricsRegistry.Dispose();
        _configStore.Dispose();
        _auditSink.Dispose();
        _reloadGate.Dispose();
    }

    private async Task StartManagementPlaneAsync(
        ClientConfig initialConfig,
        ManagementHostOptions hostOptions,
        CancellationToken cancellationToken)
    {
        if (_options.EnableNamedPipeManagement)
        {
            try
            {
                var pipeOptions = NamedPipeServerOptions.FromConfig(
                    initialConfig,
                    _paths.IsPortable,
                    _paths.PortableOwnerSid);
                _pipeServer = new NamedPipeManagementServer(pipeOptions, _roleResolver!, _dispatcher!);
                await _pipeServer.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lock (_stateGate)
                {
                    _pipeHealthy = false;
                }

                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "MANAGEMENT_PIPE_START_FAILED",
                    LogSeverity.Error,
                    $"Named pipe management server failed to start: {ex.Message}",
                    null,
                    null,
                    ErrorCode.BindFailed));
            }
        }

        if (_options.EnableHttpManagement && initialConfig.Management.Enabled)
        {
            try
            {
                _httpApp = ManagementHttpHost.Build(hostOptions);
                await _httpApp.StartAsync(cancellationToken).ConfigureAwait(false);
                ManagementHttpBaseUri = FormatLoopbackOrigin(initialConfig.Management.BindAddress, initialConfig.Management.Port);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // REL-04: Management-plane faults must not interrupt an otherwise healthy forwarding plane.
                lock (_stateGate)
                {
                    _httpHealthy = false;
                }

                _httpApp = null;
                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "MANAGEMENT_HTTP_START_FAILED",
                    LogSeverity.Error,
                    $"Management HTTP host failed to bind: {ex.Message}",
                    null,
                    null,
                    ErrorCode.BindFailed));
                _eventLogSink.TryWriteWarning(
                    "MANAGEMENT_HTTP_START_FAILED",
                    $"Management HTTP host failed to bind on {initialConfig.Management.BindAddress}:{initialConfig.Management.Port}; forwarding continues.");
            }
        }
    }

    private ManagementHostOptions BuildManagementHostOptions(ClientConfig config) =>
        new()
        {
            ManagementConfig = config.Management,
            Role = TunnelRole.Client,
            InstanceId = config.InstanceId,
            StaticAssetsPath = _options.StaticAssetsPath,
            EnableNegotiateAuthentication = _options.EnableNegotiateAuthentication,
            PortableMode = _paths.IsPortable,
            PortableOwnerSid = _paths.PortableOwnerSid,
            ConfigureAdditionalServices = services =>
            {
                services.AddSingleton(_clock);
                services.AddSingleton<IConfigStore>(_configStore);
                services.AddSingleton<IConfigValidator>(_validator);
                services.AddSingleton<IPolicyStore>(_policyEngine);
                services.AddSingleton<IRouteRegistry>(_routeRegistry);
                services.AddSingleton<ISessionRegistry>(_sessionRegistry);
                services.AddSingleton<ICertificateInventory>(_certificateInventory);
                services.AddSingleton<ILogEventStore>(_logStore);
                services.AddSingleton<IAuditSink>(_auditSink);
                services.AddSingleton<IDiagnosticProbe>(_diagnosticProbe);
                services.AddSingleton<IServiceLifecycleController>(this);
                services.AddSingleton(_csrfTokenService);
                services.AddSingleton(_csrfTokenIssuer);
                services.AddSingleton(_roleResolver!);
                services.AddSingleton<IManagementCommandDispatcher>(_dispatcher!);
            }
        };

    internal Task ApplyLiveConfigReloadAsync(ClientConfig updated) =>
        ApplyLiveConfigReloadAsync(updated, CancellationToken.None);

    internal async Task ApplyLiveConfigReloadAsync(ClientConfig updated, CancellationToken cancellationToken)
    {
        await _reloadGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ClientConfig? previousConfig = _policyEngine.CurrentConfig as ClientConfig;
            var previousMappings = previousConfig?.Mappings.ToDictionary(static m => m.Id, StringComparer.Ordinal)
                ?? new Dictionary<string, MappingConfig>(StringComparer.Ordinal);
            var previousStates = _routeRegistry.GetAllRoutes()
                .ToDictionary(static r => r.Id, static r => r.ListenerState, StringComparer.Ordinal);
            bool trustNewlyAccepted = (previousConfig is null || !previousConfig.LocalTrustAccepted) && updated.LocalTrustAccepted;

            try
            {
                await ApplyRuntimeConfigAsync(updated, cancellationToken).ConfigureAwait(false);

                if (updated.LocalTrustAccepted)
                {
                    await VerifyActivatedMappingsBoundAsync(
                        updated,
                        previousMappings,
                        previousStates,
                        trustNewlyAccepted,
                        cancellationToken).ConfigureAwait(false);
                }

                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "CLIENT_CONFIG_RELOADED",
                    LogSeverity.Info,
                    $"Applied configuration revision {updated.Revision} (localTrustAccepted={updated.LocalTrustAccepted}).",
                    null,
                    null,
                    null));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logStore.Record(new LogEventRecord(
                    _clock.UtcNow,
                    "CLIENT_RELOAD_FAILED",
                    LogSeverity.Error,
                    $"Live configuration reload failed: {ex.Message}",
                    null,
                    null,
                    ex is TransportException tex ? tex.ErrorCode : ErrorCode.BindFailed));

                if (previousConfig is not null)
                {
                    try
                    {
                        await ApplyRuntimeConfigAsync(previousConfig, CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception rollbackEx) when (rollbackEx is not OutOfMemoryException)
                    {
                        throw new TransportException(
                            ErrorCode.RollbackFailed,
                            $"Live configuration activation failed ({ex.Message}) and rollback failed ({rollbackEx.Message}).",
                            ex);
                    }
                }

                throw;
            }
        }
        finally
        {
            _reloadGate.Release();
        }
    }

    private async Task ApplyRuntimeConfigAsync(ClientConfig config, CancellationToken cancellationToken)
    {
        _logStore.UpdateLoggingConfig(config.Logging);
        _circuitBreakerRegistry.SetEnabled(config.Features.CircuitBreaker);

        long gen = Interlocked.Increment(ref _policyGeneration);
        _policyEngine.Publish(config, gen);
        _metricsRegistry.SetConfigRevision(config.Revision);
        _metricsRegistry.SetActiveRoutes(config.Mappings.Count(static m => m.Enabled));

        await _forwardingEngine.ReconfigureAsync(config, cancellationToken).ConfigureAwait(false);

        _networkChangeMonitor.SetEnabled(config.Features.NetworkChangeMonitoring);
        if (config.Features.PeriodicProbes)
        {
            _diagnosticProbe.StartPeriodicProbing(CancellationToken.None);
        }
        else
        {
            await _diagnosticProbe.StopPeriodicProbingAsync().ConfigureAwait(false);
        }

        await _certificateExpiryMonitor.SetEnabledAsync(config.Features.CertificateAlerts).ConfigureAwait(false);
    }

    private async Task VerifyActivatedMappingsBoundAsync(
        ClientConfig updated,
        Dictionary<string, MappingConfig> previousMappings,
        Dictionary<string, ListenerState> previousStates,
        bool trustNewlyAccepted,
        CancellationToken cancellationToken)
    {
        var guardedIds = new List<string>();
        foreach (MappingConfig mapping in updated.Mappings)
        {
            if (!mapping.Enabled)
            {
                continue;
            }

            bool wasPreviouslyDegraded = previousStates.TryGetValue(mapping.Id, out ListenerState prevState) &&
                                         prevState == ListenerState.BindFailed;
            bool endpointOrActivationChanged = trustNewlyAccepted ||
                                               !previousMappings.TryGetValue(mapping.Id, out MappingConfig? prev) ||
                                               !prev.Enabled ||
                                               !string.Equals(prev.BindAddress, mapping.BindAddress, StringComparison.Ordinal) ||
                                               prev.LocalPort != mapping.LocalPort;

            if (endpointOrActivationChanged || !wasPreviouslyDegraded)
            {
                guardedIds.Add(mapping.Id);
            }
        }

        if (guardedIds.Count == 0)
        {
            return;
        }

        DateTimeOffset deadline = DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(500);
        while (true)
        {
            bool anyStarting = false;
            foreach (string id in guardedIds)
            {
                RouteRuntimeStatus? status = _routeRegistry.GetRoute(id);
                if (status is null || status.ListenerState == ListenerState.Starting)
                {
                    anyStarting = true;
                    break;
                }
            }

            if (!anyStarting || DateTimeOffset.UtcNow >= deadline)
            {
                break;
            }

            await Task.Delay(15, cancellationToken).ConfigureAwait(false);
        }

        foreach (string id in guardedIds)
        {
            RouteRuntimeStatus? status = _routeRegistry.GetRoute(id);
            if (status is { ListenerState: ListenerState.BindFailed })
            {
                throw new TransportException(
                    status.LastErrorCode ?? ErrorCode.BindFailed,
                    $"Local listener for mapping '{id}' failed to bind.");
            }
        }
    }

    private Task OnNetworkChangedAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.CompletedTask;
        }

        _forwardingEngine.TriggerListenerReconciliation();
        _logStore.Record(new LogEventRecord(
            _clock.UtcNow,
            "NETWORK_CHANGED",
            LogSeverity.Info,
            "OS network change detected; triggered client listener reconciliation.",
            null,
            null,
            null));

        if (_policyEngine.CurrentConfig is { Features.PeriodicProbes: true })
        {
            return _diagnosticProbe.RunPeriodicProbeCycleAsync(cancellationToken);
        }

        return Task.CompletedTask;
    }

    private HashSet<(CertificateStoreLocation Store, string FingerprintSha256)> GetConfiguredCertificates()
    {
        var set = new HashSet<(CertificateStoreLocation Store, string FingerprintSha256)>();
        if (_policyEngine.CurrentConfig is ClientConfig client)
        {
            foreach (ProfileConfig profile in client.Profiles)
            {
                if (WindowsCertificateInventory.TryNormalizeSha256(profile.Certificate.FingerprintSha256, out string normalized))
                {
                    set.Add((profile.Certificate.Store, normalized));
                }
            }
        }

        return set;
    }

    private static string FormatLoopbackOrigin(string bindAddress, int port) =>
        bindAddress.Contains(':', StringComparison.Ordinal)
            ? $"http://[{bindAddress}]:{port}"
            : $"http://{bindAddress}:{port}";

    private sealed class CsrfTokenIssuerAdapter(CsrfTokenService inner) : ICsrfTokenIssuer
    {
        public string IssueToken(AuthIdentity caller)
        {
            ArgumentNullException.ThrowIfNull(caller);
            return inner.IssueToken(caller.ActorSid);
        }

        public bool ValidateToken(AuthIdentity caller, string? token)
        {
            ArgumentNullException.ThrowIfNull(caller);
            return inner.ValidateToken(token, caller.ActorSid).IsValid;
        }
    }
}
