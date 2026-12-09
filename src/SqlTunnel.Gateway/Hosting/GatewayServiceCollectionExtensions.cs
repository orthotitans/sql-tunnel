namespace SqlTunnel.Gateway.Hosting;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Configuration.Validation;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Observability;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Core.Policy;
using SqlTunnel.Core.Security;
using SqlTunnel.Core.Sessions;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Endpoints;
using SqlTunnel.Management.Hosting;
using SqlTunnel.Transport.Health;
using SqlTunnel.Transport.Relay;

public static class GatewayServiceCollectionExtensions
{
    public static IServiceCollection AddSqlTunnelGateway(
        this IServiceCollection services,
        GatewayHostOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddSingleton(options);
        services.AddSingleton(options.Paths);
        services.TryAddSingleton<IClock>(SystemClock.Instance);
        services.TryAddSingleton<IConfigValidator, ConfigValidator>();
        services.TryAddSingleton(new ConfigValidationContext(
            GatewayCapabilities.Supported,
            AllowLoopbackGatewayBind: options.AllowLoopbackGatewayBind));
        services.TryAddSingleton<IGatewayEventLogSink, WindowsEventLogSink>();

        services.TryAddSingleton(sp =>
        {
            IClock clock = sp.GetRequiredService<IClock>();
            return new TunnelMetricsRegistry(clock);
        });

        services.TryAddSingleton<ICertificateStoreReader>(WindowsCertificateStoreReader.Instance);
        services.TryAddSingleton<ITrustedRootProvider>(WindowsTrustedRootProvider.Instance);
        services.TryAddSingleton<ICertificateRevocationChecker>(SystemOnlineRevocationChecker.Instance);

        services.TryAddSingleton(sp => new TunnelCertificateValidator(
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<ITrustedRootProvider>(),
            sp.GetRequiredService<ICertificateRevocationChecker>()));

        services.TryAddSingleton<ICircuitBreakerRegistry>(sp =>
            new CircuitBreakerRegistry(enabled: false, sp.GetRequiredService<IClock>()));

        services.TryAddSingleton(sp => new SourceRateLimiter(sp.GetRequiredService<IClock>()));

        services.TryAddSingleton(sp =>
        {
            IServiceProvider root = sp;
            return new RouteRegistry(
                sp.GetRequiredService<IClock>(),
                sp.GetRequiredService<ICircuitBreakerRegistry>(),
                routeId => root.GetService<ISessionRegistry>() is SessionRegistry sr
                    ? sr.GetRouteSessionCount(routeId)
                    : 0);
        });
        services.TryAddSingleton<IRouteRegistry>(sp => sp.GetRequiredService<RouteRegistry>());

        services.TryAddSingleton(sp => new SessionRegistry(
            maxSessions: 100,
            maxPending: 20,
            maxPerIdentity: 20,
            clock: sp.GetRequiredService<IClock>(),
            routeRegistry: sp.GetRequiredService<IRouteRegistry>(),
            rateLimiter: sp.GetRequiredService<SourceRateLimiter>()));
        services.TryAddSingleton<ISessionRegistry>(sp => sp.GetRequiredService<SessionRegistry>());

        services.TryAddSingleton<IPolicyStore>(sp => new PolicyEngine(
            sp.GetRequiredService<ISessionRegistry>(),
            sp.GetRequiredService<IRouteRegistry>(),
            sp.GetRequiredService<ICircuitBreakerRegistry>(),
            sp.GetRequiredService<IClock>()));

        services.TryAddSingleton(sp => new WindowsCertificateInventory(
            sp.GetRequiredService<ICertificateStoreReader>(),
            sp.GetRequiredService<IClock>(),
            () => GetConfiguredCertificates(sp.GetRequiredService<IPolicyStore>()),
            TunnelCertificateValidator.ServerAuthEkuOid));
        services.TryAddSingleton<ICertificateInventory>(sp => sp.GetRequiredService<WindowsCertificateInventory>());

        services.TryAddSingleton(sp => new StructuredLogEventStore(
            new StructuredLogEventStoreOptions
            {
                LogDirectory = options.Paths.LogsDirectory
            },
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<TunnelMetricsRegistry>(),
            sp.GetRequiredService<ICertificateInventory>(),
            sp.GetRequiredService<IRouteRegistry>()));
        services.TryAddSingleton<ILogEventStore>(sp => sp.GetRequiredService<StructuredLogEventStore>());

        services.TryAddSingleton(sp => new JsonlAuditSink(
            options.Paths.AuditDirectory,
            clock: sp.GetRequiredService<IClock>()));
        services.TryAddSingleton<IAuditSink>(sp => sp.GetRequiredService<JsonlAuditSink>());

        services.TryAddSingleton(sp => new AtomicFileConfigStore(
            options.Paths.DataRoot,
            sp.GetRequiredService<IConfigValidator>(),
            clock: sp.GetRequiredService<IClock>(),
            auditSink: sp.GetRequiredService<IAuditSink>(),
            expectedRole: TunnelRole.Gateway,
            validationContext: sp.GetRequiredService<ConfigValidationContext>()));

        services.TryAddSingleton(sp => new GatewayConfigStoreCoordinator(
            sp.GetRequiredService<AtomicFileConfigStore>(),
            sp.GetRequiredService<IAuditSink>(),
            sp.GetRequiredService<IClock>()));
        services.TryAddSingleton<IConfigStore>(sp => sp.GetRequiredService<GatewayConfigStoreCoordinator>());

        services.TryAddSingleton<IDnsResolver>(SystemDnsResolver.Instance);
        services.TryAddSingleton(new TargetDialOptions
        {
            AllowLoopbackTargets = options.AllowLoopbackTargets
        });
        services.TryAddSingleton(sp => new PolicyCheckedTargetDialer(
            sp.GetRequiredService<IDnsResolver>(),
            sp.GetRequiredService<TargetDialOptions>()));
        services.TryAddSingleton(sp => new BoundedDuplexRelay(sp.GetRequiredService<IClock>()));

        services.TryAddSingleton(sp =>
        {
            IServiceProvider root = sp;
            var forwardingOptions = new GatewayForwardingOptions
            {
                CredentialRevalidationInterval = options.CredentialRevalidationIntervalOverride
                    ?? TunnelCertificateValidator.MaxRevalidationInterval,
                ActiveCredentialValidator = (duplex, routeId, ct) =>
                    root.GetRequiredService<GatewayListenerManager>().RevalidateActivePeerAsync(duplex, routeId, ct),
                AuditSink = sp.GetRequiredService<IAuditSink>()
            };

            return new GatewayForwardingEngine(
                sp.GetRequiredService<IPolicyStore>(),
                sp.GetRequiredService<ISessionRegistry>(),
                sp.GetRequiredService<IRouteRegistry>(),
                sp.GetRequiredService<ICircuitBreakerRegistry>(),
                sp.GetRequiredService<PolicyCheckedTargetDialer>(),
                sp.GetRequiredService<BoundedDuplexRelay>(),
                sp.GetRequiredService<IClock>(),
                sp.GetRequiredService<ILogEventStore>(),
                forwardingOptions,
                sp.GetRequiredService<IAuditSink>());
        });

        services.TryAddSingleton(sp => new DiagnosticProbeService(
            sp.GetRequiredService<IPolicyStore>(),
            sp.GetRequiredService<IRouteRegistry>(),
            sp.GetRequiredService<PolicyCheckedTargetDialer>(),
            connector: null,
            clock: sp.GetRequiredService<IClock>(),
            dnsResolver: sp.GetRequiredService<IDnsResolver>(),
            certificateInventory: sp.GetRequiredService<ICertificateInventory>()));
        services.TryAddSingleton<IDiagnosticProbe>(sp => sp.GetRequiredService<DiagnosticProbeService>());

        services.TryAddSingleton<GatewayListenerManager>();
        services.TryAddSingleton(sp => ManagementAuthPipeFactories.CreateCsrfTokenService(sp.GetRequiredService<IClock>()));
        services.TryAddSingleton<ICsrfTokenIssuer>(sp =>
            new GatewayLifecycleController.PipeCsrfIssuerAdapter(sp.GetRequiredService<CsrfTokenService>()));
        services.TryAddSingleton<IManagementCommandDispatcher>(sp => new ManagementCommandDispatcher(
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<IConfigStore>(),
            sp.GetRequiredService<IConfigValidator>(),
            sp.GetRequiredService<IPolicyStore>(),
            sp.GetRequiredService<IRouteRegistry>(),
            sp.GetRequiredService<ISessionRegistry>(),
            sp.GetRequiredService<ICertificateInventory>(),
            sp.GetRequiredService<ILogEventStore>(),
            sp.GetRequiredService<IAuditSink>(),
            sp.GetRequiredService<IDiagnosticProbe>(),
            sp.GetRequiredService<IServiceLifecycleController>(),
            sp.GetRequiredService<ICsrfTokenIssuer>(),
            sp.GetRequiredService<ConfigValidationContext>()));
        services.TryAddSingleton(sp => new Lazy<CsrfTokenService>(sp.GetRequiredService<CsrfTokenService>));
        services.TryAddSingleton(sp => new Lazy<ICsrfTokenIssuer>(sp.GetRequiredService<ICsrfTokenIssuer>));
        services.TryAddSingleton(sp => new Lazy<IManagementCommandDispatcher>(sp.GetRequiredService<IManagementCommandDispatcher>));

        services.TryAddSingleton<GatewayLifecycleController>();
        services.TryAddSingleton<IServiceLifecycleController>(sp => sp.GetRequiredService<GatewayLifecycleController>());

        services.TryAddSingleton(sp => new GatewayHostedService(
            sp.GetRequiredService<IServiceLifecycleController>(),
            sp.GetRequiredService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>(),
            sp.GetRequiredService<IGatewayEventLogSink>(),
            sp.GetRequiredService<IClock>()));
        services.AddHostedService(sp => sp.GetRequiredService<GatewayHostedService>());

        return services;
    }

    private static HashSet<(CertificateStoreLocation Store, string FingerprintSha256)> GetConfiguredCertificates(IPolicyStore policyStore)
    {
        if (policyStore.CurrentConfig is not GatewayConfig gw)
        {
            return new HashSet<(CertificateStoreLocation, string)>();
        }

        string fp = gw.Listener.Certificate.FingerprintSha256.Trim().ToUpperInvariant();
        return new HashSet<(CertificateStoreLocation, string)>
        {
            (gw.Listener.Certificate.Store, fp)
        };
    }
}
