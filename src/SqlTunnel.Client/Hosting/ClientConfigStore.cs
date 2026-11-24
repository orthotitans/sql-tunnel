namespace SqlTunnel.Client.Hosting;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Persistence;

/// <summary>
/// Client configuration store wrapping <see cref="AtomicFileConfigStore"/> to support
/// unconfigured first-run bootstrap (for the 6-step Setup Wizard), explicit <c>--config</c>
/// seeding, and live configuration change notifications.
/// </summary>
public sealed class ClientConfigStore : IConfigStore, IDisposable
{
    public static FeaturesConfig SupportedClientCapabilities { get; } = new(
        MultipleGateways: true,
        WebSocket: true,
        NetworkChangeMonitoring: true,
        Ipv6: true,
        Drain: true,
        RouteQuota: true,
        ProductionProtection: true,
        CertificateAlerts: true,
        ProfileImportExport: true,
        CircuitBreaker: true,
        PeriodicProbes: true,
        ConnectionStrings: true,
        MarsQualified: true,
        Tray: true,
        SupportBundle: true,
        OfflineUpgrade: true,
        AuditExport: true,
        SecondaryGateway: false);

    private readonly ClientPaths _paths;
    private readonly IConfigValidator _validator;
    private readonly AtomicFileConfigStore _innerStore;
    private readonly int? _bootstrapManagementPortOverride;
    private readonly Lock _stateGate = new();
    private ClientConfig? _bootstrapConfig;
    private bool _isConfigured;
    private bool _disposed;

    public ClientConfigStore(
        ClientPaths paths,
        IConfigValidator validator,
        IClock? clock = null,
        IAuditSink? auditSink = null,
        int? bootstrapManagementPortOverride = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(validator);

        _paths = paths;
        _validator = validator;
        _bootstrapManagementPortOverride = bootstrapManagementPortOverride;
        _innerStore = new AtomicFileConfigStore(
            paths.DataRoot,
            validator,
            clock: clock,
            auditSink: auditSink,
            expectedRole: TunnelRole.Client,
            validationContext: new ConfigValidationContext(
                SupportedClientCapabilities,
                RequireLocalTrustAccepted: false));
    }

    public event Action<ClientConfig>? ConfigCommitted;

    public string ConfigFilePath => _innerStore.ConfigFilePath;

    public string DataRootPath => _innerStore.DataRootPath;

    public bool IsConfigured
    {
        get
        {
            lock (_stateGate)
            {
                return _isConfigured;
            }
        }
    }

    public TunnelConfig? Current
    {
        get
        {
            lock (_stateGate)
            {
                return _isConfigured ? _innerStore.Current : _bootstrapConfig;
            }
        }
    }

    public long CurrentRevision
    {
        get
        {
            lock (_stateGate)
            {
                return _isConfigured ? _innerStore.CurrentRevision : (_bootstrapConfig?.Revision ?? 0);
            }
        }
    }

    public async Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        Directory.CreateDirectory(_paths.DataRoot);

        string? explicitPath = _paths.ExplicitConfigPath;
        bool activeExists = File.Exists(_innerStore.ConfigFilePath);
        bool lkgExists = File.Exists(_innerStore.LkgFilePath);

        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            if (File.Exists(explicitPath))
            {
                byte[] explicitBytes = await File.ReadAllBytesAsync(explicitPath, cancellationToken).ConfigureAwait(false);
                ConfigValidationResult explicitValidation = _validator.ValidateJson(
                    explicitBytes,
                    TunnelRole.Client,
                    out TunnelConfig? parsedExplicit,
                    new ConfigValidationContext(SupportedClientCapabilities, RequireLocalTrustAccepted: false));

                if (!explicitValidation.IsValid || parsedExplicit is not ClientConfig)
                {
                    string summary = explicitValidation.FieldErrors.Count > 0
                        ? string.Join("; ", explicitValidation.FieldErrors.Select(static e => $"{e.Field}: {e.Message}"))
                        : "Explicit client configuration failed validation.";
                    throw new InvalidDataException($"Invalid client configuration '{explicitPath}': {summary}");
                }

                if (!activeExists && !lkgExists)
                {
                    await WriteAtomicBytesAsync(_innerStore.ConfigFilePath, explicitBytes, cancellationToken).ConfigureAwait(false);
                    await WriteAtomicBytesAsync(_innerStore.LkgFilePath, explicitBytes, cancellationToken).ConfigureAwait(false);
                }
            }
            else if (!activeExists && !lkgExists && !IsDefaultUnprovisionedSettingsPath(explicitPath))
            {
                throw new FileNotFoundException($"Specified client configuration file was not found: '{explicitPath}'.", explicitPath);
            }
        }

        if (File.Exists(_innerStore.ConfigFilePath) || File.Exists(_innerStore.LkgFilePath))
        {
            TunnelConfig loaded = await _innerStore.LoadInitialAsync(cancellationToken).ConfigureAwait(false);
            lock (_stateGate)
            {
                _bootstrapConfig = null;
                _isConfigured = true;
            }

            return loaded;
        }

        ClientConfig bootstrap = CreateUnconfiguredBootstrapConfig(_paths.InstanceId, _bootstrapManagementPortOverride);
        lock (_stateGate)
        {
            _bootstrapConfig = bootstrap;
            _isConfigured = false;
        }

        return bootstrap;
    }

    public async Task<ConfigCommitOutcome> CommitAsync(
        TunnelConfig candidate,
        long expectedRevision,
        string actorSid,
        bool confirmProduction,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool wasConfigured;
        lock (_stateGate)
        {
            wasConfigured = _isConfigured;
        }

        long storeExpectedRevision = wasConfigured ? expectedRevision : 0;
        ConfigCommitOutcome outcome = await _innerStore.CommitAsync(
            candidate,
            storeExpectedRevision,
            actorSid,
            confirmProduction,
            cancellationToken).ConfigureAwait(false);

        if (outcome.Succeeded && outcome.CommittedConfig is ClientConfig committedClient)
        {
            lock (_stateGate)
            {
                _bootstrapConfig = null;
                _isConfigured = true;
            }

            ConfigCommitted?.Invoke(committedClient);
        }

        return outcome;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _innerStore.Dispose();
    }

    internal static ClientConfig CreateUnconfiguredBootstrapConfig(string instanceId, int? managementPortOverride = null) =>
        new()
        {
            SchemaVersion = 1,
            Revision = 1,
            InstanceId = instanceId,
            Management = new ManagementConfig(
                Enabled: true,
                BindAddress: "127.0.0.1",
                Port: managementPortOverride ?? 8788,
                AdminGroup: "SqlTunnelAdmins",
                OperatorGroup: "SqlTunnelOperators"),
            Limits = new LimitsConfig(),
            Logging = new LoggingConfig(),
            Features = FeaturesConfig.DefaultP0,
            LocalTrustAccepted = false,
            Profiles = [],
            Mappings = []
        };

    private bool IsDefaultUnprovisionedSettingsPath(string explicitPath)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(explicitPath));
        string file = Path.GetFileName(explicitPath);
        return string.Equals(dir, _paths.DataRoot, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(file, "settings.json", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task WriteAtomicBytesAsync(string targetPath, byte[] bytes, CancellationToken cancellationToken)
    {
        string directory = Path.GetDirectoryName(targetPath)!;
        Directory.CreateDirectory(directory);
        string tempPath = Path.Combine(directory, $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var stream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch (IOException)
            {
            }

            throw;
        }
    }
}
