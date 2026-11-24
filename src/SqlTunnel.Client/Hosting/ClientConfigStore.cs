namespace SqlTunnel.Client.Hosting;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Transport.Tls;

/// <summary>
/// Client configuration store wrapping <see cref="AtomicFileConfigStore"/> to support
/// unconfigured first-run bootstrap (for the 6-step Setup Wizard), explicit <c>--config</c>
/// seeding, and live configuration change notifications with activation rollback.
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
        MarsQualified: false,
        Tray: true,
        SupportBundle: true,
        OfflineUpgrade: true,
        AuditExport: true,
        SecondaryGateway: false);

    public static FeaturesConfig GetSupportedCapabilities(bool allowMarsQualified) =>
        allowMarsQualified
            ? SupportedClientCapabilities with { MarsQualified = true }
            : SupportedClientCapabilities;

    private readonly ClientPaths _paths;
    private readonly IConfigValidator _validator;
    private readonly IClock _clock;
    private readonly IAuditSink? _auditSink;
    private readonly int? _bootstrapManagementPortOverride;
    private readonly bool _allowMarsQualified;
    private readonly SemaphoreSlim _commitGate = new(1, 1);
    private readonly Lock _stateGate = new();
    private AtomicFileConfigStore _innerStore;
    private Func<ClientConfig, CancellationToken, Task>? _onCommittedAsync;
    private ClientConfig? _bootstrapConfig;
    private bool _isConfigured;
    private bool _disposed;

    public ClientConfigStore(
        ClientPaths paths,
        IConfigValidator validator,
        IClock? clock = null,
        IAuditSink? auditSink = null,
        int? bootstrapManagementPortOverride = null,
        bool allowMarsQualified = false)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(validator);

        _paths = paths;
        _validator = validator;
        _clock = clock ?? SystemClock.Instance;
        _auditSink = auditSink;
        _bootstrapManagementPortOverride = bootstrapManagementPortOverride;
        _allowMarsQualified = allowMarsQualified;
        _innerStore = CreateInnerStore();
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

    public void AttachCommitHandler(Func<ClientConfig, CancellationToken, Task> onCommittedAsync)
    {
        ArgumentNullException.ThrowIfNull(onCommittedAsync);
        _onCommittedAsync = onCommittedAsync;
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
                    new ConfigValidationContext(GetSupportedCapabilities(_allowMarsQualified), RequireLocalTrustAccepted: false));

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

        await _commitGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool wasConfigured;
            TunnelConfig? previousConfig;
            long previousRevision;
            lock (_stateGate)
            {
                wasConfigured = _isConfigured;
                previousConfig = _isConfigured ? _innerStore.Current : _bootstrapConfig;
                previousRevision = _isConfigured ? _innerStore.CurrentRevision : (_bootstrapConfig?.Revision ?? 0);
            }

            byte[]? previousActiveBytes = File.Exists(_innerStore.ConfigFilePath)
                ? await File.ReadAllBytesAsync(_innerStore.ConfigFilePath, cancellationToken).ConfigureAwait(false)
                : null;
            byte[]? previousLkgBytes = File.Exists(_innerStore.LkgFilePath)
                ? await File.ReadAllBytesAsync(_innerStore.LkgFilePath, cancellationToken).ConfigureAwait(false)
                : null;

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

                if (_onCommittedAsync is not null)
                {
                    try
                    {
                        await _onCommittedAsync(committedClient, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        ErrorCode activationError = ex is TransportException tex
                            ? tex.ErrorCode
                            : ErrorCode.BindFailed;

                        if (ex is OperationCanceledException && cancellationToken.IsCancellationRequested)
                        {
                            activationError = ErrorCode.Conflict;
                        }

                        if (activationError == ErrorCode.RollbackFailed)
                        {
                            return new ConfigCommitOutcome(
                                false,
                                previousConfig,
                                previousRevision,
                                ErrorCode.RollbackFailed,
                                $"Live client activation failed and rollback failed: {ex.Message}");
                        }

                        try
                        {
                            await RollbackStoreAsync(
                                wasConfigured,
                                previousConfig,
                                previousActiveBytes,
                                previousLkgBytes,
                                CancellationToken.None).ConfigureAwait(false);
                            await TryWriteRollbackAuditAsync(
                                actorSid,
                                previousRevision,
                                activationError,
                                ex.Message,
                                CancellationToken.None).ConfigureAwait(false);

                            return new ConfigCommitOutcome(
                                false,
                                previousConfig,
                                previousRevision,
                                activationError,
                                $"Live client activation failed and rolled back to revision {previousRevision}: {ex.Message}");
                        }
                        catch (Exception rollbackEx) when (rollbackEx is not OutOfMemoryException)
                        {
                            return new ConfigCommitOutcome(
                                false,
                                Current,
                                CurrentRevision,
                                ErrorCode.RollbackFailed,
                                $"Live client activation failed ({ex.Message}) and configuration rollback failed ({rollbackEx.Message}).");
                        }
                    }
                }

                ConfigCommitted?.Invoke(committedClient);
            }

            return outcome;
        }
        finally
        {
            _commitGate.Release();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _commitGate.Dispose();
        _innerStore.Dispose();
    }

    private AtomicFileConfigStore CreateInnerStore() =>
        new(
            _paths.DataRoot,
            _validator,
            clock: _clock,
            auditSink: _auditSink,
            expectedRole: TunnelRole.Client,
            validationContext: new ConfigValidationContext(
                GetSupportedCapabilities(_allowMarsQualified),
                RequireLocalTrustAccepted: false));

    private async Task RollbackStoreAsync(
        bool wasConfigured,
        TunnelConfig? previousConfig,
        byte[]? previousActiveBytes,
        byte[]? previousLkgBytes,
        CancellationToken cancellationToken)
    {
        if (wasConfigured)
        {
            if (previousActiveBytes is not null)
            {
                await WriteAtomicBytesAsync(_innerStore.ConfigFilePath, previousActiveBytes, cancellationToken).ConfigureAwait(false);
            }

            if (previousLkgBytes is not null)
            {
                await WriteAtomicBytesAsync(_innerStore.LkgFilePath, previousLkgBytes, cancellationToken).ConfigureAwait(false);
            }

            await _innerStore.LoadInitialAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        TryDeleteFile(_innerStore.ConfigFilePath);
        TryDeleteFile(_innerStore.LkgFilePath);
        TryDeleteFile(Path.Combine(_paths.DataRoot, AtomicFileConfigStore.JournalFileName));

        AtomicFileConfigStore oldStore = _innerStore;
        AtomicFileConfigStore freshStore = CreateInnerStore();
        lock (_stateGate)
        {
            _innerStore = freshStore;
            _bootstrapConfig = previousConfig as ClientConfig ?? CreateUnconfiguredBootstrapConfig(_paths.InstanceId, _bootstrapManagementPortOverride);
            _isConfigured = false;
        }

        oldStore.Dispose();
    }

    private async Task TryWriteRollbackAuditAsync(
        string actorSid,
        long restoredRevision,
        ErrorCode reasonCode,
        string detail,
        CancellationToken cancellationToken)
    {
        if (_auditSink is null)
        {
            return;
        }

        try
        {
            await _auditSink.WriteAsync(
                new AuditEvent(
                    Guid.NewGuid(),
                    Guid.NewGuid(),
                    _clock.UtcNow,
                    string.IsNullOrWhiteSpace(actorSid) ? "system" : actorSid,
                    AuditActions.ConfigRolledBack,
                    _innerStore.ConfigFilePath,
                    "rolled_back",
                    restoredRevision,
                    reasonCode,
                    detail),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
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
