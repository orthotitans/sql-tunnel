namespace SqlTunnel.Core.Persistence;

using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;

public sealed class AtomicFileConfigStore : IConfigStore, IDisposable
{
    public const string ActiveConfigFileName = "config.json";
    public const string LkgConfigFileName = "config.lkg.json";
    public const string JournalFileName = "intent-journal.json";
    private const long MaxSafeRevision = 9_007_199_254_740_991L;

    private readonly IConfigValidator _validator;
    private readonly IIntentJournal _intentJournal;
    private readonly bool _ownsJournal;
    private readonly IClock _clock;
    private readonly IAuditSink? _auditSink;
    private readonly TunnelRole? _expectedRole;
    private readonly ConfigValidationContext? _validationContext;
    private readonly IPersistenceFaultInjector? _faultInjector;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private sealed record LoadedConfigState(
        TunnelConfig Config,
        long Revision,
        string Sha256,
        DateTimeOffset LoadedAtUtc,
        DateTimeOffset? LastCommittedAtUtc);

    private LoadedConfigState? _state;
    private int _disposed;
    private int _gateRefCount = 1;

    public AtomicFileConfigStore(
        string dataRootPath,
        IConfigValidator validator,
        IIntentJournal? intentJournal = null,
        IClock? clock = null,
        IAuditSink? auditSink = null,
        TunnelRole? expectedRole = null,
        ConfigValidationContext? validationContext = null,
        IPersistenceFaultInjector? faultInjector = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);
        ArgumentNullException.ThrowIfNull(validator);

        DataRootPath = Path.GetFullPath(dataRootPath);
        ConfigFilePath = Path.Combine(DataRootPath, ActiveConfigFileName);
        LkgFilePath = Path.Combine(DataRootPath, LkgConfigFileName);

        _validator = validator;
        _clock = clock ?? SystemClock.Instance;
        _auditSink = auditSink;
        _expectedRole = expectedRole;
        _validationContext = validationContext;
        _faultInjector = faultInjector;

        if (intentJournal is null)
        {
            _intentJournal = new FileIntentJournal(Path.Combine(DataRootPath, JournalFileName), _clock);
            _ownsJournal = true;
        }
        else
        {
            _intentJournal = intentJournal;
            _ownsJournal = false;
        }
    }

    public string ConfigFilePath { get; }

    public string LkgFilePath { get; }

    public string DataRootPath { get; }

    public TunnelConfig? Current => Volatile.Read(ref _state)?.Config;

    public long CurrentRevision => Volatile.Read(ref _state)?.Revision ?? 0;

    public async Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        AcquireGateRef();
        bool gateAcquired = false;

        try
        {
            await _gate.WaitAsync(cancellationToken);
            gateAcquired = true;
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            Directory.CreateDirectory(DataRootPath);
            PersistenceFileHelper.CleanupTempFiles(DataRootPath, ActiveConfigFileName);
            PersistenceFileHelper.CleanupTempFiles(DataRootPath, LkgConfigFileName);

            if (_intentJournal is FileIntentJournal fileJournal)
            {
                await fileJournal.RecoverAsync(
                    ConfigFilePath,
                    LkgFilePath,
                    cancellationToken,
                    bytes => TryValidateBytes(bytes.Span, out _));
            }
            else
            {
                await RecoverWithGenericJournalAsync(cancellationToken);
            }

            (bool activeValid, TunnelConfig? activeConfig, byte[]? activeBytes) =
                await TryLoadAndValidateAsync(ConfigFilePath, cancellationToken);
            if (activeValid)
            {
                await EnsureLkgMatchesAsync(activeBytes!, cancellationToken);
                SetLoadedState(activeConfig!, activeBytes!);
                return activeConfig!;
            }

            (bool lkgValid, TunnelConfig? lkgConfig, byte[]? lkgBytes) =
                await TryLoadAndValidateAsync(LkgFilePath, cancellationToken);
            if (lkgValid)
            {
                await PersistenceFileHelper.WriteAtomicAsync(ConfigFilePath, lkgBytes!, cancellationToken);
                SetLoadedState(lkgConfig!, lkgBytes!);
                await TryWriteAuditAsync(
                    Guid.NewGuid(),
                    "SYSTEM",
                    "config.recover_lkg",
                    lkgConfig!.Revision,
                    outcome: "recovered",
                    errorCode: null,
                    detail: "Restored corrupt or missing active configuration from last-known-good snapshot.",
                    cancellationToken);
                return lkgConfig;
            }

            if (!File.Exists(ConfigFilePath) && !File.Exists(LkgFilePath))
            {
                throw new FileNotFoundException(
                    $"Neither active configuration '{ConfigFilePath}' nor last-known-good '{LkgFilePath}' exists.",
                    ConfigFilePath);
            }

            throw new InvalidDataException(
                $"Active configuration '{ConfigFilePath}' and last-known-good '{LkgFilePath}' are invalid or corrupt.");
        }
        finally
        {
            if (gateAcquired)
            {
                _gate.Release();
            }

            ReleaseGateRef();
        }
    }

    public async Task<ConfigCommitOutcome> CommitAsync(
        TunnelConfig candidate,
        long expectedRevision,
        string actorSid,
        bool confirmProduction,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);
        cancellationToken.ThrowIfCancellationRequested();

        AcquireGateRef();
        bool gateAcquired = false;

        try
        {
            await _gate.WaitAsync(cancellationToken);
            gateAcquired = true;
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            LoadedConfigState? currentState = Volatile.Read(ref _state);
            TunnelConfig? currentConfig = currentState?.Config;
            long currentRevision = currentState?.Revision ?? 0;

            if (currentConfig is null && (File.Exists(ConfigFilePath) || File.Exists(LkgFilePath)))
            {
                throw new InvalidOperationException(
                    "Configuration store must be loaded via LoadInitialAsync before committing changes.");
            }

            if (expectedRevision != currentRevision)
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    ErrorCode.Conflict,
                    $"Expected revision {expectedRevision} does not match current revision {currentRevision}.");
            }

            if (currentRevision >= MaxSafeRevision)
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    ErrorCode.Conflict,
                    "Configuration revision has reached the maximum safe integer limit.");
            }

            if (_auditSink is { IsHealthy: false })
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    ErrorCode.AuditUnavailable,
                    "Audit storage is unavailable; configuration mutations are blocked.");
            }

            TunnelRole targetRole = _expectedRole ?? currentConfig?.Role ?? candidate.Role;
            if (candidate.Role != targetRole)
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    ErrorCode.InvalidConfig,
                    $"Configuration role '{candidate.Role}' does not match store role '{targetRole}'.",
                    [new FieldValidationError("role", $"Expected role '{targetRole}'.")]);
            }

            long nextRevision = currentRevision + 1;
            TunnelConfig updatedCandidate = candidate with { Revision = nextRevision };

            ConfigValidationResult validation = _validator.Validate(updatedCandidate, targetRole, _validationContext);
            if (!validation.IsValid)
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    validation.ErrorCode ?? ErrorCode.InvalidConfig,
                    "Configuration validation failed; active configuration was not modified.",
                    validation.FieldErrors);
            }

            if (!confirmProduction && RequiresProductionConfirmation(currentConfig, updatedCandidate))
            {
                return new ConfigCommitOutcome(
                    false,
                    currentConfig,
                    currentRevision,
                    ErrorCode.PreconditionRequired,
                    "Explicit production confirmation is required to modify protected routes.");
            }

            Directory.CreateDirectory(DataRootPath);

            byte[] candidateBytes = JsonSerializer.SerializeToUtf8Bytes<TunnelConfig>(
                updatedCandidate,
                TunnelJsonOptions.Indented);
            string candidateSha256 = PersistenceFileHelper.ComputeSha256Hex(candidateBytes);

            Guid intentId = Guid.NewGuid();
            Guid correlationId = Guid.NewGuid();
            DateTimeOffset now = _clock.UtcNow;

            string tempPath = Path.Combine(
                DataRootPath,
                $".{ActiveConfigFileName}.{Guid.NewGuid():N}.tmp");

            try
            {
                await WriteTempFileFlushedAsync(tempPath, candidateBytes, cancellationToken);
                _faultInjector?.OnStage(PersistenceFaultPoint.AfterTempWrite);

                var intentRecord = new ConfigIntentRecord(
                    intentId,
                    correlationId,
                    currentRevision,
                    nextRevision,
                    actorSid,
                    now,
                    ConfigIntentPhase.PendingCandidate,
                    candidateSha256);

                await _intentJournal.WriteIntentAsync(intentRecord, cancellationToken);
                _faultInjector?.OnStage(PersistenceFaultPoint.AfterJournalWrite);

                cancellationToken.ThrowIfCancellationRequested();
                File.Move(tempPath, ConfigFilePath, overwrite: true);
                _faultInjector?.OnStage(PersistenceFaultPoint.AfterActiveSwap);
            }
            catch
            {
                PersistenceFileHelper.TryDeleteFile(tempPath);
                throw;
            }

            await PersistenceFileHelper.WriteAtomicAsync(LkgFilePath, candidateBytes, cancellationToken);
            _faultInjector?.OnStage(PersistenceFaultPoint.AfterLkgUpdate);

            _faultInjector?.OnStage(PersistenceFaultPoint.BeforeJournalCommit);
            await _intentJournal.MarkCommittedAsync(intentId, nextRevision, cancellationToken);
            await _intentJournal.MarkCompletedAsync(intentId, cancellationToken);

            Volatile.Write(
                ref _state,
                new LoadedConfigState(
                    updatedCandidate,
                    nextRevision,
                    candidateSha256,
                    currentState?.LoadedAtUtc ?? now,
                    now));

            if (_auditSink is not null)
            {
                try
                {
                    await _auditSink.WriteAsync(
                        new AuditEvent(
                            Guid.NewGuid(),
                            correlationId,
                            now,
                            actorSid,
                            "config.commit",
                            ConfigFilePath,
                            "committed",
                            nextRevision,
                            null,
                            $"Committed revision {nextRevision} (sha256={candidateSha256})."),
                        cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException)
                {
                    return new ConfigCommitOutcome(
                        false,
                        updatedCandidate,
                        nextRevision,
                        ErrorCode.AuditUnavailable,
                        "Configuration committed, but audit log write failed; refresh before retrying.");
                }
            }

            return new ConfigCommitOutcome(
                true,
                updatedCandidate,
                nextRevision,
                null,
                $"Committed configuration revision {nextRevision}.");
        }
        finally
        {
            if (gateAcquired)
            {
                _gate.Release();
            }

            ReleaseGateRef();
        }
    }

    public ConfigSummary? GetSummary()
    {
        LoadedConfigState? state = Volatile.Read(ref _state);
        if (state is null)
        {
            return null;
        }

        TunnelConfig config = state.Config;
        int routeCount;
        int enabledRouteCount;
        int identityCount;
        int profileCount;

        switch (config)
        {
            case GatewayConfig gateway:
                routeCount = gateway.Routes.Count;
                enabledRouteCount = gateway.Routes.Count(static r => r.Enabled);
                identityCount = gateway.Identities.Count;
                profileCount = 0;
                break;
            case ClientConfig client:
                routeCount = client.Mappings.Count;
                enabledRouteCount = client.Mappings.Count(static m => m.Enabled);
                identityCount = 0;
                profileCount = client.Profiles.Count;
                break;
            default:
                routeCount = 0;
                enabledRouteCount = 0;
                identityCount = 0;
                profileCount = 0;
                break;
        }

        return new ConfigSummary(
            state.Revision,
            config.Role,
            config.InstanceId,
            state.Sha256,
            state.LoadedAtUtc,
            state.LastCommittedAtUtc,
            routeCount,
            enabledRouteCount,
            identityCount,
            profileCount,
            config.Features);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        ReleaseGateRef();
    }

    private void AcquireGateRef()
    {
        while (true)
        {
            int current = Volatile.Read(ref _gateRefCount);
            ObjectDisposedException.ThrowIf(current <= 0 || Volatile.Read(ref _disposed) != 0, this);

            if (Interlocked.CompareExchange(ref _gateRefCount, current + 1, current) == current)
            {
                return;
            }
        }
    }

    private void ReleaseGateRef()
    {
        if (Interlocked.Decrement(ref _gateRefCount) == 0)
        {
            _gate.Dispose();
            if (_ownsJournal && _intentJournal is IDisposable disposableJournal)
            {
                disposableJournal.Dispose();
            }
        }
    }

    private static async Task WriteTempFileFlushedAsync(
        string tempPath,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            tempPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            FileOptions.Asynchronous | FileOptions.WriteThrough);
        await stream.WriteAsync(content, cancellationToken);
        await stream.FlushAsync(cancellationToken);
        stream.Flush(flushToDisk: true);
    }

    public static bool RequiresProductionConfirmation(TunnelConfig? previous, TunnelConfig candidate)
    {
        if (candidate is not GatewayConfig nextGw)
        {
            return false;
        }

        bool protectionEnabled = nextGw.Features.ProductionProtection ||
            (previous is GatewayConfig prevGw && prevGw.Features.ProductionProtection);
        if (!protectionEnabled)
        {
            return false;
        }

        if (previous is not GatewayConfig currentGw)
        {
            return nextGw.Routes.Any(static r => r.Protected);
        }

        var prevProtected = currentGw.Routes
            .Where(static r => r.Protected)
            .ToDictionary(static r => r.Id, StringComparer.OrdinalIgnoreCase);

        var nextProtected = nextGw.Routes
            .Where(static r => r.Protected)
            .ToDictionary(static r => r.Id, StringComparer.OrdinalIgnoreCase);

        if (prevProtected.Count != nextProtected.Count)
        {
            return true;
        }

        foreach ((string id, RouteConfig prevRoute) in prevProtected)
        {
            if (!nextProtected.TryGetValue(id, out RouteConfig? nextRoute) || !RoutesEqual(prevRoute, nextRoute))
            {
                return true;
            }
        }

        return false;
    }

    private static bool RoutesEqual(RouteConfig left, RouteConfig right) =>
        string.Equals(left.Id, right.Id, StringComparison.Ordinal) &&
        string.Equals(left.Label, right.Label, StringComparison.Ordinal) &&
        left.Environment == right.Environment &&
        string.Equals(left.Host, right.Host, StringComparison.Ordinal) &&
        left.Port == right.Port &&
        left.Enabled == right.Enabled &&
        left.Protected == right.Protected &&
        left.Quota == right.Quota &&
        left.AllowedCidrs.SequenceEqual(right.AllowedCidrs, StringComparer.Ordinal);

    private async Task RecoverWithGenericJournalAsync(CancellationToken cancellationToken)
    {
        ConfigIntentRecord? pending = await _intentJournal.GetPendingIntentAsync(cancellationToken);
        if (pending is null)
        {
            return;
        }

        if (File.Exists(ConfigFilePath))
        {
            byte[] activeBytes = await File.ReadAllBytesAsync(ConfigFilePath, cancellationToken);
            string activeSha = PersistenceFileHelper.ComputeSha256Hex(activeBytes);
            if (string.Equals(activeSha, pending.CandidateSha256, StringComparison.OrdinalIgnoreCase) &&
                TryValidateBytes(activeBytes, out _))
            {
                await EnsureLkgMatchesAsync(activeBytes, cancellationToken);
                await _intentJournal.MarkCommittedAsync(pending.IntentId, pending.TargetRevision, cancellationToken);
                await _intentJournal.MarkCompletedAsync(pending.IntentId, cancellationToken);
                return;
            }
        }

        (bool lkgValid, _, byte[]? lkgBytes) = await TryLoadAndValidateAsync(LkgFilePath, cancellationToken);
        if (lkgValid)
        {
            await PersistenceFileHelper.WriteAtomicAsync(ConfigFilePath, lkgBytes!, cancellationToken);
        }

        await _intentJournal.MarkCompensatedAsync(pending.IntentId, cancellationToken);
    }

    private async Task EnsureLkgMatchesAsync(byte[] activeBytes, CancellationToken cancellationToken)
    {
        string activeSha = PersistenceFileHelper.ComputeSha256Hex(activeBytes);
        if (File.Exists(LkgFilePath))
        {
            byte[] existingLkg = await File.ReadAllBytesAsync(LkgFilePath, cancellationToken);
            if (string.Equals(PersistenceFileHelper.ComputeSha256Hex(existingLkg), activeSha, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        await PersistenceFileHelper.WriteAtomicAsync(LkgFilePath, activeBytes, cancellationToken);
    }

    private async Task<(bool Success, TunnelConfig? Config, byte[]? Bytes)> TryLoadAndValidateAsync(
        string path,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return (false, null, null);
        }

        try
        {
            byte[] raw = await File.ReadAllBytesAsync(path, cancellationToken);
            if (!TryValidateBytes(raw, out TunnelConfig? config))
            {
                return (false, null, null);
            }

            return (true, config, raw);
        }
        catch (IOException)
        {
            return (false, null, null);
        }
    }

    private bool TryValidateBytes(ReadOnlySpan<byte> utf8Bytes, out TunnelConfig? parsed)
    {
        parsed = null;
        if (utf8Bytes.IsEmpty)
        {
            return false;
        }

        TunnelRole? detectedRole = _expectedRole;
        if (detectedRole is null && !TryDetectRole(utf8Bytes, out detectedRole))
        {
            return false;
        }

        try
        {
            ConfigValidationResult result = _validator.ValidateJson(
                utf8Bytes,
                detectedRole!.Value,
                out parsed,
                _validationContext);
            return result.IsValid && parsed is not null;
        }
        catch (JsonException)
        {
            parsed = null;
            return false;
        }
    }

    private static bool TryDetectRole(ReadOnlySpan<byte> utf8Bytes, out TunnelRole? role)
    {
        role = null;
        try
        {
            var reader = new Utf8JsonReader(utf8Bytes);
            using JsonDocument doc = JsonDocument.ParseValue(ref reader);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("role", out JsonElement roleEl) ||
                roleEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            role = roleEl.GetString() switch
            {
                "gateway" => TunnelRole.Gateway,
                "client" => TunnelRole.Client,
                _ => null
            };
            return role is not null;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private void SetLoadedState(TunnelConfig config, byte[] configBytes)
    {
        Volatile.Write(
            ref _state,
            new LoadedConfigState(
                config,
                config.Revision,
                PersistenceFileHelper.ComputeSha256Hex(configBytes),
                _clock.UtcNow,
                null));
    }

    private async Task TryWriteAuditAsync(
        Guid correlationId,
        string actorSid,
        string action,
        long? revision,
        string outcome,
        ErrorCode? errorCode,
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
                    correlationId,
                    _clock.UtcNow,
                    actorSid,
                    action,
                    ConfigFilePath,
                    outcome,
                    revision,
                    errorCode,
                    detail),
                cancellationToken);
        }
        catch (IOException)
        {
        }
        catch (InvalidOperationException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
