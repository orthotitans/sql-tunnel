namespace SqlTunnel.Gateway.Hosting;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Audit;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Persistence;
using SqlTunnel.Transport.Tls;

public sealed class GatewayConfigStoreCoordinator : IConfigStore, IDisposable
{
    private readonly AtomicFileConfigStore _inner;
    private readonly IAuditSink? _auditSink;
    private readonly IClock _clock;
    private readonly SemaphoreSlim _commitGate = new(1, 1);
    private Func<GatewayConfig, CancellationToken, Task>? _onCommittedAsync;
    private bool _disposed;

    public GatewayConfigStoreCoordinator(
        AtomicFileConfigStore inner,
        IAuditSink? auditSink = null,
        IClock? clock = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _auditSink = auditSink;
        _clock = clock ?? SystemClock.Instance;
    }

    public string ConfigFilePath => _inner.ConfigFilePath;

    public string DataRootPath => _inner.DataRootPath;

    public TunnelConfig? Current => _inner.Current;

    public long CurrentRevision => _inner.CurrentRevision;

    public void AttachCommitHandler(Func<GatewayConfig, CancellationToken, Task> onCommittedAsync)
    {
        ArgumentNullException.ThrowIfNull(onCommittedAsync);
        _onCommittedAsync = onCommittedAsync;
    }

    public Task<TunnelConfig> LoadInitialAsync(CancellationToken cancellationToken) =>
        _inner.LoadInitialAsync(cancellationToken);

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
            TunnelConfig? previousConfig = _inner.Current;
            long previousRevision = _inner.CurrentRevision;
            byte[]? previousActiveBytes = File.Exists(_inner.ConfigFilePath)
                ? await File.ReadAllBytesAsync(_inner.ConfigFilePath, cancellationToken).ConfigureAwait(false)
                : null;
            byte[]? previousLkgBytes = File.Exists(_inner.LkgFilePath)
                ? await File.ReadAllBytesAsync(_inner.LkgFilePath, cancellationToken).ConfigureAwait(false)
                : null;

            ConfigCommitOutcome outcome = await _inner.CommitAsync(
                candidate,
                expectedRevision,
                actorSid,
                confirmProduction,
                cancellationToken).ConfigureAwait(false);

            if (outcome.Succeeded && outcome.CommittedConfig is GatewayConfig committedGw && _onCommittedAsync is not null)
            {
                try
                {
                    await _onCommittedAsync(committedGw, cancellationToken).ConfigureAwait(false);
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

                    bool listenerRollbackFailed = activationError == ErrorCode.RollbackFailed;

                    try
                    {
                        await RestoreConfigFilesAsync(previousActiveBytes, previousLkgBytes, CancellationToken.None).ConfigureAwait(false);
                        await _inner.LoadInitialAsync(CancellationToken.None).ConfigureAwait(false);
                        await TryWriteRollbackAuditAsync(actorSid, previousRevision, activationError, ex.Message, CancellationToken.None).ConfigureAwait(false);

                        if (listenerRollbackFailed)
                        {
                            return new ConfigCommitOutcome(
                                false,
                                previousConfig,
                                previousRevision,
                                ErrorCode.RollbackFailed,
                                $"Live gateway activation failed and restoring previous listener failed ({ex.Message}); configuration rolled back to revision {previousRevision}.");
                        }

                        return new ConfigCommitOutcome(
                            false,
                            previousConfig,
                            previousRevision,
                            activationError,
                            $"Live gateway activation failed and rolled back to revision {previousRevision}: {ex.Message}");
                    }
                    catch (Exception rollbackEx) when (rollbackEx is not OutOfMemoryException)
                    {
                        return new ConfigCommitOutcome(
                            false,
                            _inner.Current,
                            _inner.CurrentRevision,
                            ErrorCode.RollbackFailed,
                            $"Live gateway activation failed ({ex.Message}) and configuration rollback failed ({rollbackEx.Message}).");
                    }
                }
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
    }

    private async Task RestoreConfigFilesAsync(byte[]? previousActiveBytes, byte[]? previousLkgBytes, CancellationToken cancellationToken)
    {
        if (previousActiveBytes is not null)
        {
            await WriteAtomicBytesAsync(_inner.ConfigFilePath, previousActiveBytes, cancellationToken).ConfigureAwait(false);
        }

        if (previousLkgBytes is not null)
        {
            await WriteAtomicBytesAsync(_inner.LkgFilePath, previousLkgBytes, cancellationToken).ConfigureAwait(false);
        }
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
                    _inner.ConfigFilePath,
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
}
