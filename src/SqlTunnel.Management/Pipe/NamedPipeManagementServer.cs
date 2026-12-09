namespace SqlTunnel.Management.Pipe;

using System.IO.Pipes;
using System.Text.Json;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;
using SqlTunnel.Management.Hosting;

public sealed record NamedPipeServerOptions
{
    public TunnelRole Role { get; init; } = TunnelRole.Gateway;

    public required string InstanceId { get; init; }

    public string AdminGroup { get; init; } = @"BUILTIN\Administrators";

    public string OperatorGroup { get; init; } = @"BUILTIN\Administrators";

    public bool PortableMode { get; init; }

    public string? PortableOwnerSid { get; init; }

    public int MaxConcurrentInstances { get; init; } = 4;

    public TimeSpan ReadDeadline { get; init; } = TimeSpan.FromSeconds(NamedPipeConstants.ReadCommandDeadlineSeconds);

    public TimeSpan MutationOrProbeDeadline { get; init; } =
        TimeSpan.FromSeconds(NamedPipeConstants.MutationOrProbeDeadlineSeconds);

    public static NamedPipeServerOptions FromConfig(
        TunnelConfig config,
        bool portableMode = false,
        string? portableOwnerSid = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new NamedPipeServerOptions
        {
            Role = config.Role,
            InstanceId = config.InstanceId,
            AdminGroup = config.Management.AdminGroup,
            OperatorGroup = config.Management.OperatorGroup,
            PortableMode = portableMode,
            PortableOwnerSid = portableOwnerSid
        };
    }
}

public sealed class NamedPipeManagementServer : IAsyncDisposable
{
    private readonly NamedPipeServerOptions _options;
    private readonly IWindowsRoleResolver _roleResolver;
    private readonly IManagementCommandDispatcher _dispatcher;
    private readonly List<Task> _workerTasks = [];
    private readonly List<NamedPipeServerStream> _pipes = [];
    private readonly Lock _lifecycleLock = new();
    private CancellationTokenSource? _shutdownCts;
    private bool _started;
    private bool _disposed;

    public NamedPipeManagementServer(
        NamedPipeServerOptions options,
        IWindowsRoleResolver roleResolver,
        IManagementCommandDispatcher dispatcher)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(roleResolver);
        ArgumentNullException.ThrowIfNull(dispatcher);

        if (options.MaxConcurrentInstances is < 1 or > 32)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "MaxConcurrentInstances must be between 1 and 32.");
        }

        if (options.ReadDeadline <= TimeSpan.Zero || options.MutationOrProbeDeadline <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Command deadlines must be positive.");
        }

        _options = options;
        _roleResolver = roleResolver;
        _dispatcher = dispatcher;
        PipeName = NamedPipeFraming.ValidateAndBuildPipeName(options.Role, options.InstanceId);
    }

    public string PipeName { get; }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_lifecycleLock)
        {
            if (_started)
            {
                return Task.CompletedTask;
            }

            _shutdownCts = new CancellationTokenSource();
            try
            {
                for (int i = 0; i < _options.MaxConcurrentInstances; i++)
                {
                    NamedPipeServerStream pipe = WindowsNamedPipeFactory.CreateServerPipe(
                        PipeName,
                        isFirstInstance: i == 0,
                        _options.MaxConcurrentInstances,
                        _options.AdminGroup,
                        _options.OperatorGroup,
                        _options.PortableMode,
                        _options.PortableOwnerSid,
                        WindowsSidRoleResolver.SystemWindowsPrincipalEvaluator.Instance);

                    _pipes.Add(pipe);
                    CancellationToken shutdownToken = _shutdownCts.Token;
                    _workerTasks.Add(Task.Run(() => AcceptLoopAsync(pipe, shutdownToken), CancellationToken.None));
                }

                _started = true;
            }
            catch
            {
                CleanupStartupFailure();
                throw;
            }
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource? cts;
        Task[] tasksToAwait;

        lock (_lifecycleLock)
        {
            if (!_started)
            {
                return;
            }

            _started = false;
            cts = _shutdownCts;
            _shutdownCts = null;
            tasksToAwait = [.. _workerTasks];
            _workerTasks.Clear();
        }

        try
        {
            if (cts is not null)
            {
                await cts.CancelAsync();
            }

            if (tasksToAwait.Length > 0)
            {
                await Task.WhenAll(tasksToAwait).WaitAsync(cancellationToken);
            }
        }
        finally
        {
            cts?.Dispose();
            DisposePipes();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await StopAsync(CancellationToken.None);
    }

    private void CleanupStartupFailure()
    {
        _shutdownCts?.Cancel();
        _shutdownCts?.Dispose();
        _shutdownCts = null;
        _workerTasks.Clear();
        DisposePipes();
    }

    private void DisposePipes()
    {
        NamedPipeServerStream[] pipesToDispose;
        lock (_lifecycleLock)
        {
            if (_pipes.Count == 0)
            {
                return;
            }

            pipesToDispose = [.. _pipes];
            _pipes.Clear();
        }

        foreach (NamedPipeServerStream pipe in pipesToDispose)
        {
            pipe.Dispose();
        }
    }

    private async Task AcceptLoopAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            try
            {
                await HandleSingleConnectionAsync(pipe, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (IOException)
            {
                // Client disconnected abruptly; reset instance for next client.
            }
            finally
            {
                try
                {
                    pipe.Disconnect();
                }
                catch (InvalidOperationException)
                {
                    // Already disconnected.
                }
                catch (IOException)
                {
                    // Pipe handle already closed.
                }
            }
        }
    }

    private async Task HandleSingleConnectionAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        Guid correlationId = Guid.NewGuid();

        try
        {
            if (!WindowsNamedPipeFactory.IsLocalClient(pipe))
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(ErrorCode.AccessDenied, correlationId, "Remote named pipe clients are rejected."),
                    stoppingToken);
                return;
            }

            PipeFrameReadResult frameResult;
            using (CancellationTokenSource readCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                readCts.CancelAfter(_options.ReadDeadline);
                try
                {
                    frameResult = await NamedPipeFraming.ReadFrameAsync(
                        pipe,
                        NamedPipeConstants.MinRequestBytes,
                        NamedPipeConstants.MaxRequestBytes,
                        readCts.Token);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    await TryWriteProblemAsync(
                        pipe,
                        correlationId,
                        ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Named pipe read timed out."),
                        stoppingToken);
                    return;
                }
            }

            if (frameResult.IsEndOfStream)
            {
                return;
            }

            if (!frameResult.IsSuccess || frameResult.Payload is null)
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.InvalidRequest,
                        correlationId,
                        frameResult.ErrorMessage ?? "Invalid named pipe request framing."),
                    stoppingToken);
                return;
            }

            NamedPipeRequestDto? request;
            try
            {
                request = NamedPipeFraming.DeserializeRequest(frameResult.Payload);
            }
            catch (JsonException)
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(ErrorCode.InvalidRequest, correlationId, "Malformed JSON request envelope."),
                    stoppingToken);
                return;
            }

            if (request is null ||
                request.Version != NamedPipeConstants.ProtocolVersion ||
                !OperationAuthorizationCatalog.TryGetPolicy(request.Operation, out OperationPolicy? policy) ||
                policy is null)
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.InvalidRequest,
                        correlationId,
                        "Unsupported protocol version or unknown management operation."),
                    stoppingToken);
                return;
            }

            // Impersonate caller synchronously only to resolve Windows SID identity and immediately revert.
            RoleResolutionResult roleResolution = RoleResolutionResult.Denied;
            if (OperatingSystem.IsWindows())
            {
                pipe.RunAsClient(() =>
                {
                    roleResolution = _roleResolver.ResolveCurrentWindowsIdentity();
                });
            }

            if (!roleResolution.IsAuthorized || roleResolution.Identity is null)
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.AccessDenied,
                        correlationId,
                        "Caller Windows identity is not authorized for management access."),
                    stoppingToken);
                return;
            }

            if (!OperationAuthorizationCatalog.IsAuthorizedForRole(roleResolution.Identity.Role, policy.RequiredRole))
            {
                await TryWriteProblemAsync(
                    pipe,
                    correlationId,
                    ErrorCatalog.ToProblem(
                        ErrorCode.AccessDenied,
                        correlationId,
                        "Administrator privileges are required for this operation."),
                    stoppingToken);
                return;
            }

            TimeSpan deadline = policy.IsMutationOrProbe
                ? _options.MutationOrProbeDeadline
                : _options.ReadDeadline;

            ManagementCommandRequest commandRequest = new(
                request.Version,
                request.Operation,
                request.Parameters,
                request.Body,
                request.ExpectedRevision,
                request.ConfirmProduction);

            NamedPipeResponseDto pipeResponse;
            using (CancellationTokenSource commandCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                commandCts.CancelAfter(deadline);
                try
                {
                    ManagementCommandResponse commandResponse;
                    using (ManagementCorrelationContext.Push(correlationId))
                    {
                        commandResponse = await _dispatcher.DispatchAsync(
                            commandRequest,
                            roleResolution.Identity,
                            commandCts.Token);
                    }

                    JsonElement? bodyElement = ConvertBodyToJsonElement(commandResponse.Body);
                    pipeResponse = new NamedPipeResponseDto(
                        commandResponse.Status,
                        bodyElement,
                        commandResponse.Etag,
                        commandResponse.CorrelationId);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    pipeResponse = CreateProblemResponse(
                        correlationId,
                        ErrorCatalog.ToProblem(ErrorCode.InternalError, correlationId, "Management command deadline exceeded."));
                }
                catch (Exception)
                {
                    pipeResponse = CreateProblemResponse(
                        correlationId,
                        ErrorCatalog.ToProblem(ErrorCode.InternalError, correlationId));
                }
            }

            await WriteBoundedResponseAndDrainAsync(pipe, pipeResponse, correlationId, stoppingToken);
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            // Per-connection read/write timeout must never terminate the pipe worker loop.
        }
    }

    private async Task WriteBoundedResponseAndDrainAsync(
        NamedPipeServerStream pipe,
        NamedPipeResponseDto response,
        Guid correlationId,
        CancellationToken stoppingToken)
    {
        byte[] responseBytes = NamedPipeFraming.SerializeResponse(response);
        if (responseBytes.Length > NamedPipeConstants.MaxResponseBytes)
        {
            NamedPipeResponseDto overflowProblem = CreateProblemResponse(
                correlationId,
                ErrorCatalog.ToProblem(
                    ErrorCode.InternalError,
                    correlationId,
                    "Response payload exceeded maximum pipe response size."));
            responseBytes = NamedPipeFraming.SerializeResponse(overflowProblem);
        }

        using (CancellationTokenSource writeCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
        {
            writeCts.CancelAfter(_options.ReadDeadline);
            try
            {
                await NamedPipeFraming.WriteFrameAsync(
                    pipe,
                    responseBytes,
                    NamedPipeConstants.MaxResponseBytes,
                    writeCts.Token);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                return;
            }
        }

        // Wait briefly for the client to finish reading and close its handle before Disconnect().
        byte[] eofBuffer = new byte[1];
        try
        {
            using CancellationTokenSource drainCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            drainCts.CancelAfter(TimeSpan.FromSeconds(2));
            _ = await pipe.ReadAsync(eofBuffer, drainCts.Token);
        }
        catch (OperationCanceledException)
        {
            // Proceed to disconnect if client does not close immediately.
        }
        catch (IOException)
        {
            // Client disconnected after reading.
        }
    }

    private Task TryWriteProblemAsync(
        NamedPipeServerStream pipe,
        Guid correlationId,
        TunnelProblem problem,
        CancellationToken stoppingToken)
    {
        NamedPipeResponseDto response = CreateProblemResponse(correlationId, problem);
        return WriteBoundedResponseAndDrainAsync(pipe, response, correlationId, stoppingToken);
    }

    private static NamedPipeResponseDto CreateProblemResponse(Guid correlationId, TunnelProblem problem)
    {
        JsonElement body = JsonSerializer.SerializeToElement(problem, ManagementJsonOptions.Default);
        return new NamedPipeResponseDto(problem.Status, body, null, correlationId);
    }

    private static JsonElement? ConvertBodyToJsonElement(object? body) =>
        body switch
        {
            null => null,
            JsonElement element => element,
            _ => JsonSerializer.SerializeToElement(body, ManagementJsonOptions.Default)
        };
}
