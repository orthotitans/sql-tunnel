namespace SqlTunnel.Management.Pipe;

using System.IO.Pipes;
using System.Text.Json;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Management.Auth;
using SqlTunnel.Management.Contracts;

public sealed class NamedPipeManagementClient
{
    private readonly bool _requireCurrentUserServer;
    private readonly TimeSpan _readDeadline;
    private readonly TimeSpan _mutationOrProbeDeadline;

    public NamedPipeManagementClient(
        TunnelRole role,
        string instanceId,
        bool requireCurrentUserServer = false,
        TimeSpan? readDeadline = null,
        TimeSpan? mutationOrProbeDeadline = null)
    {
        PipeName = NamedPipeFraming.ValidateAndBuildPipeName(role, instanceId);
        _requireCurrentUserServer = requireCurrentUserServer;
        _readDeadline = readDeadline ?? TimeSpan.FromSeconds(NamedPipeConstants.ReadCommandDeadlineSeconds);
        _mutationOrProbeDeadline = mutationOrProbeDeadline ??
            TimeSpan.FromSeconds(NamedPipeConstants.MutationOrProbeDeadlineSeconds);

        if (_readDeadline <= TimeSpan.Zero || _mutationOrProbeDeadline <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(readDeadline), "Deadlines must be positive.");
        }
    }

    public string PipeName { get; }

    public async Task<NamedPipeResponseDto> SendAsync(
        NamedPipeRequestDto request,
        TimeSpan? timeoutOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Version != NamedPipeConstants.ProtocolVersion)
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                request.Version,
                $"Only protocol version {NamedPipeConstants.ProtocolVersion} is supported.");
        }

        if (string.IsNullOrWhiteSpace(request.Operation))
        {
            throw new ArgumentException("Operation must be specified.", nameof(request));
        }

        byte[] requestBytes = NamedPipeFraming.SerializeRequest(request);
        if (requestBytes.Length < NamedPipeConstants.MinRequestBytes ||
            requestBytes.Length > NamedPipeConstants.MaxRequestBytes)
        {
            throw new InvalidDataException(
                $"Serialized request length {requestBytes.Length} exceeds pipe limit of {NamedPipeConstants.MaxRequestBytes} bytes.");
        }

        TimeSpan deadline = timeoutOverride ?? ResolveDeadline(request.Operation);
        using CancellationTokenSource deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadlineCts.CancelAfter(deadline);

        PipeOptions pipeOptions = PipeOptions.Asynchronous;
        if (_requireCurrentUserServer)
        {
            pipeOptions |= PipeOptions.CurrentUserOnly;
        }

        await using NamedPipeClientStream client = new(
            ".",
            PipeName,
            PipeDirection.InOut,
            pipeOptions);

        await client.ConnectAsync(deadlineCts.Token);

        await NamedPipeFraming.WriteFrameAsync(
            client,
            requestBytes,
            NamedPipeConstants.MaxRequestBytes,
            deadlineCts.Token);

        PipeFrameReadResult frame = await NamedPipeFraming.ReadFrameAsync(
            client,
            NamedPipeConstants.MinRequestBytes,
            NamedPipeConstants.MaxResponseBytes,
            deadlineCts.Token);

        if (!frame.IsSuccess || frame.Payload is null)
        {
            throw new IOException(frame.ErrorMessage ?? "Named pipe server closed without a valid response.");
        }

        NamedPipeResponseDto? response = NamedPipeFraming.DeserializeResponse(frame.Payload);
        return response ?? throw new JsonException("Named pipe response payload deserialized to null.");
    }

    private TimeSpan ResolveDeadline(string operation) =>
        OperationAuthorizationCatalog.TryGetPolicy(operation, out OperationPolicy? policy) &&
        policy is not null &&
        policy.IsMutationOrProbe
            ? _mutationOrProbeDeadline
            : _readDeadline;
}
