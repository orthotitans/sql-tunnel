namespace SqlTunnel.Management.Pipe;

using System.Buffers.Binary;
using System.Text.Json;
using System.Text.RegularExpressions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Management.Contracts;

public readonly record struct PipeFrameReadResult(
    bool IsSuccess,
    bool IsEndOfStream,
    byte[]? Payload,
    string? ErrorMessage)
{
    public static PipeFrameReadResult EndOfStream { get; } = new(false, true, null, null);

    public static PipeFrameReadResult Success(byte[] payload) => new(true, false, payload, null);

    public static PipeFrameReadResult Invalid(string message) => new(false, false, null, message);
}

public static partial class NamedPipeFraming
{
    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex InstanceIdRegex();

    public static string ValidateAndBuildPipeName(TunnelRole role, string instanceId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceId);
        if (!InstanceIdRegex().IsMatch(instanceId))
        {
            throw new ArgumentException(
                "InstanceId must match ^[a-z0-9][a-z0-9_-]{0,63}$ (lowercase alphanumeric, '-' or '_').",
                nameof(instanceId));
        }

        return NamedPipeConstants.GetPipeName(role, instanceId);
    }

    public static async Task<PipeFrameReadResult> ReadFrameAsync(
        Stream stream,
        int minBytes,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        byte[] lengthBuffer = new byte[sizeof(uint)];
        int headerRead = await stream.ReadAtLeastAsync(
            lengthBuffer,
            lengthBuffer.Length,
            throwOnEndOfStream: false,
            cancellationToken);

        if (headerRead == 0)
        {
            return PipeFrameReadResult.EndOfStream;
        }

        if (headerRead < sizeof(uint))
        {
            return PipeFrameReadResult.Invalid("Truncated frame length prefix.");
        }

        uint payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(lengthBuffer);
        if (payloadLength < (uint)minBytes || payloadLength > (uint)maxBytes)
        {
            return PipeFrameReadResult.Invalid(
                $"Frame length {payloadLength} is outside allowed bounds [{minBytes}, {maxBytes}].");
        }

        byte[] payload = new byte[(int)payloadLength];
        int payloadRead = await stream.ReadAtLeastAsync(
            payload,
            payload.Length,
            throwOnEndOfStream: false,
            cancellationToken);

        if (payloadRead < payload.Length)
        {
            return PipeFrameReadResult.Invalid("Truncated frame payload.");
        }

        return PipeFrameReadResult.Success(payload);
    }

    public static async Task WriteFrameAsync(
        Stream stream,
        ReadOnlyMemory<byte> payload,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (payload.Length < 1 || payload.Length > maxBytes)
        {
            throw new InvalidDataException(
                $"Outgoing frame length {payload.Length} is outside allowed bounds [1, {maxBytes}].");
        }

        byte[] lengthBuffer = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(lengthBuffer, (uint)payload.Length);

        await stream.WriteAsync(lengthBuffer, cancellationToken);
        await stream.WriteAsync(payload, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static byte[] SerializeRequest(NamedPipeRequestDto request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return JsonSerializer.SerializeToUtf8Bytes(request, ManagementJsonOptions.Default);
    }

    public static NamedPipeRequestDto? DeserializeRequest(ReadOnlySpan<byte> payload) =>
        JsonSerializer.Deserialize<NamedPipeRequestDto>(payload, ManagementJsonOptions.Default);

    public static byte[] SerializeResponse(NamedPipeResponseDto response)
    {
        ArgumentNullException.ThrowIfNull(response);
        return JsonSerializer.SerializeToUtf8Bytes(response, ManagementJsonOptions.Default);
    }

    public static NamedPipeResponseDto? DeserializeResponse(ReadOnlySpan<byte> payload) =>
        JsonSerializer.Deserialize<NamedPipeResponseDto>(payload, ManagementJsonOptions.Default);
}
