namespace SqlTunnel.Management.Pipe;

using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Errors;
using SqlTunnel.Management.Contracts;

/// <summary>
/// Wraps <see cref="IManagementCommandDispatcher"/> for named-pipe callers by encoding
/// bounded ZIP export payloads (<c>&lt;= 1 MiB</c>) into JSON base64 envelopes.
/// </summary>
public sealed class PipeBinaryExportDispatcher(IManagementCommandDispatcher inner) : IManagementCommandDispatcher
{
    private const int SafePipeBinaryEnvelopeOverheadBytes = 1024;

    public async Task<ManagementCommandResponse> DispatchAsync(
        ManagementCommandRequest request,
        AuthIdentity caller,
        CancellationToken cancellationToken)
    {
        ManagementCommandResponse response = await inner.DispatchAsync(request, caller, cancellationToken).ConfigureAwait(false);

        if ((string.Equals(request.Operation, OperationIds.ExportSupport, StringComparison.Ordinal) ||
             string.Equals(request.Operation, OperationIds.ExportAudit, StringComparison.Ordinal)) &&
            response.Status == 200 &&
            response.Body is null &&
            response.BinaryPayload is { Length: > 0 } payload)
        {
            long estimatedBase64Bytes = ((long)payload.Length + 2) / 3 * 4;
            if (estimatedBase64Bytes + SafePipeBinaryEnvelopeOverheadBytes > NamedPipeConstants.MaxResponseBytes)
            {
                TunnelProblem problem = ErrorCatalog.ToProblem(
                    ErrorCode.InternalError,
                    response.CorrelationId,
                    "Export archive exceeds 1 MiB named-pipe response limit; use the local HTTP management export endpoint.");
                return new ManagementCommandResponse(problem.Status, problem, null, response.CorrelationId, null, "application/problem+json");
            }

            var wrapper = new
            {
                contentType = response.ContentType ?? "application/zip",
                archiveBase64 = Convert.ToBase64String(payload),
                byteLength = payload.Length
            };

            return new ManagementCommandResponse(
                response.Status,
                wrapper,
                response.Etag,
                response.CorrelationId,
                null,
                "application/json; charset=utf-8");
        }

        return response;
    }
}
