namespace SqlTunnel.Core.Observability;

using SqlTunnel.Core.Errors;

/// <summary>
/// Represents an invalid or unauthorized observability query or export request.
/// </summary>
public sealed class ObservabilityRequestException : Exception
{
    public ObservabilityRequestException()
        : this(ErrorCode.InvalidRequest, "Invalid observability request.")
    {
    }

    public ObservabilityRequestException(string message)
        : this(ErrorCode.InvalidRequest, message)
    {
    }

    public ObservabilityRequestException(string message, Exception innerException)
        : this(ErrorCode.InvalidRequest, message, innerException)
    {
    }

    public ObservabilityRequestException(
        ErrorCode errorCode,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public ErrorCode ErrorCode { get; }
}
