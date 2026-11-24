namespace SqlTunnel.Transport.Tls;

using SqlTunnel.Core.Errors;

public sealed class TransportException : Exception
{
    public ErrorCode ErrorCode { get; }

    public TransportException(ErrorCode errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public TransportException(ErrorCode errorCode, string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}
