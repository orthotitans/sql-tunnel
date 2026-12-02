namespace SqlTunnel.Transport.Protocol;

using SqlTunnel.Core.Errors;

public sealed class Stg1ProtocolException : Exception
{
    public ErrorCode ErrorCode { get; }

    public Stg1ProtocolException(ErrorCode errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public Stg1ProtocolException(ErrorCode errorCode, string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}
