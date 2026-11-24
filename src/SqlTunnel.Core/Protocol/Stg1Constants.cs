namespace SqlTunnel.Core.Protocol;

using System.Text.RegularExpressions;
using SqlTunnel.Core.Errors;

public enum Stg1Status : byte
{
    Ok = 0,
    Denied = 1,
    TargetError = 2,
    CapacityOrCircuit = 3,
    ProtocolError = 4
}

public enum Stg1Reason : byte
{
    Ok = 0,
    Denied = 1,
    DnsFailed = 2,
    TargetRefused = 3,
    TargetTimeout = 4,
    TargetUnavailable = 5,
    Busy = 6,
    CircuitOpen = 7,
    Malformed = 8,
    UnsupportedVersion = 9,
    TargetPolicyFailed = 10
}

public static partial class Stg1Constants
{
    public static ReadOnlySpan<byte> MagicBytes => "STG1"u8;

    public const int MagicLength = 4;
    public const int RouteIdLengthFieldSize = 2;
    public const int MinRouteIdLength = 1;
    public const int MaxRouteIdLength = 64;
    public const int CorrelationIdLength = 16;
    public const int ResponseLength = 2;
    public const int MinRequestLength = MagicLength + RouteIdLengthFieldSize + MinRouteIdLength + CorrelationIdLength;
    public const int MaxRequestLength = MagicLength + RouteIdLengthFieldSize + MaxRouteIdLength + CorrelationIdLength;

    public const string DirectTlsAlpn = "sqltunnel/1";
    public const string WebSocketSubprotocol = "sqltunnel.v1";
    public const string WebSocketPath = "/tunnel/v1";

    public const int RelayBufferSizeBytes = 32 * 1024;
    public const int WssMaxDataPayloadBytes = 32 * 1024;
    public const int WssMaxFrameLength = 1 + WssMaxDataPayloadBytes;
    public const byte WssDataFrameType = 0;
    public const byte WssFinFrameType = 1;

    public const int DefaultHandshakeSeconds = 5;
    public const int DefaultRequestSeconds = 3;
    public const int DefaultTargetConnectSeconds = 10;
    public const int DefaultGatewaySetupSeconds = 18;
    public const int DefaultClientSetupSeconds = 20;
    public const int DefaultHalfCloseDrainSeconds = 5;
    public const int DefaultStopDrainSeconds = 10;

    public const string RouteIdPattern = @"^[a-z0-9][a-z0-9_-]{0,63}\z";

    [GeneratedRegex(RouteIdPattern, RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    public static partial Regex RouteIdRegex();

    public static bool IsAck(byte status, byte reason) =>
        status == (byte)Stg1Status.Ok && reason == (byte)Stg1Reason.Ok;

    public static ErrorCode MapResponseToErrorCode(byte status, byte reason) =>
        (status, reason) switch
        {
            (1, 1) => ErrorCode.RouteDenied,
            (2, 2) => ErrorCode.DnsFailed,
            (2, 3) => ErrorCode.TargetRefused,
            (2, 4) => ErrorCode.TargetTimeout,
            (2, 5) => ErrorCode.TargetUnavailable,
            (2, 10) => ErrorCode.TargetPolicyFailed,
            (3, 6) => ErrorCode.CapacityExceeded,
            (3, 7) => ErrorCode.CircuitOpen,
            (4, 8) => ErrorCode.ProtocolInvalid,
            (4, 9) => ErrorCode.ProtocolUnsupported,
            _ => ErrorCode.ProtocolInvalid
        };

    public static (byte Status, byte Reason) MapErrorCodeToResponse(ErrorCode code) =>
        code switch
        {
            ErrorCode.RouteDenied or ErrorCode.AccessDenied => ((byte)Stg1Status.Denied, (byte)Stg1Reason.Denied),
            ErrorCode.DnsFailed => ((byte)Stg1Status.TargetError, (byte)Stg1Reason.DnsFailed),
            ErrorCode.TargetRefused => ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetRefused),
            ErrorCode.TargetTimeout => ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetTimeout),
            ErrorCode.TargetUnavailable => ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetUnavailable),
            ErrorCode.TargetPolicyFailed => ((byte)Stg1Status.TargetError, (byte)Stg1Reason.TargetPolicyFailed),
            ErrorCode.CapacityExceeded => ((byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.Busy),
            ErrorCode.CircuitOpen => ((byte)Stg1Status.CapacityOrCircuit, (byte)Stg1Reason.CircuitOpen),
            ErrorCode.ProtocolUnsupported => ((byte)Stg1Status.ProtocolError, (byte)Stg1Reason.UnsupportedVersion),
            _ => ((byte)Stg1Status.ProtocolError, (byte)Stg1Reason.Malformed)
        };
}
