namespace SqlTunnel.TestFixtures;

using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;

public static class Stg1GoldenVectors
{
    public const string SampleRouteId = "sql-a";

    public static readonly Guid SampleCorrelationId = new("00112233-4455-6677-8899-aabbccddeeff");

    /// <summary>
    /// Frozen STG1 request vector from contracts/protocol.md:
    /// 53 54 47 31 00 05 73 71 6c 2d 61 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
    /// </summary>
    public static byte[] SampleRequestBytes =>
    [
        0x53, 0x54, 0x47, 0x31,
        0x00, 0x05,
        0x73, 0x71, 0x6C, 0x2D, 0x61,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    ];

    public static byte[] AckResponseBytes => [(byte)Stg1Status.Ok, (byte)Stg1Reason.Ok];

    public static IReadOnlyList<(byte Status, byte Reason, ErrorCode ExpectedError)> ErrorResponseVectors { get; } =
    [
        (1, 1, ErrorCode.RouteDenied),
        (2, 2, ErrorCode.DnsFailed),
        (2, 3, ErrorCode.TargetRefused),
        (2, 4, ErrorCode.TargetTimeout),
        (2, 5, ErrorCode.TargetUnavailable),
        (2, 10, ErrorCode.TargetPolicyFailed),
        (3, 6, ErrorCode.CapacityExceeded),
        (3, 7, ErrorCode.CircuitOpen),
        (4, 8, ErrorCode.ProtocolInvalid),
        (4, 9, ErrorCode.ProtocolUnsupported)
    ];

    public static byte[] UnsupportedVersionRequestBytes =>
    [
        0x53, 0x54, 0x47, 0x32, // STG2
        0x00, 0x05,
        0x73, 0x71, 0x6C, 0x2D, 0x61,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    ];

    public static byte[] ZeroRouteLengthRequestBytes =>
    [
        0x53, 0x54, 0x47, 0x31,
        0x00, 0x00,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    ];

    public static byte[] OversizedRouteLengthRequestBytes =>
    [
        0x53, 0x54, 0x47, 0x31,
        0x00, 0x41 // 65 > 64
    ];

    public static byte[] AllZeroCorrelationRequestBytes =>
    [
        0x53, 0x54, 0x47, 0x31,
        0x00, 0x05,
        0x73, 0x71, 0x6C, 0x2D, 0x61,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    ];

    public static byte[] WssFinFrameBytes => [Stg1Constants.WssFinFrameType];

    public static byte[] CreateWssDataFrame(ReadOnlySpan<byte> payload)
    {
        if (payload.Length is < 1 or > Stg1Constants.WssMaxDataPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(payload));
        }

        byte[] frame = new byte[1 + payload.Length];
        frame[0] = Stg1Constants.WssDataFrameType;
        payload.CopyTo(frame.AsSpan(1));
        return frame;
    }
}
