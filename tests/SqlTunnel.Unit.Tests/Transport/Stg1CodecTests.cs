namespace SqlTunnel.Unit.Tests.Transport;

using System.Text;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using Xunit;

public sealed class Stg1CodecTests
{
    [Fact]
    public void EncodeRequest_MatchesGoldenVectorExactly()
    {
        byte[] encoded = Stg1WireCodec.EncodeRequest(
            Stg1GoldenVectors.SampleRouteId,
            Stg1GoldenVectors.SampleCorrelationId);

        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes, encoded);

        Span<byte> spanEncoded = stackalloc byte[Stg1Constants.MaxRequestLength];
        int written = Stg1WireCodec.EncodeRequest(
            Stg1GoldenVectors.SampleRouteId,
            Stg1GoldenVectors.SampleCorrelationId,
            spanEncoded);
        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes.Length, written);
        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes, spanEncoded[..written].ToArray());
    }

    [Fact]
    public async Task TryDecodeRequest_DecodesGoldenVectorWithoutOverRead()
    {
        byte[] trailingSql = [0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00];
        byte[] combined = [.. Stg1GoldenVectors.SampleRequestBytes, .. trailingSql];

        await using var stream = new MemoryStream(combined);
        Stg1ReadResult result = await Stg1WireCodec.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Stg1ReadOutcome.Success, result.Outcome);
        Assert.Null(result.ErrorCode);
        Assert.NotNull(result.Request);
        Assert.Equal(Stg1GoldenVectors.SampleRouteId, result.Request.RouteId);
        Assert.Equal(Stg1GoldenVectors.SampleCorrelationId, result.Request.CorrelationId);
        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes.Length, stream.Position);

        byte[] remaining = new byte[trailingSql.Length];
        int read = await stream.ReadAsync(remaining);
        Assert.Equal(trailingSql.Length, read);
        Assert.Equal(trailingSql, remaining);
    }

    [Fact]
    public async Task ReadRequestAsync_SupportsByteAtATimeFragmentation_AndDoesNotOverReadSqlBytes()
    {
        byte[] trailingSql = "SELECT_TDS_PAYLOAD"u8.ToArray();
        byte[] wire = [.. Stg1GoldenVectors.SampleRequestBytes, .. trailingSql];
        await using var stream = new FragmentedReadStream(wire, maxBytesPerRead: 1);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        Stg1ReadResult result = await Stg1WireCodec.ReadRequestAsync(stream, cts.Token);

        Assert.Equal(Stg1ReadOutcome.Success, result.Outcome);
        Assert.NotNull(result.Request);
        Assert.Equal(Stg1GoldenVectors.SampleRouteId, result.Request.RouteId);
        Assert.Equal(Stg1GoldenVectors.SampleCorrelationId, result.Request.CorrelationId);

        byte[] remaining = new byte[trailingSql.Length];
        int read = await stream.ReadExactlyAvailableAsync(remaining);
        Assert.Equal(trailingSql.Length, read);
        Assert.Equal(trailingSql, remaining);
    }

    [Fact]
    public async Task ReadResponseAsync_DecodesAllDefinedPairs_AndDoesNotOverReadSqlBytes()
    {
        byte[] trailingSql = [0x04, 0x01, 0x00, 0x10];
        byte[] ackPlusSql = [.. Stg1GoldenVectors.AckResponseBytes, .. trailingSql];
        await using (var ackStream = new MemoryStream(ackPlusSql))
        {
            (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(ackStream, CancellationToken.None);
            Assert.True(ok);
            Assert.True(Stg1Constants.IsAck(status, reason));
            Assert.Equal((byte)0, status);
            Assert.Equal((byte)0, reason);

            byte[] remaining = new byte[trailingSql.Length];
            int count = await ackStream.ReadAsync(remaining);
            Assert.Equal(trailingSql.Length, count);
            Assert.Equal(trailingSql, remaining);
        }

        Assert.Equal(10, Stg1GoldenVectors.ErrorResponseVectors.Count);
        foreach ((byte status, byte reason, ErrorCode expectedError) in Stg1GoldenVectors.ErrorResponseVectors)
        {
            (byte mappedStatus, byte mappedReason) = Stg1Constants.MapErrorCodeToResponse(expectedError);
            Assert.Equal((status, reason), (mappedStatus, mappedReason));

            byte[] encoded = new byte[Stg1Constants.ResponseLength];
            Stg1WireCodec.EncodeResponse(mappedStatus, mappedReason, encoded);
            Assert.Equal([status, reason], encoded);

            await using var errStream = new MemoryStream(encoded);
            (bool ok, byte decodedStatus, byte decodedReason) = await Stg1WireCodec.ReadResponseAsync(errStream, CancellationToken.None);
            Assert.True(ok);
            Assert.False(Stg1Constants.IsAck(decodedStatus, decodedReason));
            Assert.Equal(status, decodedStatus);
            Assert.Equal(reason, decodedReason);
            Assert.Equal(expectedError, Stg1Constants.MapResponseToErrorCode(decodedStatus, decodedReason));
        }
    }

    [Fact]
    public async Task UnrecognizedResponsePair_FailsSafely()
    {
        Assert.False(Stg1Constants.IsAck(99, 99));
        Assert.Equal(ErrorCode.ProtocolInvalid, Stg1Constants.MapResponseToErrorCode(99, 99));

        await using var unknownStream = new MemoryStream([99, 99]);
        (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(unknownStream, CancellationToken.None);
        Assert.True(ok);
        Assert.Equal((byte)99, status);
        Assert.Equal((byte)99, reason);
        Assert.Equal(ErrorCode.ProtocolInvalid, Stg1Constants.MapResponseToErrorCode(status, reason));

        await using var truncatedStream = new MemoryStream([99]);
        (bool truncOk, byte truncStatus, byte truncReason) = await Stg1WireCodec.ReadResponseAsync(truncatedStream, CancellationToken.None);
        Assert.False(truncOk);
        Assert.Equal((byte)Stg1Status.ProtocolError, truncStatus);
        Assert.Equal((byte)Stg1Reason.Malformed, truncReason);
    }

    [Theory]
    [MemberData(nameof(GetInvalidRequestVectors))]
    public async Task ReadRequestAsync_RejectsInvalidAndUnsupportedVectors(byte[] payload, ErrorCode expectedError)
    {
        await using var stream = new MemoryStream(payload);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));

        Stg1ReadResult result = await Stg1WireCodec.ReadRequestAsync(stream, cts.Token);

        Stg1ReadOutcome expectedOutcome = payload.Length == 0
            ? Stg1ReadOutcome.EndOfStream
            : Stg1ReadOutcome.Invalid;
        Assert.Equal(expectedOutcome, result.Outcome);
        Assert.Null(result.Request);
        Assert.Equal(expectedError, result.ErrorCode);
        Assert.Equal((byte)Stg1Status.ProtocolError, result.FailureStatus);

        byte expectedReason = expectedError == ErrorCode.ProtocolUnsupported
            ? (byte)Stg1Reason.UnsupportedVersion
            : (byte)Stg1Reason.Malformed;
        Assert.Equal(expectedReason, result.FailureReason);
    }

    public static TheoryData<byte[], ErrorCode> GetInvalidRequestVectors()
    {
        byte[] unknownMagic = [.. "HTTP"u8, 0x00, 0x05, .. "sql-a"u8, .. Stg1GoldenVectors.SampleCorrelationId.ToByteArray()];
        byte[] badRouteChars =
        [
            .. Stg1Constants.MagicBytes,
            0x00, 0x05,
            .. Encoding.ASCII.GetBytes("SQL-A"),
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
        ];
        byte[] truncated = Stg1GoldenVectors.SampleRequestBytes[..^1];

        return new TheoryData<byte[], ErrorCode>
        {
            { Stg1GoldenVectors.UnsupportedVersionRequestBytes, ErrorCode.ProtocolUnsupported },
            { unknownMagic, ErrorCode.ProtocolInvalid },
            { Stg1GoldenVectors.ZeroRouteLengthRequestBytes, ErrorCode.ProtocolInvalid },
            { Stg1GoldenVectors.OversizedRouteLengthRequestBytes, ErrorCode.ProtocolInvalid },
            { Stg1GoldenVectors.AllZeroCorrelationRequestBytes, ErrorCode.ProtocolInvalid },
            { badRouteChars, ErrorCode.ProtocolInvalid },
            { truncated, ErrorCode.ProtocolInvalid },
            { [], ErrorCode.ProtocolInvalid }
        };
    }

    [Theory]
    [InlineData("")]
    [InlineData("SQL-A")]
    [InlineData("-leading-dash")]
    [InlineData("a/b")]
    public void EncodeRequest_RejectsInvalidRouteId(string invalidRouteId)
    {
        Assert.Throws<ArgumentException>(() => Stg1WireCodec.EncodeRequest(invalidRouteId, Guid.NewGuid()));
    }

    [Fact]
    public void EncodeRequest_RejectsAllZeroCorrelationId()
    {
        Assert.Throws<ArgumentException>(() => Stg1WireCodec.EncodeRequest("sql-a", Guid.Empty));
    }

    [Fact]
    public async Task ReadRequestAsync_TimesOutOnStalledPeer()
    {
        await using var stalledStream = new StalledAfterPrefixStream(Stg1GoldenVectors.SampleRequestBytes[..6]);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Stg1WireCodec.ReadRequestAsync(stalledStream, cts.Token).AsTask());
    }

    private sealed class FragmentedReadStream(byte[] data, int maxBytesPerRead) : Stream
    {
        private int _position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_position >= data.Length || buffer.IsEmpty)
            {
                return ValueTask.FromResult(0);
            }

            int toCopy = Math.Min(maxBytesPerRead, Math.Min(buffer.Length, data.Length - _position));
            data.AsSpan(_position, toCopy).CopyTo(buffer.Span);
            _position += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public async Task<int> ReadExactlyAvailableAsync(byte[] destination)
        {
            int total = 0;
            while (total < destination.Length)
            {
                int read = await ReadAsync(destination.AsMemory(total));
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            return total;
        }
    }

    private sealed class StalledAfterPrefixStream(byte[] prefix) : Stream
    {
        private int _position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _position; set => throw new NotSupportedException(); }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position < prefix.Length)
            {
                int toCopy = Math.Min(buffer.Length, prefix.Length - _position);
                prefix.AsSpan(_position, toCopy).CopyTo(buffer.Span);
                _position += toCopy;
                return toCopy;
            }

            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
    }
}
