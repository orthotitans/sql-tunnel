namespace SqlTunnel.Unit.Tests.Transport;

using System.Text;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Protocol;
using Xunit;

public sealed class Stg1CodecTests
{
    [Fact]
    public void EncodeRequest_MatchesGoldenVectorExactly()
    {
        byte[] encoded = Stg1Codec.EncodeRequest(
            Stg1GoldenVectors.SampleRouteId,
            Stg1GoldenVectors.SampleCorrelationId);

        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes, encoded);
    }

    [Fact]
    public void TryDecodeRequest_DecodesGoldenVectorWithoutOverRead()
    {
        byte[] trailingSql = [0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00];
        byte[] combined = [.. Stg1GoldenVectors.SampleRequestBytes, .. trailingSql];

        bool ok = Stg1Codec.TryDecodeRequest(
            combined,
            out Stg1Request? request,
            out ErrorCode errorCode,
            out int bytesConsumed);

        Assert.True(ok);
        Assert.Equal(default, errorCode);
        Assert.NotNull(request);
        Assert.Equal(Stg1GoldenVectors.SampleRouteId, request.RouteId);
        Assert.Equal(Stg1GoldenVectors.SampleCorrelationId, request.CorrelationId);
        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes.Length, bytesConsumed);
        Assert.Equal(trailingSql, combined.AsSpan(bytesConsumed).ToArray());
    }

    [Fact]
    public async Task ReadRequestAsync_SupportsByteAtATimeFragmentation_AndDoesNotOverReadSqlBytes()
    {
        byte[] trailingSql = "SELECT_TDS_PAYLOAD"u8.ToArray();
        byte[] wire = [.. Stg1GoldenVectors.SampleRequestBytes, .. trailingSql];
        await using var stream = new FragmentedReadStream(wire, maxBytesPerRead: 1);

        Stg1Request request = await Stg1Codec.ReadRequestAsync(stream, TimeSpan.FromSeconds(2));

        Assert.Equal(Stg1GoldenVectors.SampleRouteId, request.RouteId);
        Assert.Equal(Stg1GoldenVectors.SampleCorrelationId, request.CorrelationId);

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
            Stg1Response ack = await Stg1Codec.ReadResponseAsync(ackStream);
            Assert.True(ack.IsAck);
            Assert.True(ack.IsKnownPair);
            Assert.Equal((byte)0, ack.Status);
            Assert.Equal((byte)0, ack.Reason);

            byte[] remaining = new byte[trailingSql.Length];
            int count = await ackStream.ReadAsync(remaining);
            Assert.Equal(trailingSql.Length, count);
            Assert.Equal(trailingSql, remaining);
        }

        Assert.Equal(10, Stg1GoldenVectors.ErrorResponseVectors.Count);
        foreach ((byte status, byte reason, ErrorCode expectedError) in Stg1GoldenVectors.ErrorResponseVectors)
        {
            byte[] encoded = Stg1Codec.EncodeErrorResponse(expectedError);
            Assert.Equal([status, reason], encoded);

            await using var errStream = new MemoryStream(encoded);
            Stg1Response decoded = await Stg1Codec.ReadResponseAsync(errStream);
            Assert.False(decoded.IsAck);
            Assert.True(decoded.IsKnownPair);
            Assert.Equal(status, decoded.Status);
            Assert.Equal(reason, decoded.Reason);
            Assert.Equal(expectedError, decoded.ToErrorCode());
        }
    }

    [Fact]
    public void UnrecognizedResponsePair_FailsSafely()
    {
        Assert.False(Stg1Codec.IsDefinedResponse(99, 99));
        Assert.True(Stg1Codec.TryDecodeResponse([99, 99], out Stg1Response response));
        Assert.False(response.IsAck);
        Assert.False(response.IsKnownPair);
        Assert.Equal(ErrorCode.ProtocolInvalid, response.ToErrorCode());
    }

    [Theory]
    [MemberData(nameof(GetInvalidRequestVectors))]
    public async Task ReadRequestAsync_RejectsInvalidAndUnsupportedVectors(byte[] payload, ErrorCode expectedError)
    {
        await using var stream = new MemoryStream(payload);

        Stg1ProtocolException ex = await Assert.ThrowsAsync<Stg1ProtocolException>(
            () => Stg1Codec.ReadRequestAsync(stream, TimeSpan.FromSeconds(1)));

        Assert.Equal(expectedError, ex.ErrorCode);

        bool tryOk = Stg1Codec.TryDecodeRequest(payload, out Stg1Request? decoded, out ErrorCode tryErr, out int consumed);
        Assert.False(tryOk);
        Assert.Null(decoded);
        Assert.Equal(expectedError, tryErr);
        Assert.Equal(0, consumed);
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
        Assert.Throws<ArgumentException>(() => Stg1Codec.EncodeRequest(invalidRouteId, Guid.NewGuid()));
    }

    [Fact]
    public void EncodeRequest_RejectsAllZeroCorrelationId()
    {
        Assert.Throws<ArgumentException>(() => Stg1Codec.EncodeRequest("sql-a", Guid.Empty));
    }

    [Fact]
    public async Task ReadRequestAsync_TimesOutOnStalledPeer()
    {
        await using var stalledStream = new StalledAfterPrefixStream(Stg1GoldenVectors.SampleRequestBytes[..6]);

        await Assert.ThrowsAsync<TimeoutException>(
            () => Stg1Codec.ReadRequestAsync(stalledStream, TimeSpan.FromMilliseconds(100)));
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
