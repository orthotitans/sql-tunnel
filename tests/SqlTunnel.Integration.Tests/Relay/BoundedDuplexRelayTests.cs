namespace SqlTunnel.Integration.Tests.Relay;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Errors;
using SqlTunnel.Core.Protocol;
using SqlTunnel.TestFixtures;
using SqlTunnel.Transport.Relay;
using Xunit;

public sealed class BoundedDuplexRelayTests
{
    [Fact]
    public async Task Stg1WireCodec_GoldenVectors_And_OneByteFragmentation_MatchContract()
    {
        byte[] encoded = Stg1WireCodec.EncodeRequest(Stg1GoldenVectors.SampleRouteId, Stg1GoldenVectors.SampleCorrelationId);
        Assert.Equal(Stg1GoldenVectors.SampleRequestBytes, encoded);

        await using var fragmented = new FragmentedReadStream(Stg1GoldenVectors.SampleRequestBytes, chunkSize: 1);
        Stg1ReadResult parsed = await Stg1WireCodec.ReadRequestAsync(fragmented, CancellationToken.None);
        Assert.Equal(Stg1ReadOutcome.Success, parsed.Outcome);
        Assert.NotNull(parsed.Request);
        Assert.Equal(Stg1GoldenVectors.SampleRouteId, parsed.Request.RouteId);
        Assert.Equal(Stg1GoldenVectors.SampleCorrelationId, parsed.Request.CorrelationId);

        await using var unsupportedStream = new MemoryStream(Stg1GoldenVectors.UnsupportedVersionRequestBytes);
        Stg1ReadResult unsupported = await Stg1WireCodec.ReadRequestAsync(unsupportedStream, CancellationToken.None);
        Assert.Equal(Stg1ReadOutcome.Invalid, unsupported.Outcome);
        Assert.Equal((byte)Stg1Status.ProtocolError, unsupported.FailureStatus);
        Assert.Equal((byte)Stg1Reason.UnsupportedVersion, unsupported.FailureReason);
        Assert.Equal(ErrorCode.ProtocolUnsupported, unsupported.ErrorCode);

        await using var zeroCorrStream = new MemoryStream(Stg1GoldenVectors.AllZeroCorrelationRequestBytes);
        Stg1ReadResult zeroCorr = await Stg1WireCodec.ReadRequestAsync(zeroCorrStream, CancellationToken.None);
        Assert.Equal(Stg1ReadOutcome.Invalid, zeroCorr.Outcome);
        Assert.Equal((byte)Stg1Status.ProtocolError, zeroCorr.FailureStatus);
        Assert.Equal((byte)Stg1Reason.Malformed, zeroCorr.FailureReason);

        await using var zeroLenStream = new MemoryStream(Stg1GoldenVectors.ZeroRouteLengthRequestBytes);
        Stg1ReadResult zeroLen = await Stg1WireCodec.ReadRequestAsync(zeroLenStream, CancellationToken.None);
        Assert.Equal(Stg1ReadOutcome.Invalid, zeroLen.Outcome);
        Assert.Equal((byte)Stg1Reason.Malformed, zeroLen.FailureReason);

        await using var oversizedStream = new MemoryStream(Stg1GoldenVectors.OversizedRouteLengthRequestBytes);
        Stg1ReadResult oversized = await Stg1WireCodec.ReadRequestAsync(oversizedStream, CancellationToken.None);
        Assert.Equal(Stg1ReadOutcome.Invalid, oversized.Outcome);
        Assert.Equal((byte)Stg1Reason.Malformed, oversized.FailureReason);
    }

    [Fact]
    public async Task Relay_BidirectionalMultiMegabyteTransfer_PreservesExactBytesAndCounts()
    {
        const int totalBytes = 4 * 1024 * 1024 + 137; // > 4 MiB non-aligned size
        byte[] clientPayload = RandomNumberGenerator.GetBytes(totalBytes);
        byte[] serverPayload = RandomNumberGenerator.GetBytes(totalBytes);

        using var targetListener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        targetListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        targetListener.Listen(1);
        var targetEndpoint = (IPEndPoint)targetListener.LocalEndPoint!;

        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex relayUpstream) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        await using var _c = clientPeer;
        await using var _u = relayUpstream;

        using var relayTargetSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        Task connectTask = relayTargetSocket.ConnectAsync(targetEndpoint);
        using Socket targetAcceptedSocket = await targetListener.AcceptAsync();
        await connectTask;

        var sessionRegistry = new StubSessionRegistry();
        Assert.True(sessionRegistry.TryReserveSession(
            Guid.NewGuid(), Guid.NewGuid(), "sql-a", "id-1", "FP", 1, null, out ISessionLease? lease));
        await using var _lease = lease!;
        lease!.TransitionToForwarding();

        var relay = new BoundedDuplexRelay();
        Task<RelayResult> relayTask = relay.RelayAsync(relayUpstream, relayTargetSocket, lease);

        var receivedAtTarget = new MemoryStream(totalBytes);
        var receivedAtClient = new MemoryStream(totalBytes);

        Task sendFromClient = Task.Run(async () =>
        {
            await clientPeer.Stream.WriteAsync(clientPayload);
            await clientPeer.Stream.FlushAsync();
            await clientPeer.CompleteWritesAsync(CancellationToken.None);
        });

        Task targetTask = Task.Run(async () =>
        {
            await using var targetStream = new NetworkStream(targetAcceptedSocket, ownsSocket: false);
            Task readTask = CopyStreamExactAsync(targetStream, receivedAtTarget);
            Task writeTask = Task.Run(async () =>
            {
                await targetStream.WriteAsync(serverPayload);
                await targetStream.FlushAsync();
                targetAcceptedSocket.Shutdown(SocketShutdown.Send);
            });

            await Task.WhenAll(readTask, writeTask);
        });

        await CopyStreamExactAsync(clientPeer.Stream, receivedAtClient);
        await Task.WhenAll(sendFromClient, targetTask);

        RelayResult result = await relayTask;

        Assert.Equal(RelayTerminationReason.CompletedCleanly, result.TerminationReason);
        Assert.Equal(totalBytes, result.BytesUp);
        Assert.Equal(totalBytes, result.BytesDown);
        Assert.Equal(totalBytes, sessionRegistry.TotalBytesUp);
        Assert.Equal(totalBytes, sessionRegistry.TotalBytesDown);
        Assert.Equal(clientPayload, receivedAtTarget.ToArray());
        Assert.Equal(serverPayload, receivedAtClient.ToArray());
    }

    [Fact]
    public async Task Relay_HalfClose_AllowsReverseDrain_AndTimesOutWhenPeerStalls()
    {
        // Case 1: Client sends FIN, server delays 100ms then sends final response and FIN -> succeeds within 1s drain window.
        (SocketAuthenticatedDuplex clientPeer1, SocketAuthenticatedDuplex relayLeft1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex relayRight1, SocketAuthenticatedDuplex serverPeer1) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();

        await using (clientPeer1)
        await using (relayLeft1)
        await using (relayRight1)
        await using (serverPeer1)
        {
            var relay = new BoundedDuplexRelay();
            var options = new RelayOptions { HalfCloseDrainTimeout = TimeSpan.FromSeconds(2) };
            Task<RelayResult> relayTask = relay.RelayAsync(
                RelayEndpoint.FromDuplex(relayLeft1),
                RelayEndpoint.FromDuplex(relayRight1),
                options: options);

            byte[] req = "SELECT 1"u8.ToArray();
            byte[] resp = "ROW_DATA_AFTER_FIN"u8.ToArray();

            await clientPeer1.Stream.WriteAsync(req);
            await clientPeer1.CompleteWritesAsync(CancellationToken.None);

            byte[] buf = new byte[64];
            int r = await serverPeer1.Stream.ReadAsync(buf);
            Assert.Equal(req.Length, r);
            int eof = await serverPeer1.Stream.ReadAsync(buf);
            Assert.Equal(0, eof);

            await Task.Delay(100);
            await serverPeer1.Stream.WriteAsync(resp);
            await serverPeer1.CompleteWritesAsync(CancellationToken.None);

            var clientOut = new MemoryStream();
            await CopyStreamExactAsync(clientPeer1.Stream, clientOut);
            Assert.Equal(resp, clientOut.ToArray());

            RelayResult res = await relayTask;
            Assert.Equal(RelayTerminationReason.CompletedCleanly, res.TerminationReason);
        }

        // Case 2: Client sends FIN, server never sends FIN -> aborts after half-close drain timeout.
        (SocketAuthenticatedDuplex clientPeer2, SocketAuthenticatedDuplex relayLeft2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex relayRight2, SocketAuthenticatedDuplex serverPeer2) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();

        await using (clientPeer2)
        await using (relayLeft2)
        await using (relayRight2)
        await using (serverPeer2)
        {
            var relay = new BoundedDuplexRelay();
            var options = new RelayOptions { HalfCloseDrainTimeout = TimeSpan.FromMilliseconds(150) };
            Task<RelayResult> relayTask = relay.RelayAsync(
                RelayEndpoint.FromDuplex(relayLeft2),
                RelayEndpoint.FromDuplex(relayRight2),
                options: options);

            await clientPeer2.CompleteWritesAsync(CancellationToken.None);

            RelayResult res = await relayTask.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(RelayTerminationReason.HalfCloseDrainTimedOut, res.TerminationReason);
        }
    }

    [Fact]
    public async Task Relay_IdleTimeout_ClosesInactiveSession()
    {
        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex relayLeft) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex relayRight, SocketAuthenticatedDuplex serverPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();

        await using (clientPeer)
        await using (relayLeft)
        await using (relayRight)
        await using (serverPeer)
        {
            var relay = new BoundedDuplexRelay();
            var options = new RelayOptions { IdleTimeout = TimeSpan.FromMilliseconds(150) };

            RelayResult res = await relay.RelayAsync(
                RelayEndpoint.FromDuplex(relayLeft),
                RelayEndpoint.FromDuplex(relayRight),
                options: options).WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Equal(RelayTerminationReason.IdleTimedOut, res.TerminationReason);
        }
    }

    [Fact]
    public async Task Relay_SessionLeaseCancellation_ImmediatelyTerminatesRelay()
    {
        (SocketAuthenticatedDuplex clientPeer, SocketAuthenticatedDuplex relayLeft) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex relayRight, SocketAuthenticatedDuplex serverPeer) =
            await SocketAuthenticatedDuplex.CreateConnectedPairAsync();

        await using (clientPeer)
        await using (relayLeft)
        await using (relayRight)
        await using (serverPeer)
        {
            var registry = new StubSessionRegistry();
            Guid sessionId = Guid.NewGuid();
            Assert.True(registry.TryReserveSession(sessionId, Guid.NewGuid(), "sql-a", "id-1", "FP", 1, null, out ISessionLease? lease));
            await using var _lease = lease!;
            lease!.TransitionToForwarding();

            var relay = new BoundedDuplexRelay();
            Task<RelayResult> relayTask = relay.RelayAsync(
                RelayEndpoint.FromDuplex(relayLeft),
                RelayEndpoint.FromDuplex(relayRight),
                lease);

            await Task.Delay(50);
            Assert.True(await registry.TerminateSessionAsync(sessionId, "S-1-5-18", CancellationToken.None));

            RelayResult res = await relayTask.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(RelayTerminationReason.LeaseCancelled, res.TerminationReason);
        }
    }

    [Fact]
    public async Task Relay_MaxSessionLifetime_And_GracefulStopDrain_TerminateWithinBound()
    {
        (SocketAuthenticatedDuplex c1, SocketAuthenticatedDuplex l1) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex r1, SocketAuthenticatedDuplex s1) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        await using (c1)
        await using (l1)
        await using (r1)
        await using (s1)
        {
            var relay = new BoundedDuplexRelay();
            RelayResult lifetimeRes = await relay.RelayAsync(
                RelayEndpoint.FromDuplex(l1),
                RelayEndpoint.FromDuplex(r1),
                options: new RelayOptions { MaxSessionLifetime = TimeSpan.FromMilliseconds(120) }).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(RelayTerminationReason.MaxLifetimeExpired, lifetimeRes.TerminationReason);
        }

        (SocketAuthenticatedDuplex c2, SocketAuthenticatedDuplex l2) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        (SocketAuthenticatedDuplex r2, SocketAuthenticatedDuplex s2) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
        await using (c2)
        await using (l2)
        await using (r2)
        await using (s2)
        {
            using var stopCts = new CancellationTokenSource();
            var relay = new BoundedDuplexRelay();
            Task<RelayResult> relayTask = relay.RelayAsync(
                RelayEndpoint.FromDuplex(l2),
                RelayEndpoint.FromDuplex(r2),
                options: new RelayOptions { StopDrainTimeout = TimeSpan.FromMilliseconds(120) },
                cancellationToken: stopCts.Token);

            await Task.Delay(30);
            await stopCts.CancelAsync();

            RelayResult stopRes = await relayTask.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(RelayTerminationReason.GracefulStopTimedOut, stopRes.TerminationReason);
        }
    }

    [Fact]
    public async Task Stg1WireCodec_PartialStg2HeaderWithoutLength_FailsImmediatelyWith4_9()
    {
        await using var blockingStream = new PartialHeaderBlockingStream("STG2"u8.ToArray());
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        Stg1ReadResult result = await Stg1WireCodec.ReadRequestAsync(blockingStream, timeoutCts.Token);
        Assert.Equal(Stg1ReadOutcome.Invalid, result.Outcome);
        Assert.Equal((byte)Stg1Status.ProtocolError, result.FailureStatus);
        Assert.Equal((byte)Stg1Reason.UnsupportedVersion, result.FailureReason);
        Assert.Equal(ErrorCode.ProtocolUnsupported, result.ErrorCode);
    }

    [Fact]
    public async Task Relay_RapidCompletionDuringDrainArming_DoesNotThrowObjectDisposed()
    {
        for (int i = 0; i < 20; i++)
        {
            (SocketAuthenticatedDuplex c, SocketAuthenticatedDuplex l) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
            (SocketAuthenticatedDuplex r, SocketAuthenticatedDuplex s) = await SocketAuthenticatedDuplex.CreateConnectedPairAsync();
            await using (c)
            await using (l)
            await using (r)
            await using (s)
            {
                using var stopCts = new CancellationTokenSource();
                var relay = new BoundedDuplexRelay();
                Task<RelayResult> relayTask = relay.RelayAsync(
                    RelayEndpoint.FromDuplex(l),
                    RelayEndpoint.FromDuplex(r),
                    options: new RelayOptions
                    {
                        HalfCloseDrainTimeout = TimeSpan.FromMilliseconds(5),
                        StopDrainTimeout = TimeSpan.FromMilliseconds(5)
                    },
                    cancellationToken: stopCts.Token);

                await c.CompleteWritesAsync(CancellationToken.None);
                await s.CompleteWritesAsync(CancellationToken.None);
                await stopCts.CancelAsync();

                RelayResult result = await relayTask.WaitAsync(TimeSpan.FromSeconds(3));
                Assert.Null(result.Fault);
            }
        }
    }

    private static async Task CopyStreamExactAsync(Stream source, Stream destination)
    {
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await source.ReadAsync(buffer);
            if (read == 0)
            {
                break;
            }

            await destination.WriteAsync(buffer.AsMemory(0, read));
        }
    }

    private sealed class FragmentedReadStream(byte[] payload, int chunkSize) : Stream
    {
        private int _offset;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => payload.Length;
        public override long Position { get => _offset; set => throw new NotSupportedException(); }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_offset >= payload.Length)
            {
                return ValueTask.FromResult(0);
            }

            int count = Math.Min(chunkSize, Math.Min(buffer.Length, payload.Length - _offset));
            payload.AsSpan(_offset, count).CopyTo(buffer.Span);
            _offset += count;
            return ValueTask.FromResult(count);
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class PartialHeaderBlockingStream(byte[] initialBytes) : Stream
    {
        private int _sent;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_sent < initialBytes.Length)
            {
                int count = Math.Min(buffer.Length, initialBytes.Length - _sent);
                initialBytes.AsSpan(_sent, count).CopyTo(buffer.Span);
                _sent += count;
                return count;
            }

            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
