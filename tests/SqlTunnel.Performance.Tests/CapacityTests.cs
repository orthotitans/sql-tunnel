namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Relay;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class CapacityTests
{
    private const int MaxSessions = 100;
    private const int IdentityCount = 5;
    private const int SessionsPerIdentity = 20;
    private const double WorkingSetLimitMiB = 250.0;

    private readonly ITestOutputHelper _output;

    public CapacityTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task HundredConcurrentSessions_ExchangePayloads_Reject101stWithStg1Busy3_6_AndDrainToZero()
    {
        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: MaxSessions,
            maxPending: 200,
            maxPerIdentity: SessionsPerIdentity,
            identityCount: IdentityCount);

        var activeSockets = new List<(Socket Socket, NetworkStream Stream, int SessionIndex)>(MaxSessions);
        long peakWorkingSetBytes = Process.GetCurrentProcess().WorkingSet64;

        try
        {
            // 1. Open 100 simultaneous sessions across 5 identities (20 each) and verify handshake/echo readiness.
            Task<(Socket Socket, NetworkStream Stream, int SessionIndex)>[] connectTasks =
                new Task<(Socket, NetworkStream, int)>[MaxSessions];

            for (int i = 0; i < MaxSessions; i++)
            {
                int sessionIndex = i;
                int identityIndex = i % IdentityCount;
                connectTasks[i] = Task.Run(async () =>
                {
                    Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(
                        harness.GetMappingEndpoint(identityIndex)).ConfigureAwait(false);
                    var stream = new NetworkStream(socket, ownsSocket: false);

                    byte[] hello = new byte[32];
                    BitConverter.TryWriteBytes(hello, sessionIndex);
                    await stream.WriteAsync(hello).ConfigureAwait(false);

                    byte[] echo = new byte[32];
                    await PerformanceTunnelHarness.ReadExactAsync(stream, echo).ConfigureAwait(false);
                    Assert.Equal(hello, echo);

                    return (socket, stream, sessionIndex);
                });
            }

            (Socket Socket, NetworkStream Stream, int SessionIndex)[] opened = await Task.WhenAll(connectTasks);
            activeSockets.AddRange(opened);

            Assert.Equal(MaxSessions, harness.SessionRegistry.ActiveCount);

            // 2. Exchange distinct verified payloads concurrently across all 100 active sessions simultaneously.
            int verifiedCount = 0;
            Task[] exchangeTasks = new Task[MaxSessions];
            for (int i = 0; i < MaxSessions; i++)
            {
                (Socket _, NetworkStream stream, int sessionIndex) = activeSockets[i];
                exchangeTasks[i] = Task.Run(async () =>
                {
                    byte[] payload = RandomNumberGenerator.GetBytes(4096);
                    BitConverter.TryWriteBytes(payload, sessionIndex);
                    await stream.WriteAsync(payload).ConfigureAwait(false);

                    byte[] echoed = new byte[payload.Length];
                    await PerformanceTunnelHarness.ReadExactAsync(stream, echoed).ConfigureAwait(false);
                    Assert.Equal(payload, echoed);
                    Interlocked.Increment(ref verifiedCount);
                });
            }

            await Task.WhenAll(exchangeTasks);
            Assert.Equal(MaxSessions, verifiedCount);
            Assert.Equal(MaxSessions, harness.SessionRegistry.ActiveCount);

            long currentWs = Process.GetCurrentProcess().WorkingSet64;
            if (currentWs > peakWorkingSetBytes)
            {
                peakWorkingSetBytes = currentWs;
            }

            // 3. Attempt 101st session directly at GatewayForwardingEngine -> must deterministically return STG1 3/6 (BUSY).
            (LoopbackAuthenticatedDuplex excessClient, LoopbackAuthenticatedDuplex excessGateway) =
                await LoopbackAuthenticatedDuplex.CreateConnectedPairAsync(
                    "id-1",
                    PerformanceTunnelHarness.CreateDeterministicFingerprint(1));

            byte rejectedStatus;
            byte rejectedReason;
            await using (excessClient)
            await using (excessGateway)
            {
                Task gwRejectTask = harness.GatewayEngine.HandleConnectionAsync(excessGateway, CancellationToken.None);
                byte[] stg1Req = Stg1WireCodec.EncodeRequest(PerformanceTunnelHarness.DefaultRouteId, Guid.NewGuid());
                await excessClient.Stream.WriteAsync(stg1Req);
                await excessClient.Stream.FlushAsync();

                (bool ok, byte status, byte reason) = await Stg1WireCodec.ReadResponseAsync(
                    excessClient.Stream,
                    CancellationToken.None);
                Assert.True(ok);
                rejectedStatus = status;
                rejectedReason = reason;
                await gwRejectTask.WaitAsync(TimeSpan.FromSeconds(5));
            }

            Assert.Equal((byte)Stg1Status.CapacityOrCircuit, rejectedStatus);
            Assert.Equal((byte)Stg1Reason.Busy, rejectedReason);

            // 4. Also attempt a 101st local TCP connection via ClientForwardingEngine and verify clean rejection.
            bool client101Rejected = false;
            using (Socket extraClientSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(harness.GetMappingEndpoint(0)))
            await using (var extraStream = new NetworkStream(extraClientSocket, ownsSocket: false))
            {
                try
                {
                    await extraStream.WriteAsync("OVER_LIMIT"u8.ToArray());
                    byte[] probeBuf = new byte[16];
                    int read = await extraStream.ReadAsync(probeBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                    client101Rejected = read == 0;
                }
                catch (IOException)
                {
                    client101Rejected = true;
                }
                catch (SocketException)
                {
                    client101Rejected = true;
                }
            }

            Assert.True(client101Rejected, "101st client connection should be closed/rejected.");
            Assert.Equal(MaxSessions, harness.SessionRegistry.ActiveCount);

            // 5. Close all 100 sessions cleanly and verify ActiveSessions == 0.
            Task[] closeTasks = new Task[activeSockets.Count];
            for (int i = 0; i < activeSockets.Count; i++)
            {
                (Socket socket, NetworkStream stream, int _) = activeSockets[i];
                closeTasks[i] = Task.Run(async () =>
                {
                    await PerformanceTunnelHarness.CloseSocketGracefullyAsync(socket, stream).ConfigureAwait(false);
                    await stream.DisposeAsync().ConfigureAwait(false);
                    socket.Dispose();
                });
            }

            await Task.WhenAll(closeTasks);
            activeSockets.Clear();

            await harness.WaitForAllSessionsClosedAsync(TimeSpan.FromSeconds(10));
            long activeAfterClose = harness.SessionRegistry.ActiveCount;
            double peakWsMiB = PerformanceMetricsRecorder.BytesToMiB(peakWorkingSetBytes);

            var metrics = new CapacityMetrics(
                ConfiguredMaxSessions: MaxSessions,
                IdentitiesCount: IdentityCount,
                ActiveSessionsAtPeak: MaxSessions,
                VerifiedPayloadsExchanged: verifiedCount,
                Rejected101stStatus: rejectedStatus,
                Rejected101stReason: rejectedReason,
                Client101stRejected: client101Rejected,
                PeakWorkingSetMiB: peakWsMiB,
                WorkingSetLimitMiB: WorkingSetLimitMiB,
                ActiveSessionsAfterClose: activeAfterClose);

            PerformanceMetricsRecorder.RecordCapacity(metrics, _output);

            _output.WriteLine(
                $"100-session capacity: activePeak={MaxSessions}, verified={verifiedCount}, " +
                $"101st STG1={rejectedStatus}/{rejectedReason}, peakWS={peakWsMiB:F3} MiB, afterClose={activeAfterClose}");

            Assert.Equal(0, activeAfterClose);
            Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
            Assert.True(peakWsMiB < WorkingSetLimitMiB, $"Peak working set {peakWsMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB limit.");
        }
        finally
        {
            foreach ((Socket socket, NetworkStream stream, int _) in activeSockets)
            {
                await stream.DisposeAsync();
                socket.Dispose();
            }
        }
    }
}
