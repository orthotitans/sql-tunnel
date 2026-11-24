namespace SqlTunnel.Performance.Tests;

using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Protocol;
using SqlTunnel.Transport.Relay;
using Xunit;
using Xunit.Abstractions;

[Collection(PerformanceBenchmarkCollection.Name)]
public sealed class CapacityTests
{
    private const int MaxSessions = 100;
    private const int ConfiguredRouteCount = 50;
    private const int IdentityCount = 5;
    private const int SessionsPerIdentity = 20;
    private const int PendingExcessAttempts = 20;
    private const double WorkingSetLimitMiB = 250.0;

    private readonly ITestOutputHelper _output;

    public CapacityTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task HundredConcurrentSessions_Across50RoutesAnd5Identities_Reject20ExcessAndDrainToZero()
    {
        await using PerformanceTunnelHarness harness = await PerformanceTunnelHarness.CreateAsync(
            maxSessions: MaxSessions,
            maxPending: 200,
            maxPerIdentity: SessionsPerIdentity,
            identityCount: IdentityCount,
            routeCount: ConfiguredRouteCount);

        Assert.Equal(ConfiguredRouteCount, harness.RouteIds.Count);
        Assert.Equal(ConfiguredRouteCount, harness.MappingEndpoints.Count);

        var activeSockets = new List<(Socket Socket, NetworkStream Stream, int SessionIndex, int RouteIndex)>(MaxSessions);
        long peakWorkingSetBytes = Process.GetCurrentProcess().WorkingSet64;

        try
        {
            // 1. Open 100 simultaneous encrypted mTLS sessions across 5 identities (20 each) and 50 configured routes (2 per route).
            Task<(Socket Socket, NetworkStream Stream, int SessionIndex, int RouteIndex)>[] connectTasks =
                new Task<(Socket, NetworkStream, int, int)>[MaxSessions];

            for (int i = 0; i < MaxSessions; i++)
            {
                int sessionIndex = i;
                int routeIndex = i % ConfiguredRouteCount;
                connectTasks[i] = Task.Run(async () =>
                {
                    Socket socket = await PerformanceTunnelHarness.ConnectNoDelayAsync(
                        harness.GetMappingEndpoint(routeIndex)).ConfigureAwait(false);
                    var stream = new NetworkStream(socket, ownsSocket: false);

                    byte[] hello = new byte[32];
                    BitConverter.TryWriteBytes(hello.AsSpan(0, 4), sessionIndex);
                    BitConverter.TryWriteBytes(hello.AsSpan(4, 4), routeIndex);
                    await stream.WriteAsync(hello).ConfigureAwait(false);

                    byte[] echo = new byte[32];
                    await PerformanceTunnelHarness.ReadExactAsync(stream, echo).ConfigureAwait(false);
                    Assert.Equal(hello, echo);

                    return (socket, stream, sessionIndex, routeIndex);
                });
            }

            (Socket Socket, NetworkStream Stream, int SessionIndex, int RouteIndex)[] opened = await Task.WhenAll(connectTasks);
            activeSockets.AddRange(opened);

            Assert.Equal(MaxSessions, harness.SessionRegistry.ActiveCount);

            // 2. Exchange distinct route- and session-tagged payloads concurrently across all 100 active sessions (zero cross-route data).
            int verifiedCount = 0;
            Task[] exchangeTasks = new Task[MaxSessions];
            for (int i = 0; i < MaxSessions; i++)
            {
                (Socket _, NetworkStream stream, int sessionIndex, int routeIndex) = activeSockets[i];
                exchangeTasks[i] = Task.Run(async () =>
                {
                    byte[] payload = RandomNumberGenerator.GetBytes(4096);
                    BitConverter.TryWriteBytes(payload.AsSpan(0, 4), sessionIndex);
                    BitConverter.TryWriteBytes(payload.AsSpan(4, 4), routeIndex);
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

            // 3. Attempt 101st session directly at GatewayForwardingEngine over real mTLS -> must deterministically return STG1 3/6 (BUSY).
            (IAuthenticatedDuplex excessClient, IAuthenticatedDuplex excessGateway) =
                await harness.CreateMutualTlsPairAsync(identityIndex: 0);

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

            // 4. Launch 20 additional simultaneous pending/excess attempts via ClientForwardingEngine across routes and verify all 20 are rejected cleanly.
            int excessRejectedCount = 0;
            Task[] excessTasks = new Task[PendingExcessAttempts];
            for (int e = 0; e < PendingExcessAttempts; e++)
            {
                int routeIndex = e % ConfiguredRouteCount;
                excessTasks[e] = Task.Run(async () =>
                {
                    using Socket extraSocket = await PerformanceTunnelHarness.ConnectNoDelayAsync(
                        harness.GetMappingEndpoint(routeIndex)).ConfigureAwait(false);
                    await using var extraStream = new NetworkStream(extraSocket, ownsSocket: false);

                    bool rejected = false;
                    try
                    {
                        await extraStream.WriteAsync("OVER_LIMIT"u8.ToArray()).ConfigureAwait(false);
                        byte[] probeBuf = new byte[16];
                        int read = await extraStream.ReadAsync(probeBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                        rejected = read == 0;
                    }
                    catch (IOException)
                    {
                        rejected = true;
                    }
                    catch (SocketException)
                    {
                        rejected = true;
                    }

                    if (rejected)
                    {
                        Interlocked.Increment(ref excessRejectedCount);
                    }
                });
            }

            await Task.WhenAll(excessTasks);
            Assert.Equal(PendingExcessAttempts, excessRejectedCount);
            Assert.Equal(MaxSessions, harness.SessionRegistry.ActiveCount);

            // 5. Close all 100 sessions cleanly and verify ActiveSessions == 0 and zero retained tracked tasks.
            Task[] closeTasks = new Task[activeSockets.Count];
            for (int i = 0; i < activeSockets.Count; i++)
            {
                (Socket socket, NetworkStream stream, int _, int _) = activeSockets[i];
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
                ConfiguredRoutesCount: ConfiguredRouteCount,
                IdentitiesCount: IdentityCount,
                ActiveSessionsAtPeak: MaxSessions,
                VerifiedPayloadsExchanged: verifiedCount,
                PendingExcessAttemptsTested: PendingExcessAttempts,
                PendingExcessRejectedCount: excessRejectedCount,
                Rejected101stStatus: rejectedStatus,
                Rejected101stReason: rejectedReason,
                Client101stRejected: excessRejectedCount == PendingExcessAttempts,
                PeakWorkingSetMiB: peakWsMiB,
                WorkingSetLimitMiB: WorkingSetLimitMiB,
                ActiveSessionsAfterClose: activeAfterClose);

            PerformanceMetricsRecorder.RecordCapacity(metrics, _output);

            _output.WriteLine(
                $"100-session capacity ({ConfiguredRouteCount} routes, {IdentityCount} identities): " +
                $"verified={verifiedCount}, excessRejected={excessRejectedCount}/{PendingExcessAttempts}, " +
                $"101st STG1={rejectedStatus}/{rejectedReason}, peakWS={peakWsMiB:F3} MiB, afterClose={activeAfterClose}, " +
                $"trackedTasks={harness.ActiveTrackedGatewayTaskCount}/{harness.ActiveTrackedEchoTaskCount}");

            Assert.Equal(0, activeAfterClose);
            Assert.Equal(0, harness.ClientEngine.ActiveConnectionCount);
            Assert.Equal(0, harness.ActiveTrackedGatewayTaskCount);
            Assert.Equal(0, harness.ActiveTrackedEchoTaskCount);
            Assert.True(peakWsMiB < WorkingSetLimitMiB, $"Peak working set {peakWsMiB:F2} MiB exceeded {WorkingSetLimitMiB} MiB limit.");
        }
        finally
        {
            foreach ((Socket socket, NetworkStream stream, int _, int _) in activeSockets)
            {
                await stream.DisposeAsync();
                socket.Dispose();
            }
        }
    }
}
