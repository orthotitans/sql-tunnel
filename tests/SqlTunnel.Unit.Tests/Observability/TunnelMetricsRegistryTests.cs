namespace SqlTunnel.Unit.Tests.Observability;

using System.Diagnostics.Metrics;
using SqlTunnel.Core.Observability;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class TunnelMetricsRegistryTests
{
    [Fact]
    public void CountersAndGauges_RecordAccuratelyThroughRegistryAndMeterListener()
    {
        var clock = new FakeClock();
        using var registry = new TunnelMetricsRegistry(clock);

        var recordedLongs = new Dictionary<string, long>(StringComparer.Ordinal);
        var recordedDoubles = new Dictionary<string, double>(StringComparer.Ordinal);

        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == TunnelMetricsRegistry.MeterName)
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, _, _) =>
        {
            if (instrument.IsObservable)
            {
                recordedLongs[instrument.Name] = measurement;
            }
            else
            {
                recordedLongs[instrument.Name] = recordedLongs.GetValueOrDefault(instrument.Name) + measurement;
            }
        });
        listener.SetMeasurementEventCallback<double>((instrument, measurement, _, _) =>
        {
            if (instrument.IsObservable)
            {
                recordedDoubles[instrument.Name] = measurement;
            }
            else
            {
                recordedDoubles[instrument.Name] = recordedDoubles.GetValueOrDefault(instrument.Name) + measurement;
            }
        });
        listener.Start();

        registry.PendingSessionEntered();
        registry.SessionOpened("route-a");
        registry.PendingSessionExited();
        registry.RecordBytesIn(4096, "route-a");
        registry.RecordBytesOut(8192, "route-a");
        registry.RecordHandshakeRejected("tls-expired");
        registry.RecordPolicyDenial("route-a", "grant-missing");
        registry.RecordSetupDuration(TimeSpan.FromMilliseconds(15), "route-a", succeeded: true);
        registry.SetActiveRoutes(4);
        registry.SetConfigRevision(12);
        clock.Advance(TimeSpan.FromSeconds(90));
        registry.SessionClosed();

        listener.RecordObservableInstruments();

        TunnelMetricsSnapshot snapshot = registry.GetSnapshot();
        Assert.Equal(0, snapshot.ActiveSessions);
        Assert.Equal(0, snapshot.PendingSessions);
        Assert.Equal(1, snapshot.TotalSessions);
        Assert.Equal(1, snapshot.RejectedHandshakes);
        Assert.Equal(1, snapshot.PolicyDenials);
        Assert.Equal(4096, snapshot.BytesIn);
        Assert.Equal(8192, snapshot.BytesOut);
        Assert.Equal(1, snapshot.SetupDurationCount);
        Assert.Equal(15.0, snapshot.SetupDurationMaxMs, 1);
        Assert.Equal(4, snapshot.ActiveRoutes);
        Assert.Equal(12, snapshot.ConfigRevision);
        Assert.Equal(TimeSpan.FromSeconds(90), snapshot.Uptime);
        Assert.False(snapshot.CounterOverflowed);
        Assert.Single(snapshot.RouteTraffic);
        Assert.Equal("route-a", snapshot.RouteTraffic[0].RouteId);
        Assert.Equal(4096, snapshot.RouteTraffic[0].BytesIn);
        Assert.Equal(8192, snapshot.RouteTraffic[0].BytesOut);

        Assert.Equal(1, recordedLongs["sqltunnel.sessions.total"]);
        Assert.Equal(0, recordedLongs["sqltunnel.sessions.active"]);
        Assert.Equal(1, recordedLongs["sqltunnel.handshakes.rejected"]);
        Assert.Equal(1, recordedLongs["sqltunnel.policy.denials"]);
        Assert.Equal(4096, recordedLongs["sqltunnel.bytes.in"]);
        Assert.Equal(8192, recordedLongs["sqltunnel.bytes.out"]);
        Assert.Equal(4, recordedLongs["sqltunnel.routes.active"]);
        Assert.Equal(12, recordedLongs["sqltunnel.config.revision"]);
        Assert.Equal(15.0, recordedDoubles["sqltunnel.session.setup.duration"], 1);
        Assert.Equal(90.0, recordedDoubles["sqltunnel.process.uptime.seconds"], 1);
    }

    [Fact]
    public async Task ConcurrentUpdates_AreLockFreeAndAccurate()
    {
        using var registry = new TunnelMetricsRegistry(new FakeClock());

        Task[] workers = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 500; i++)
            {
                registry.SessionOpened("route-concurrent");
                registry.RecordBytesIn(100, "route-concurrent");
                registry.RecordBytesOut(250, "route-concurrent");
                registry.SessionClosed();
            }
        })).ToArray();

        await Task.WhenAll(workers);

        TunnelMetricsSnapshot snapshot = registry.GetSnapshot();
        Assert.Equal(0, snapshot.ActiveSessions);
        Assert.Equal(8000, snapshot.TotalSessions);
        Assert.Equal(800_000, snapshot.BytesIn);
        Assert.Equal(2_000_000, snapshot.BytesOut);
    }

    [Fact]
    public void RouteCardinality_IsBoundedAndSafeIntegerSaturationTriggersWarning()
    {
        string? overflowWarning = null;
        using var registry = new TunnelMetricsRegistry(new FakeClock(), msg => overflowWarning = msg);

        for (int i = 0; i < TunnelMetricsRegistry.MaxTrackedRoutes + 50; i++)
        {
            registry.RecordBytesIn(10, $"route-{i}");
        }

        TunnelMetricsSnapshot snapshot = registry.GetSnapshot();
        Assert.True(snapshot.RouteTraffic.Count <= TunnelMetricsRegistry.MaxTrackedRoutes + 1);
        Assert.Contains(snapshot.RouteTraffic, r => r.RouteId == "_other");

        registry.RecordBytesIn(TunnelMetricsRegistry.MaxSafeInteger - 5);
        registry.RecordBytesIn(100);

        Assert.Equal(TunnelMetricsRegistry.MaxSafeInteger, registry.BytesIn);
        Assert.True(registry.CounterOverflowed);
        Assert.NotNull(overflowWarning);
    }
}
