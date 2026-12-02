namespace SqlTunnel.Unit.Tests.Policy;

using SqlTunnel.Core.Contracts;
using SqlTunnel.Core.Policy;
using SqlTunnel.TestFixtures;
using Xunit;

public sealed class CircuitBreakerRegistryTests
{
    [Fact]
    public void DefaultConstructor_IsFeatureGatedOff()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(clock: clock);

        Assert.False(breaker.IsEnabled);
        for (int i = 0; i < 10; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
        CircuitBreakerSnapshot snapshot = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Closed, snapshot.Status);
        Assert.Equal(0, snapshot.ConsecutiveFailures);
    }

    [Fact]
    public void EnabledBreaker_TripsAfterFiveFailuresIn30s_AndTransitionsHalfOpenThenClosedOrBackoff()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);

        // 4 failures remain closed.
        for (int i = 0; i < 4; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(CircuitBreakerStatus.Closed, breaker.GetState("sql-a").Status);
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));

        // 5th failure within 30s opens the circuit for 30s; unrelated route stays closed.
        breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        Assert.False(breaker.AllowAttempt("sql-a", clock.UtcNow));
        Assert.True(breaker.AllowAttempt("sql-b", clock.UtcNow));

        // Still open before 30s cooldown elapses.
        clock.Advance(TimeSpan.FromSeconds(29));
        Assert.False(breaker.AllowAttempt("sql-a", clock.UtcNow));

        // After 30s, exactly one half-open trial is allowed.
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(CircuitBreakerStatus.HalfOpen, breaker.GetState("sql-a").Status);
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
        Assert.False(breaker.AllowAttempt("sql-a", clock.UtcNow));

        // Repeated failure during half-open doubles cooldown to 60s.
        breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        CircuitBreakerSnapshot reopened = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Open, reopened.Status);
        Assert.Equal(clock.UtcNow.AddSeconds(60), reopened.OpenUntilUtc);
        Assert.False(breaker.AllowAttempt("sql-a", clock.UtcNow));

        // Advance 60s, take half-open trial, fail again -> capped at 120s.
        clock.Advance(TimeSpan.FromSeconds(60));
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
        breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        Assert.Equal(clock.UtcNow.AddSeconds(120), breaker.GetState("sql-a").OpenUntilUtc);

        // Advance 120s, take half-open trial, succeed -> returns to Closed.
        clock.Advance(TimeSpan.FromSeconds(120));
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
        breaker.RecordSuccess("sql-a", clock.UtcNow);

        CircuitBreakerSnapshot closed = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Closed, closed.Status);
        Assert.Equal(0, closed.ConsecutiveFailures);
        Assert.Null(closed.OpenUntilUtc);
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
    }

    [Fact]
    public void FailuresOutsideObservationWindow_AreEvicted()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);

        for (int i = 0; i < 4; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        clock.Advance(TimeSpan.FromSeconds(31));
        breaker.RecordTransientFailure("sql-a", clock.UtcNow);

        CircuitBreakerSnapshot state = breaker.GetState("sql-a");
        Assert.Equal(CircuitBreakerStatus.Closed, state.Status);
        Assert.Equal(1, state.ConsecutiveFailures);
    }

    [Fact]
    public void Reset_ImmediatelyClosesOpenBreaker()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);

        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        breaker.Reset("sql-a");
        Assert.Equal(CircuitBreakerStatus.Closed, breaker.GetState("sql-a").Status);
        Assert.True(breaker.AllowAttempt("sql-a", clock.UtcNow));
    }

    [Fact]
    public void PruneRoutes_RemovesDeletedRoutesAndKeepsActiveRoutes()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);

        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
            breaker.RecordTransientFailure("sql-deleted", clock.UtcNow);
        }

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-deleted").Status);

        breaker.PruneRoutes(new HashSet<string>(["sql-a"], StringComparer.Ordinal));

        Assert.Equal(CircuitBreakerStatus.Open, breaker.GetState("sql-a").Status);
        CircuitBreakerSnapshot removed = breaker.GetState("sql-deleted");
        Assert.Equal(CircuitBreakerStatus.Closed, removed.Status);
        Assert.Equal(0, removed.ConsecutiveFailures);
    }

    [Fact]
    public void ReleaseHalfOpenTrial_UnblocksNextTrialAndIgnoresStaleTrialId()
    {
        var clock = new FakeClock();
        var breaker = new CircuitBreakerRegistry(enabled: true, clock: clock);

        for (int i = 0; i < 5; i++)
        {
            breaker.RecordTransientFailure("sql-a", clock.UtcNow);
        }

        clock.Advance(TimeSpan.FromSeconds(30));

        Assert.True(breaker.TryAllowAttempt("sql-a", clock.UtcNow, out long? trial1));
        Assert.NotNull(trial1);
        Assert.False(breaker.TryAllowAttempt("sql-a", clock.UtcNow, out _));

        // Releasing with wrong/stale trial id does not clear the active trial.
        breaker.ReleaseHalfOpenTrial("sql-a", trial1.Value + 99);
        Assert.False(breaker.TryAllowAttempt("sql-a", clock.UtcNow, out _));

        // Releasing with matching trial id allows a subsequent half-open trial.
        breaker.ReleaseHalfOpenTrial("sql-a", trial1.Value);
        Assert.True(breaker.TryAllowAttempt("sql-a", clock.UtcNow, out long? trial2));
        Assert.NotNull(trial2);
        Assert.NotEqual(trial1, trial2);

        // Parameterless ReleaseHalfOpenTrial also releases active half-open slot cleanly.
        breaker.ReleaseHalfOpenTrial("sql-a");
        Assert.True(breaker.TryAllowAttempt("sql-a", clock.UtcNow, out long? trial3));
        Assert.NotNull(trial3);

        breaker.RecordSuccess("sql-a", clock.UtcNow);
        Assert.Equal(CircuitBreakerStatus.Closed, breaker.GetState("sql-a").Status);
    }
}
