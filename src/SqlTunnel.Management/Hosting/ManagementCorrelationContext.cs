namespace SqlTunnel.Management.Hosting;

internal static class ManagementCorrelationContext
{
    private static readonly AsyncLocal<Guid?> CurrentId = new();

    public static IDisposable Push(Guid correlationId)
    {
        if (correlationId == Guid.Empty)
        {
            return NoopScope.Instance;
        }

        Guid? prior = CurrentId.Value;
        CurrentId.Value = correlationId;
        return new Scope(prior);
    }

    public static Guid CurrentOrNew() =>
        CurrentId.Value is Guid id && id != Guid.Empty ? id : Guid.NewGuid();

    private sealed class Scope(Guid? prior) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            CurrentId.Value = prior;
        }
    }

    private sealed class NoopScope : IDisposable
    {
        public static readonly NoopScope Instance = new();

        public void Dispose()
        {
        }
    }
}
