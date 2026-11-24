namespace SqlTunnel.Performance.Tests;

using Xunit;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class PerformanceBenchmarkCollection
{
    public const string Name = "PerformanceBenchmarks";
}
