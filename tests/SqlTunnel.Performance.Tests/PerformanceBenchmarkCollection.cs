using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

[assembly: TestCaseOrderer("SqlTunnel.Performance.Tests.PerformanceTestCaseOrderer", "SqlTunnel.Performance.Tests")]

namespace SqlTunnel.Performance.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class PerformanceBenchmarkCollection
{
    public const string Name = "PerformanceBenchmarks";
}

[AttributeUsage(AttributeTargets.Method)]
internal sealed class BenchmarkOrderAttribute(int priority) : Attribute
{
    public int Priority { get; } = priority;
}

public sealed class PerformanceTestCaseOrderer : ITestCaseOrderer
{
    public IEnumerable<TTestCase> OrderTestCases<TTestCase>(IEnumerable<TTestCase> testCases)
        where TTestCase : ITestCase
    {
        return testCases
            .OrderBy(GetPriority)
            .ThenBy(tc => tc.TestMethod.Method.Name, StringComparer.Ordinal);
    }

    private static int GetPriority<TTestCase>(TTestCase testCase)
        where TTestCase : ITestCase
    {
        IAttributeInfo? attr = testCase.TestMethod.Method
            .GetCustomAttributes(typeof(BenchmarkOrderAttribute).AssemblyQualifiedName)
            .FirstOrDefault();
        return attr?.GetConstructorArguments().OfType<int>().FirstOrDefault() ?? 100;
    }
}
