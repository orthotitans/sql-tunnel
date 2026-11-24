namespace SqlTunnel.Windows.Tests.Tray;

using SqlTunnel.Core.Errors;
using SqlTunnel.Tray;
using Xunit;

public sealed class TrayCliParserTests
{
    [Fact]
    public void Parse_EmptyArgs_ReturnsDefaults()
    {
        TrayCliParseResult result = TrayCliParser.Parse([]);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal("default", result.Options.InstanceId);
        Assert.Equal(8788, result.Options.Port);
        Assert.False(result.Options.PreferPipe);
        Assert.False(result.Options.ShowVersion);
        Assert.False(result.Options.ShowHelp);
        Assert.Equal(new Uri("http://127.0.0.1:8788/"), result.Options.ManagementUiUri);
        Assert.Equal(new Uri("http://127.0.0.1:8788/api/v1/"), result.Options.ManagementApiBaseUri);
        Assert.Equal("SqlTunnel-Client-default", result.Options.PipeName);
    }

    [Theory]
    [InlineData(new[] { "--instance", "workstation-1", "--port", "9012", "--pipe" }, "workstation-1", 9012, true)]
    [InlineData(new[] { "--instance=ws_2", "--port=18788" }, "ws_2", 18788, false)]
    public void Parse_ValidOptions_BindsValues(
        string[] args,
        string expectedInstance,
        int expectedPort,
        bool expectedPreferPipe)
    {
        TrayCliParseResult result = TrayCliParser.Parse(args);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal(expectedInstance, result.Options.InstanceId);
        Assert.Equal(expectedPort, result.Options.Port);
        Assert.Equal(expectedPreferPipe, result.Options.PreferPipe);
        Assert.Equal($"SqlTunnel-Client-{expectedInstance}", result.Options.PipeName);
        Assert.Equal(new Uri($"http://127.0.0.1:{expectedPort}/"), result.Options.ManagementUiUri);
    }

    [Fact]
    public void Parse_VersionAndHelpFlags_AreRecognized()
    {
        TrayCliParseResult versionResult = TrayCliParser.Parse(["--version"]);
        Assert.True(versionResult.IsSuccess);
        Assert.True(versionResult.Options!.ShowVersion);
        Assert.StartsWith("SqlTunnel.Tray ", TrayCliParser.GetVersionString(), StringComparison.Ordinal);

        TrayCliParseResult helpResult = TrayCliParser.Parse(["--help"]);
        Assert.True(helpResult.IsSuccess);
        Assert.True(helpResult.Options!.ShowHelp);
        Assert.Contains("--pipe", TrayCliParser.GetUsageText(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--port", "0")]
    [InlineData("--port", "65536")]
    [InlineData("--port", "-1")]
    [InlineData("--port", "not-a-port")]
    [InlineData("--instance", "UpperCase")]
    [InlineData("--instance", "../escape")]
    [InlineData("--instance", "bad space")]
    [InlineData("--unknown", "value")]
    public void Parse_InvalidArguments_ReturnsUsageError(params string[] args)
    {
        TrayCliParseResult result = TrayCliParser.Parse(args);

        Assert.False(result.IsSuccess);
        Assert.Null(result.Options);
        Assert.Equal(CliExitCode.UsageOrValidation, result.ExitCode);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    [Theory]
    [InlineData("--port")]
    [InlineData("--instance")]
    [InlineData("--port=")]
    [InlineData("--instance=")]
    public void Parse_MissingOptionValue_ReturnsUsageError(string flag)
    {
        TrayCliParseResult result = TrayCliParser.Parse([flag]);

        Assert.False(result.IsSuccess);
        Assert.Equal(CliExitCode.UsageOrValidation, result.ExitCode);
    }
}
