namespace SqlTunnel.Windows.Tests.Gateway;

using SqlTunnel.Gateway.Cli;
using Xunit;

public sealed class GatewayCliParserTests
{
    [Fact]
    public void Parse_NoArgs_DefaultsToRunService()
    {
        GatewayCliParseResult result = GatewayCliParser.Parse([]);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal(GatewayCommandKind.RunService, result.Options.Command);
    }

    [Theory]
    [InlineData(new string[] { "--version" }, GatewayCommandKind.Version)]
    [InlineData(new string[] { "--help" }, GatewayCommandKind.Help)]
    [InlineData(new string[] { "-h" }, GatewayCommandKind.Help)]
    [InlineData(new string[] { "--console" }, GatewayCommandKind.RunConsole)]
    [InlineData(new string[] { "--validate-config" }, GatewayCommandKind.ValidateConfig)]
    [InlineData(new string[] { "--status" }, GatewayCommandKind.Status)]
    [InlineData(new string[] { "--install" }, GatewayCommandKind.Install)]
    [InlineData(new string[] { "--uninstall" }, GatewayCommandKind.Uninstall)]
    public void Parse_PrimaryCommands_MapCorrectly(string[] args, GatewayCommandKind expected)
    {
        GatewayCliParseResult result = GatewayCliParser.Parse(args);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal(expected, result.Options.Command);
    }

    [Fact]
    public void Parse_ConsoleWithConfigAndDataRoot_CapturesPaths()
    {
        GatewayCliParseResult result = GatewayCliParser.Parse(
            ["--console", "--config", @"C:\cfg\gw.json", "--data-root", @"C:\data\gw", "--instance", "gw-01", "--json"]);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal(GatewayCommandKind.RunConsole, result.Options.Command);
        Assert.Equal(@"C:\cfg\gw.json", result.Options.ConfigPath);
        Assert.Equal(@"C:\data\gw", result.Options.DataRoot);
        Assert.Equal("gw-01", result.Options.InstanceId);
        Assert.True(result.Options.JsonOutput);
    }

    [Theory]
    [InlineData(new string[] { "admin", "status" }, AdminSubcommandKind.Status, null, null)]
    [InlineData(new string[] { "admin", "config", "get" }, AdminSubcommandKind.ConfigGet, null, null)]
    [InlineData(new string[] { "admin", "config", "set", "next.json", "--revision", "4", "--confirm-production" }, AdminSubcommandKind.ConfigSet, "next.json", null)]
    [InlineData(new string[] { "admin", "config", "validate", "cand.json" }, AdminSubcommandKind.ConfigValidate, "cand.json", null)]
    [InlineData(new string[] { "admin", "routes", "list" }, AdminSubcommandKind.RoutesList, null, null)]
    [InlineData(new string[] { "admin", "routes", "test", "sql-a" }, AdminSubcommandKind.RoutesTest, null, "sql-a")]
    [InlineData(new string[] { "admin", "routes", "drain", "sql-a", "--seconds", "120" }, AdminSubcommandKind.RoutesDrain, null, "sql-a")]
    [InlineData(new string[] { "admin", "sessions", "list" }, AdminSubcommandKind.SessionsList, null, null)]
    [InlineData(new string[] { "admin", "sessions", "terminate", "11111111-1111-1111-1111-111111111111" }, AdminSubcommandKind.SessionsTerminate, null, "11111111-1111-1111-1111-111111111111")]
    [InlineData(new string[] { "admin", "certs", "list" }, AdminSubcommandKind.CertsList, null, null)]
    [InlineData(new string[] { "admin", "logs", "list", "--level", "warning", "--route", "sql-a" }, AdminSubcommandKind.LogsList, null, null)]
    [InlineData(new string[] { "admin", "logs", "export", @"C:\exports\logs" }, AdminSubcommandKind.LogsExport, @"C:\exports\logs", null)]
    [InlineData(new string[] { "admin", "support", "export", @"C:\exports\support.zip" }, AdminSubcommandKind.SupportExport, @"C:\exports\support.zip", null)]
    [InlineData(new string[] { "admin", "audit", "export", @"C:\exports\audit.zip" }, AdminSubcommandKind.AuditExport, @"C:\exports\audit.zip", null)]
    public void Parse_AdminSubcommands_MapCorrectly(
        string[] args,
        AdminSubcommandKind expectedSub,
        string? expectedPath,
        string? expectedId)
    {
        GatewayCliParseResult result = GatewayCliParser.Parse(args);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Options);
        Assert.Equal(GatewayCommandKind.Admin, result.Options.Command);
        Assert.Equal(expectedSub, result.Options.AdminSubcommand);
        Assert.Equal(expectedPath, result.Options.TargetPath);
        Assert.Equal(expectedId, result.Options.TargetId);
    }

    [Theory]
    [InlineData("--unknown-flag")]
    [InlineData("--config")]
    [InlineData("--console --validate-config")]
    [InlineData("--purge")]
    [InlineData("--revision 0")]
    [InlineData("--seconds 9999")]
    [InlineData("--limit 500")]
    [InlineData("admin")]
    [InlineData("admin bogus")]
    [InlineData("admin config set")]
    [InlineData("admin routes test")]
    [InlineData("admin logs export")]
    [InlineData("admin support export")]
    [InlineData("admin audit export")]
    public void Parse_InvalidArguments_ReturnsFailure(string commandLine)
    {
        string[] args = commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        GatewayCliParseResult result = GatewayCliParser.Parse(args);

        Assert.False(result.IsSuccess);
        Assert.Null(result.Options);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }
}
