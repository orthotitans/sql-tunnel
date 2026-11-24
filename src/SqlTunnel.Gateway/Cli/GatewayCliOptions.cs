namespace SqlTunnel.Gateway.Cli;

public enum GatewayCommandKind
{
    RunService = 0,
    RunConsole = 1,
    Version = 2,
    Help = 3,
    ValidateConfig = 4,
    Status = 5,
    Install = 6,
    Uninstall = 7,
    Admin = 8
}

public enum AdminSubcommandKind
{
    None = 0,
    Status = 1,
    ConfigGet = 2,
    ConfigSet = 3,
    ConfigValidate = 4,
    RoutesList = 5,
    RoutesTest = 6,
    RoutesDrain = 7,
    SessionsList = 8,
    SessionsTerminate = 9,
    CertsList = 10,
    LogsList = 11,
    LogsExport = 12,
    SupportExport = 13,
    AuditExport = 14
}

public sealed record GatewayCliOptions
{
    public GatewayCommandKind Command { get; init; } = GatewayCommandKind.RunService;

    public AdminSubcommandKind AdminSubcommand { get; init; } = AdminSubcommandKind.None;

    public string? ConfigPath { get; init; }

    public string? DataRoot { get; init; }

    public string? InstanceId { get; init; }

    public string? ServiceName { get; init; }

    public string StartupType { get; init; } = "DelayedAuto";

    public bool Purge { get; init; }

    public bool Force { get; init; }

    public bool JsonOutput { get; init; }

    public string? TargetPath { get; init; }

    public string? TargetId { get; init; }

    public long? ExpectedRevision { get; init; }

    public bool ConfirmProduction { get; init; }

    public int? DrainSeconds { get; init; }

    public int? Limit { get; init; }

    public string? Cursor { get; init; }

    public string? LogLevel { get; init; }

    public string? RouteFilter { get; init; }

    public string? FromUtc { get; init; }

    public string? ToUtc { get; init; }
}

public sealed record GatewayCliParseResult(
    bool IsSuccess,
    GatewayCliOptions? Options,
    string? ErrorMessage)
{
    public static GatewayCliParseResult Ok(GatewayCliOptions options) => new(true, options, null);

    public static GatewayCliParseResult Fail(string errorMessage) => new(false, null, errorMessage);
}
