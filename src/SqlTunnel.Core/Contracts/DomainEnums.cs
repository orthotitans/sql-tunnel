namespace SqlTunnel.Core.Contracts;

using System.Text.Json.Serialization;

[JsonConverter(typeof(JsonStringEnumConverter<ServiceState>))]
public enum ServiceState
{
    [JsonStringEnumMemberName("starting")]
    Starting,

    [JsonStringEnumMemberName("running")]
    Running,

    [JsonStringEnumMemberName("degraded")]
    Degraded,

    [JsonStringEnumMemberName("stopping")]
    Stopping,

    [JsonStringEnumMemberName("stopped")]
    Stopped
}

[JsonConverter(typeof(JsonStringEnumConverter<ReadinessState>))]
public enum ReadinessState
{
    [JsonStringEnumMemberName("ready")]
    Ready,

    [JsonStringEnumMemberName("degraded")]
    Degraded,

    [JsonStringEnumMemberName("not-ready")]
    NotReady
}

[JsonConverter(typeof(JsonStringEnumConverter<ListenerState>))]
public enum ListenerState
{
    [JsonStringEnumMemberName("bound")]
    Bound,

    [JsonStringEnumMemberName("disabled")]
    Disabled,

    [JsonStringEnumMemberName("bind-failed")]
    BindFailed,

    [JsonStringEnumMemberName("starting")]
    Starting
}

[JsonConverter(typeof(JsonStringEnumConverter<ReachabilityState>))]
public enum ReachabilityState
{
    [JsonStringEnumMemberName("unknown")]
    Unknown,

    [JsonStringEnumMemberName("reachable")]
    Reachable,

    [JsonStringEnumMemberName("unavailable")]
    Unavailable,

    [JsonStringEnumMemberName("denied")]
    Denied,

    [JsonStringEnumMemberName("stale")]
    Stale,

    [JsonStringEnumMemberName("circuit-open")]
    CircuitOpen
}

[JsonConverter(typeof(JsonStringEnumConverter<ReachabilitySource>))]
public enum ReachabilitySource
{
    [JsonStringEnumMemberName("probe")]
    Probe,

    [JsonStringEnumMemberName("observed")]
    Observed,

    [JsonStringEnumMemberName("none")]
    None
}

[JsonConverter(typeof(JsonStringEnumConverter<SessionState>))]
public enum SessionState
{
    [JsonStringEnumMemberName("connecting")]
    Connecting,

    [JsonStringEnumMemberName("forwarding")]
    Forwarding,

    [JsonStringEnumMemberName("closing")]
    Closing
}

[JsonConverter(typeof(JsonStringEnumConverter<DiagnosticStageId>))]
public enum DiagnosticStageId
{
    [JsonStringEnumMemberName("local-listener")]
    LocalListener,

    [JsonStringEnumMemberName("gateway-tcp")]
    GatewayTcp,

    [JsonStringEnumMemberName("tls")]
    Tls,

    [JsonStringEnumMemberName("authorization")]
    Authorization,

    [JsonStringEnumMemberName("destination-dns")]
    DestinationDns,

    [JsonStringEnumMemberName("destination-tcp")]
    DestinationTcp,

    [JsonStringEnumMemberName("sql-auth")]
    SqlAuth
}

[JsonConverter(typeof(JsonStringEnumConverter<DiagnosticStageState>))]
public enum DiagnosticStageState
{
    [JsonStringEnumMemberName("passed")]
    Passed,

    [JsonStringEnumMemberName("failed")]
    Failed,

    [JsonStringEnumMemberName("skipped")]
    Skipped,

    [JsonStringEnumMemberName("unknown")]
    Unknown
}

[JsonConverter(typeof(JsonStringEnumConverter<LogSeverity>))]
public enum LogSeverity
{
    [JsonStringEnumMemberName("debug")]
    Debug,

    [JsonStringEnumMemberName("info")]
    Info,

    [JsonStringEnumMemberName("warning")]
    Warning,

    [JsonStringEnumMemberName("error")]
    Error,

    [JsonStringEnumMemberName("critical")]
    Critical
}

[JsonConverter(typeof(JsonStringEnumConverter<ActionOutcome>))]
public enum ActionOutcome
{
    [JsonStringEnumMemberName("accepted")]
    Accepted,

    [JsonStringEnumMemberName("completed")]
    Completed
}

[JsonConverter(typeof(JsonStringEnumConverter<ManagementRole>))]
public enum ManagementRole
{
    [JsonStringEnumMemberName("operator")]
    Operator,

    [JsonStringEnumMemberName("admin")]
    Admin
}

public enum CircuitBreakerStatus
{
    Closed,
    Open,
    HalfOpen
}
