namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

[JsonConverter(typeof(JsonStringEnumConverter<TunnelRole>))]
public enum TunnelRole
{
    [JsonStringEnumMemberName("gateway")]
    Gateway,

    [JsonStringEnumMemberName("client")]
    Client
}

[JsonConverter(typeof(JsonStringEnumConverter<CertificateStoreLocation>))]
public enum CertificateStoreLocation
{
    [JsonStringEnumMemberName("LocalMachine")]
    LocalMachine,

    [JsonStringEnumMemberName("CurrentUser")]
    CurrentUser
}

[JsonConverter(typeof(JsonStringEnumConverter<RevocationModeSetting>))]
public enum RevocationModeSetting
{
    [JsonStringEnumMemberName("Online")]
    Online
}

[JsonConverter(typeof(JsonStringEnumConverter<TransportKind>))]
public enum TransportKind
{
    [JsonStringEnumMemberName("TcpTls")]
    TcpTls,

    [JsonStringEnumMemberName("WebSocket")]
    WebSocket
}

[JsonConverter(typeof(JsonStringEnumConverter<RouteEnvironment>))]
public enum RouteEnvironment
{
    [JsonStringEnumMemberName("dev")]
    Dev,

    [JsonStringEnumMemberName("test")]
    Test,

    [JsonStringEnumMemberName("staging")]
    Staging,

    [JsonStringEnumMemberName("prod")]
    Prod,

    [JsonStringEnumMemberName("other")]
    Other
}
