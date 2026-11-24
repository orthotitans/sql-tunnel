namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record LimitsConfig(
    [property: JsonPropertyName("maxSessions")] int MaxSessions = 100,
    [property: JsonPropertyName("maxPending")] int MaxPending = 20,
    [property: JsonPropertyName("maxPerIdentity")] int MaxPerIdentity = 20,
    [property: JsonPropertyName("acceptBacklog")] int AcceptBacklog = 128,
    [property: JsonPropertyName("handshakeSeconds")] int HandshakeSeconds = 5,
    [property: JsonPropertyName("requestSeconds")] int RequestSeconds = 3,
    [property: JsonPropertyName("targetConnectSeconds")] int TargetConnectSeconds = 10,
    [property: JsonPropertyName("clientSetupSeconds")] int ClientSetupSeconds = 20,
    [property: JsonPropertyName("gatewaySetupSeconds")] int GatewaySetupSeconds = 18,
    [property: JsonPropertyName("halfCloseDrainSeconds")] int HalfCloseDrainSeconds = 5,
    [property: JsonPropertyName("stopDrainSeconds")] int StopDrainSeconds = 10,
    [property: JsonPropertyName("keepAliveIdleSeconds")] int KeepAliveIdleSeconds = 60,
    [property: JsonPropertyName("keepAliveIntervalSeconds")] int KeepAliveIntervalSeconds = 15,
    [property: JsonPropertyName("keepAliveProbes")] int KeepAliveProbes = 4);
