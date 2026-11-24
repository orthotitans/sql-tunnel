namespace SqlTunnel.Core.Configuration.Models;

using System.Text.Json.Serialization;

public sealed record ManagementConfig(
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("bindAddress")] string BindAddress,
    [property: JsonPropertyName("port")] int Port,
    [property: JsonPropertyName("adminGroup")] string AdminGroup,
    [property: JsonPropertyName("operatorGroup")] string OperatorGroup);
