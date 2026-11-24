namespace SqlTunnel.Gateway.Hosting;

using SqlTunnel.Management.Hosting;

public sealed record GatewayHostOptions
{
    public required GatewayPaths Paths { get; init; }

    public bool ConsoleMode { get; init; }

    public bool EnableNegotiateAuthentication { get; init; } = true;

    public bool AllowLoopbackTargets { get; init; }

    public bool AllowLoopbackGatewayBind { get; init; }

    public TimeSpan? CredentialRevalidationIntervalOverride { get; init; }

    public TimeSpan? StopDrainTimeoutOverride { get; init; }

    public string? StaticAssetsPath { get; init; }

    public Action<ManagementHostOptions>? ConfigureManagementHostOptions { get; init; }
}
