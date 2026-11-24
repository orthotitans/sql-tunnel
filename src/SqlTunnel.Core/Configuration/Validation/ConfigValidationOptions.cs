namespace SqlTunnel.Core.Configuration.Validation;

/// <summary>
/// Options controlling lab and test overrides during configuration validation.
/// Production defaults are fail-closed (<see langword="false"/>).
/// </summary>
public sealed record ConfigValidationOptions
{
    /// <summary>
    /// Gets a value indicating whether loopback addresses (<c>127.0.0.1</c>, <c>::1</c>)
    /// are permitted for gateway <c>listener.bindAddress</c> (lab/test only; default <see langword="false"/>).
    /// </summary>
    public bool AllowLoopbackGatewayBind { get; init; }

    /// <summary>
    /// Gets a value indicating whether single-label unqualified DNS hostnames
    /// without a dot are permitted (lab/test only; default <see langword="false"/>).
    /// </summary>
    public bool AllowUnqualifiedDnsHosts { get; init; }
}
