namespace SqlTunnel.Core.Abstractions;

using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public interface IConfigValidator
{
    ConfigValidationResult Validate(
        TunnelConfig candidate,
        TunnelRole expectedRole,
        ConfigValidationContext? context = null);

    ConfigValidationResult ValidateJson(
        ReadOnlySpan<byte> utf8Json,
        TunnelRole expectedRole,
        out TunnelConfig? parsedConfig,
        ConfigValidationContext? context = null);
}
