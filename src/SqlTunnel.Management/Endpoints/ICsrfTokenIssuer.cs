namespace SqlTunnel.Management.Endpoints;

using SqlTunnel.Core.Contracts;

public interface ICsrfTokenIssuer
{
    string IssueToken(AuthIdentity caller);

    bool ValidateToken(AuthIdentity caller, string? token);
}
