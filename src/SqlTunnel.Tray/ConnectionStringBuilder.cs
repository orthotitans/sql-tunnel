namespace SqlTunnel.Tray;

using System.Globalization;
using System.Text;
using SqlTunnel.Management.Contracts;

public enum ConnectionStringFormat
{
    AdoNet,
    Odbc,
    Jdbc
}

public enum SqlAuthMode
{
    SqlAuthentication = 0,
    WindowsKerberos = 1
}

public sealed record ConnectionEndpoint(string BindAddress, int LocalPort)
{
    public string HostLiteral => string.Equals(BindAddress, "::1", StringComparison.Ordinal)
        ? "[::1]"
        : BindAddress;

    public string SsmsServerToken => string.Create(CultureInfo.InvariantCulture, $"{HostLiteral},{LocalPort}");

    public string SsmsAddress => $"tcp:{SsmsServerToken}";

    public static ConnectionEndpoint CreateValidated(string bindAddress, int localPort)
    {
        string normalizedHost = NormalizeLoopbackHost(bindAddress);
        if (localPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(localPort), localPort, "Local port must be between 1 and 65535.");
        }

        return new ConnectionEndpoint(normalizedHost, localPort);
    }

    public static bool TryParse(string? localEndpoint, out ConnectionEndpoint? endpoint)
    {
        endpoint = null;
        if (string.IsNullOrWhiteSpace(localEndpoint))
        {
            return false;
        }

        string trimmed = localEndpoint.Trim();
        if (ContainsControlCharacters(trimmed))
        {
            return false;
        }

        if (trimmed.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[4..];
        }

        string rawHost;
        string rawPort;

        if (trimmed.StartsWith('['))
        {
            int closeBracket = trimmed.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 1 >= trimmed.Length)
            {
                return false;
            }

            char separator = trimmed[closeBracket + 1];
            if (separator is not (':' or ','))
            {
                return false;
            }

            rawHost = trimmed[1..closeBracket];
            rawPort = trimmed[(closeBracket + 2)..];
        }
        else
        {
            int separatorIndex = trimmed.LastIndexOfAny([':', ',']);
            if (separatorIndex <= 0 || separatorIndex + 1 >= trimmed.Length)
            {
                return false;
            }

            rawHost = trimmed[..separatorIndex];
            rawPort = trimmed[(separatorIndex + 1)..];
        }

        if (!int.TryParse(rawPort, NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
            port is < 1 or > 65535)
        {
            return false;
        }

        if (!TryNormalizeLoopbackHost(rawHost, out string? normalizedHost))
        {
            return false;
        }

        endpoint = new ConnectionEndpoint(normalizedHost!, port);
        return true;
    }

    internal static string NormalizeLoopbackHost(string bindAddress)
    {
        if (!TryNormalizeLoopbackHost(bindAddress, out string? normalized))
        {
            throw new ArgumentException(
                $"Bind address '{bindAddress}' must be a local loopback address ('127.0.0.1' or '::1').",
                nameof(bindAddress));
        }

        return normalized!;
    }

    internal static bool TryNormalizeLoopbackHost(string? rawHost, out string? normalized)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            return false;
        }

        string host = rawHost.Trim();
        if (string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
            string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "127.0.0.1";
            return true;
        }

        if (string.Equals(host, "::1", StringComparison.Ordinal))
        {
            normalized = "::1";
            return true;
        }

        return false;
    }

    private static bool ContainsControlCharacters(string value)
    {
        foreach (char ch in value)
        {
            if (char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed record SqlConnectionStringBundle(
    string SsmsAddress,
    string SsmsServerArgument,
    string AdoNet,
    string Odbc,
    string Jdbc,
    string? HostNameInCertificate)
{
    public string GetByFormat(ConnectionStringFormat format) => format switch
    {
        ConnectionStringFormat.AdoNet => AdoNet,
        ConnectionStringFormat.Odbc => Odbc,
        ConnectionStringFormat.Jdbc => Jdbc,
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported connection string format.")
    };
}

public static class ConnectionStringBuilder
{
    public const string DefaultDatabasePlaceholder = "YourDatabase";

    public static SqlConnectionStringBundle Build(
        RouteSummaryDto route,
        string? databaseName = null,
        bool includeMars = false,
        SqlAuthMode authMode = SqlAuthMode.SqlAuthentication,
        string? sqlServerSpn = null)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (!ConnectionEndpoint.TryParse(route.LocalEndpoint, out ConnectionEndpoint? endpoint) || endpoint is null)
        {
            throw new InvalidOperationException(
                $"Route '{route.Id}' does not have a valid local loopback endpoint.");
        }

        return Build(endpoint, route.SqlExpectedServerName, databaseName, includeMars, authMode, sqlServerSpn);
    }

    public static SqlConnectionStringBundle Build(
        ConnectionEndpoint endpoint,
        string? sqlExpectedServerName = null,
        string? databaseName = null,
        bool includeMars = false,
        SqlAuthMode authMode = SqlAuthMode.SqlAuthentication,
        string? sqlServerSpn = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ConnectionEndpoint validatedEndpoint = ConnectionEndpoint.CreateValidated(endpoint.BindAddress, endpoint.LocalPort);

        string? normalizedExpectedServer = NormalizeOptionalValue(sqlExpectedServerName, nameof(sqlExpectedServerName));
        string normalizedDatabase = NormalizeOptionalValue(databaseName, nameof(databaseName)) ?? DefaultDatabasePlaceholder;
        string? normalizedSpn = NormalizeOptionalValue(sqlServerSpn, nameof(sqlServerSpn));

        string adoNet = BuildAdoNet(validatedEndpoint, normalizedExpectedServer, normalizedDatabase, includeMars, authMode, normalizedSpn);
        string odbc = BuildOdbc(validatedEndpoint, normalizedExpectedServer, normalizedDatabase, includeMars, authMode, normalizedSpn);
        string jdbc = BuildJdbc(validatedEndpoint, normalizedExpectedServer, normalizedDatabase, authMode, normalizedSpn);

        return new SqlConnectionStringBundle(
            validatedEndpoint.SsmsAddress,
            validatedEndpoint.SsmsServerToken,
            adoNet,
            odbc,
            jdbc,
            normalizedExpectedServer);
    }

    private static string BuildAdoNet(
        ConnectionEndpoint endpoint,
        string? expectedServerName,
        string databaseName,
        bool includeMars,
        SqlAuthMode authMode,
        string? serverSpn)
    {
        List<string> parts =
        [
            $"Server={endpoint.SsmsServerToken}",
            $"Database={EscapeAdoNetValue(databaseName)}",
            "Encrypt=True",
            "TrustServerCertificate=False"
        ];

        if (expectedServerName is not null)
        {
            parts.Add($"HostNameInCertificate={EscapeAdoNetValue(expectedServerName)}");
        }

        if (includeMars)
        {
            parts.Add("MultipleActiveResultSets=True");
        }

        if (authMode == SqlAuthMode.WindowsKerberos)
        {
            parts.Add("Integrated Security=True");
            if (serverSpn is not null)
            {
                parts.Add($"ServerSPN={EscapeAdoNetValue(serverSpn)}");
            }
        }
        else
        {
            parts.Add("Integrated Security=False");
        }

        return string.Join(';', parts) + ";";
    }

    private static string BuildOdbc(
        ConnectionEndpoint endpoint,
        string? expectedServerName,
        string databaseName,
        bool includeMars,
        SqlAuthMode authMode,
        string? serverSpn)
    {
        List<string> parts =
        [
            "Driver={ODBC Driver 18 for SQL Server}",
            $"Server={endpoint.SsmsAddress}",
            $"Database={EscapeBraceDelimitedValue(databaseName, escapeSpecialOdbcChars: true)}",
            "Encrypt=yes",
            "TrustServerCertificate=no"
        ];

        if (expectedServerName is not null)
        {
            parts.Add($"HostNameInCertificate={EscapeBraceDelimitedValue(expectedServerName, escapeSpecialOdbcChars: true)}");
        }

        if (includeMars)
        {
            parts.Add("MARS_Connection=yes");
        }

        if (authMode == SqlAuthMode.WindowsKerberos)
        {
            parts.Add("Trusted_Connection=yes");
            if (serverSpn is not null)
            {
                parts.Add($"ServerSPN={EscapeBraceDelimitedValue(serverSpn, escapeSpecialOdbcChars: true)}");
            }
        }
        else
        {
            parts.Add("Trusted_Connection=no");
        }

        return string.Join(';', parts) + ";";
    }

    private static string BuildJdbc(
        ConnectionEndpoint endpoint,
        string? expectedServerName,
        string databaseName,
        SqlAuthMode authMode,
        string? serverSpn)
    {
        string urlServer = string.Create(CultureInfo.InvariantCulture, $"jdbc:sqlserver://{endpoint.HostLiteral}:{endpoint.LocalPort}");
        List<string> parts =
        [
            urlServer,
            $"databaseName={EscapeBraceDelimitedValue(databaseName, escapeSpecialOdbcChars: false)}",
            "encrypt=true",
            "trustServerCertificate=false"
        ];

        if (expectedServerName is not null)
        {
            parts.Add($"hostNameInCertificate={EscapeBraceDelimitedValue(expectedServerName, escapeSpecialOdbcChars: false)}");
        }

        if (authMode == SqlAuthMode.WindowsKerberos)
        {
            parts.Add("integratedSecurity=true");
            if (serverSpn is not null)
            {
                parts.Add($"serverSpn={EscapeBraceDelimitedValue(serverSpn, escapeSpecialOdbcChars: false)}");
            }
        }
        else
        {
            parts.Add("integratedSecurity=false");
        }

        return string.Join(';', parts) + ";";
    }

    private static string? NormalizeOptionalValue(string? value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        foreach (char ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("Connection string value cannot contain control characters.", paramName);
            }
        }

        return trimmed;
    }

    internal static string EscapeAdoNetValue(string value)
    {
        bool needsQuoting = value.Length == 0 ||
                            char.IsWhiteSpace(value[0]) ||
                            char.IsWhiteSpace(value[^1]);

        if (!needsQuoting)
        {
            foreach (char ch in value)
            {
                if (ch is ';' or '=' or '\'' or '"' or '{' or '}')
                {
                    needsQuoting = true;
                    break;
                }
            }
        }

        if (!needsQuoting)
        {
            return value;
        }

        StringBuilder sb = new(value.Length + 4);
        sb.Append('"');
        foreach (char ch in value)
        {
            if (ch == '"')
            {
                sb.Append("\"\"");
            }
            else
            {
                sb.Append(ch);
            }
        }

        sb.Append('"');
        return sb.ToString();
    }

    internal static string EscapeBraceDelimitedValue(string value, bool escapeSpecialOdbcChars)
    {
        bool needsBraces = value.Length == 0 ||
                           char.IsWhiteSpace(value[0]) ||
                           char.IsWhiteSpace(value[^1]);

        if (!needsBraces)
        {
            foreach (char ch in value)
            {
                if (char.IsWhiteSpace(ch) ||
                    ch is ';' or '=' or '{' or '}' or '\'' or '"' ||
                    (escapeSpecialOdbcChars && ch is '[' or ']' or '(' or ')' or '?' or '*' or '!' or '@'))
                {
                    needsBraces = true;
                    break;
                }
            }
        }

        if (!needsBraces)
        {
            return value;
        }

        StringBuilder sb = new(value.Length + 4);
        sb.Append('{');
        foreach (char ch in value)
        {
            if (ch == '}')
            {
                sb.Append("}}");
            }
            else
            {
                sb.Append(ch);
            }
        }

        sb.Append('}');
        return sb.ToString();
    }
}
