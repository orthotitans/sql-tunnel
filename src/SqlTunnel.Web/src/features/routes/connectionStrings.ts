import type { RouteSummary } from '../../api/generated';
import type { ClientMappingConfig } from './types';

export interface ConnectionStringBundle {
  ssmsAddress: string;
  ssmsCommand: string;
  adoNet: string;
  odbc: string;
  jdbc: string;
  host: string;
  port: number;
  sqlExpectedServerName: string | null;
  sqlServerSpn: string | null;
  authenticationMode: 'sql' | 'windows';
}

export interface EndpointParts {
  bindAddress: '127.0.0.1' | '::1';
  localPort: number;
}

export interface BuildConnectionStringOptions {
  sqlExpectedServerName?: string | null;
  sqlServerSpn?: string | null;
  database?: string;
  includeMars?: boolean;
  useWindowsAuth?: boolean;
}

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += value[i];
    }
  }
  return out;
}

function normalizeOptionalValue(value?: string | null): string | null {
  if (!value) {
    return null;
  }
  const cleaned = stripControlChars(value).trim();
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Escapes an ADO.NET connection string property value per Microsoft.Data.SqlClient quoting rules
 * to prevent keyword/semicolon injection.
 */
export function escapeAdoNetValue(value: string): string {
  const sanitized = stripControlChars(value);
  const needsQuoting =
    sanitized.length === 0 ||
    /^\s|\s$/.test(sanitized) ||
    /[;='"{}]/.test(sanitized);

  if (!needsQuoting) {
    return sanitized;
  }

  return `"${sanitized.replace(/"/g, '""')}"`;
}

/**
 * Escapes an ODBC or JDBC brace-delimited connection string property value
 * to prevent keyword/semicolon injection.
 */
export function escapeBraceDelimitedValue(
  value: string,
  escapeSpecialOdbcChars: boolean,
): string {
  const sanitized = stripControlChars(value);
  const specialPattern = escapeSpecialOdbcChars
    ? /[\s;={}'"[\]()?*!@]/
    : /[\s;={}'"]/;

  const needsBraces =
    sanitized.length === 0 ||
    /^\s|\s$/.test(sanitized) ||
    specialPattern.test(sanitized);

  if (!needsBraces) {
    return sanitized;
  }

  return `{${sanitized.replace(/}/g, '}}')}}`;
}

/**
 * Extracts bindAddress and localPort from a ClientMappingConfig or RouteSummary.localEndpoint.
 */
export function resolveEndpointParts(
  route: RouteSummary,
  mapping?: ClientMappingConfig | null,
): EndpointParts | null {
  if (mapping) {
    return {
      bindAddress: mapping.bindAddress,
      localPort: mapping.localPort,
    };
  }
  const endpoint = route.localEndpoint;
  if (!endpoint) {
    return null;
  }
  const ipv6Match = /^\[(::1)\]:(\d+)$/.exec(endpoint.trim());
  if (ipv6Match) {
    return {
      bindAddress: '::1',
      localPort: Number(ipv6Match[2]),
    };
  }
  const ipv4Match = /^(127\.0\.0\.1|localhost):(\d+)$/.exec(endpoint.trim());
  if (ipv4Match) {
    return {
      bindAddress: '127.0.0.1',
      localPort: Number(ipv4Match[2]),
    };
  }
  const lastColon = endpoint.lastIndexOf(':');
  if (lastColon > 0) {
    const rawHost = endpoint.slice(0, lastColon).replace(/^\[|\]$/g, '');
    const rawPort = Number(endpoint.slice(lastColon + 1));
    if (Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535) {
      return {
        bindAddress: rawHost === '::1' ? '::1' : '127.0.0.1',
        localPort: rawPort,
      };
    }
  }
  return null;
}

/**
 * Formats a safe local SSMS endpoint string (e.g. `tcp:127.0.0.1,14331`).
 */
export function formatSsmsEndpoint(bindAddress: '127.0.0.1' | '::1', localPort: number): string {
  const hostLiteral = bindAddress === '::1' ? '[::1]' : bindAddress;
  return `tcp:${hostLiteral},${localPort}`;
}

/**
 * Generates sanitized, credential-free SQL connection strings and SSMS launch command.
 * Defaults to SQL Authentication (no unqualified Integrated Security forced) and NEVER sets
 * TrustServerCertificate=True or includes passwords/usernames.
 */
export function buildConnectionStrings(
  parts: EndpointParts,
  options: BuildConnectionStringOptions = {},
): ConnectionStringBundle {
  const hostLiteral = parts.bindAddress === '::1' ? '[::1]' : parts.bindAddress;
  const serverToken = `${hostLiteral},${parts.localPort}`;
  const ssmsAddress = `tcp:${serverToken}`;
  const ssmsCommand = `ssms.exe -S ${serverToken}`;
  const expectedName = normalizeOptionalValue(options.sqlExpectedServerName);
  const spn = normalizeOptionalValue(options.sqlServerSpn);
  const dbName = normalizeOptionalValue(options.database) ?? 'YourDatabase';
  const useWindowsAuth = Boolean(options.useWindowsAuth);

  const adoParts = [
    `Server=${serverToken}`,
    `Database=${escapeAdoNetValue(dbName)}`,
    'Encrypt=True',
    'TrustServerCertificate=False',
  ];
  if (expectedName) {
    adoParts.push(`HostNameInCertificate=${escapeAdoNetValue(expectedName)}`);
  }
  if (options.includeMars) {
    adoParts.push('MultipleActiveResultSets=True');
  }
  if (useWindowsAuth) {
    adoParts.push('Integrated Security=True');
    if (spn) {
      adoParts.push(`ServerSPN=${escapeAdoNetValue(spn)}`);
    }
  }

  const odbcParts = [
    'Driver={ODBC Driver 18 for SQL Server}',
    `Server=${ssmsAddress}`,
    `Database=${escapeBraceDelimitedValue(dbName, true)}`,
    'Encrypt=yes',
    'TrustServerCertificate=no',
  ];
  if (expectedName) {
    odbcParts.push(`HostNameInCertificate=${escapeBraceDelimitedValue(expectedName, true)}`);
  }
  if (options.includeMars) {
    odbcParts.push('MARS_Connection=yes');
  }
  if (useWindowsAuth) {
    odbcParts.push('Trusted_Connection=yes');
    if (spn) {
      odbcParts.push(`ServerSPN=${escapeBraceDelimitedValue(spn, true)}`);
    }
  }

  const jdbcHost = parts.bindAddress === '::1' ? '[::1]' : parts.bindAddress;
  const jdbcParts = [
    `jdbc:sqlserver://${jdbcHost}:${parts.localPort}`,
    `databaseName=${escapeBraceDelimitedValue(dbName, false)}`,
    'encrypt=true',
    'trustServerCertificate=false',
  ];
  if (expectedName) {
    jdbcParts.push(`hostNameInCertificate=${escapeBraceDelimitedValue(expectedName, false)}`);
  }
  if (useWindowsAuth) {
    jdbcParts.push('integratedSecurity=true');
    if (spn) {
      jdbcParts.push(`serverSpn=${escapeBraceDelimitedValue(spn, false)}`);
    }
  }

  return {
    ssmsAddress,
    ssmsCommand,
    adoNet: `${adoParts.join(';')};`,
    odbc: `${odbcParts.join(';')};`,
    jdbc: `${jdbcParts.join(';')};`,
    host: hostLiteral,
    port: parts.localPort,
    sqlExpectedServerName: expectedName,
    sqlServerSpn: spn,
    authenticationMode: useWindowsAuth ? 'windows' : 'sql',
  };
}
