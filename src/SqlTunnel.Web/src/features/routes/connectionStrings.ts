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
}

export interface EndpointParts {
  bindAddress: '127.0.0.1' | '::1';
  localPort: number;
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
 * NEVER sets TrustServerCertificate=True or includes passwords/usernames.
 */
export function buildConnectionStrings(
  parts: EndpointParts,
  options: {
    sqlExpectedServerName?: string | null;
    sqlServerSpn?: string | null;
    database?: string;
    includeMars?: boolean;
  } = {},
): ConnectionStringBundle {
  const hostLiteral = parts.bindAddress === '::1' ? '[::1]' : parts.bindAddress;
  const serverToken = `${hostLiteral},${parts.localPort}`;
  const ssmsAddress = `tcp:${serverToken}`;
  const ssmsCommand = `ssms.exe -S ${serverToken}`;
  const expectedName = options.sqlExpectedServerName?.trim() || null;
  const dbName = options.database?.trim() || 'YourDatabase';

  const adoParts = [
    `Server=${serverToken}`,
    `Database=${dbName}`,
    'Encrypt=True',
    'TrustServerCertificate=False',
  ];
  if (expectedName) {
    adoParts.push(`HostNameInCertificate=${expectedName}`);
  }
  if (options.includeMars) {
    adoParts.push('MultipleActiveResultSets=True');
  }
  adoParts.push('Integrated Security=True');

  const odbcParts = [
    'Driver={ODBC Driver 18 for SQL Server}',
    `Server=${ssmsAddress}`,
    `Database=${dbName}`,
    'Encrypt=yes',
    'TrustServerCertificate=no',
  ];
  if (expectedName) {
    odbcParts.push(`HostNameInCertificate=${expectedName}`);
  }
  if (options.includeMars) {
    odbcParts.push('MARS_Connection=yes');
  }
  odbcParts.push('Trusted_Connection=yes');

  const jdbcHost = parts.bindAddress === '::1' ? '[::1]' : parts.bindAddress;
  const jdbcParts = [
    `jdbc:sqlserver://${jdbcHost}:${parts.localPort}`,
    `databaseName=${dbName}`,
    'encrypt=true',
    'trustServerCertificate=false',
  ];
  if (expectedName) {
    jdbcParts.push(`hostNameInCertificate=${expectedName}`);
  }
  jdbcParts.push('integratedSecurity=true');

  return {
    ssmsAddress,
    ssmsCommand,
    adoNet: `${adoParts.join(';')};`,
    odbc: `${odbcParts.join(';')};`,
    jdbc: `${jdbcParts.join(';')};`,
    host: hostLiteral,
    port: parts.localPort,
    sqlExpectedServerName: expectedName,
  };
}
