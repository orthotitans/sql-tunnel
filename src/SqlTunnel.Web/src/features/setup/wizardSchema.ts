import type {
  ClientConfig,
  Config,
  Features,
  GatewayConfig,
  Limits,
  Logging,
} from '../../api/generated';

export const ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const SHA256_PATTERN = /^[A-Fa-f0-9]{64}$/;

export type WizardStepIndex = 0 | 1 | 2 | 3 | 4 | 5;

export interface WizardStepMeta {
  index: WizardStepIndex;
  title: string;
  shortTitle: string;
}

export function getWizardSteps(role: 'gateway' | 'client'): readonly WizardStepMeta[] {
  return [
    { index: 0, title: 'Instance & Role Basics', shortTitle: 'Instance' },
    { index: 1, title: 'Trust Roots & Certificates', shortTitle: 'Certificates' },
    {
      index: 2,
      title: role === 'gateway' ? 'Gateway Listener' : 'Gateway Profile',
      shortTitle: role === 'gateway' ? 'Listener' : 'Profile',
    },
    {
      index: 3,
      title: role === 'gateway' ? 'Initial Route & Identity' : 'Initial Local Mapping',
      shortTitle: role === 'gateway' ? 'Route' : 'Mapping',
    },
    {
      index: 4,
      title: role === 'client' ? 'Local Trust Acceptance' : 'Security Summary',
      shortTitle: role === 'client' ? 'Local Trust' : 'Security',
    },
    { index: 5, title: 'Validate & Apply', shortTitle: 'Apply' },
  ];
}

export const DEFAULT_LIMITS: Limits = {
  maxSessions: 100,
  maxPending: 20,
  maxPerIdentity: 20,
  acceptBacklog: 128,
  handshakeSeconds: 5,
  requestSeconds: 3,
  targetConnectSeconds: 10,
  clientSetupSeconds: 20,
  gatewaySetupSeconds: 18,
  halfCloseDrainSeconds: 5,
  stopDrainSeconds: 10,
  keepAliveIdleSeconds: 60,
  keepAliveIntervalSeconds: 15,
  keepAliveProbes: 4,
};

export const DEFAULT_LOGGING: Logging = {
  diagnosticRetentionDays: 14,
  diagnosticFileMiB: 10,
  diagnosticFileCount: 10,
  auditRetentionDays: 90,
  auditMaxMiB: 1024,
};

export const DEFAULT_FEATURES: Features = {
  multipleGateways: false,
  webSocket: false,
  networkChangeMonitoring: false,
  ipv6: false,
  drain: false,
  routeQuota: false,
  productionProtection: false,
  certificateAlerts: false,
  profileImportExport: false,
  circuitBreaker: false,
  periodicProbes: false,
  connectionStrings: false,
  marsQualified: false,
  tray: false,
  supportBundle: false,
  offlineUpgrade: false,
  auditExport: false,
  secondaryGateway: false,
};

export function createDefaultGatewayConfig(features?: Features): GatewayConfig {
  return {
    schemaVersion: 1,
    revision: 1,
    instanceId: 'default',
    management: {
      enabled: true,
      bindAddress: '127.0.0.1',
      port: 8787,
      adminGroup: 'SqlTunnelAdmins',
      operatorGroup: 'SqlTunnelOperators',
    },
    limits: { ...DEFAULT_LIMITS },
    logging: { ...DEFAULT_LOGGING },
    features: features ? { ...features } : { ...DEFAULT_FEATURES },
    role: 'gateway',
    listener: {
      bindAddress: '10.20.0.10',
      port: 7443,
      transport: 'TcpTls',
      allowedSourceCidrs: ['10.30.0.0/24'],
      certificate: {
        store: 'LocalMachine',
        fingerprintSha256: '',
      },
      trust: {
        trustedRootFingerprints: [],
        revocationMode: 'Online',
      },
    },
    routes: [
      {
        id: 'sql-a',
        label: 'SQL Server A',
        environment: 'dev',
        host: 'sql-a.internal.example',
        port: 1433,
        allowedCidrs: ['10.20.1.0/24'],
        enabled: true,
        protected: false,
      },
    ],
    identities: [
      {
        id: 'workstation-01',
        enabled: true,
        fingerprints: [],
        allowedRouteIds: ['sql-a'],
      },
    ],
    probeIntervalSeconds: 60,
  };
}

export function createDefaultClientConfig(features?: Features): ClientConfig {
  return {
    schemaVersion: 1,
    revision: 1,
    instanceId: 'default',
    management: {
      enabled: true,
      bindAddress: '127.0.0.1',
      port: 8788,
      adminGroup: 'SqlTunnelAdmins',
      operatorGroup: 'SqlTunnelOperators',
    },
    limits: { ...DEFAULT_LIMITS },
    logging: { ...DEFAULT_LOGGING },
    features: features ? { ...features } : { ...DEFAULT_FEATURES },
    role: 'client',
    localTrustAccepted: false,
    profiles: [
      {
        id: 'cloud-vm',
        label: 'Primary Gateway',
        host: 'gateway.internal.example',
        port: 7443,
        transport: 'TcpTls',
        expectedServerName: 'gateway.internal.example',
        certificate: {
          store: 'LocalMachine',
          fingerprintSha256: '',
        },
        trust: {
          trustedRootFingerprints: [],
          revocationMode: 'Online',
        },
      },
    ],
    mappings: [
      {
        id: 'sql-a',
        label: 'SQL Server A',
        environment: 'dev',
        profileId: 'cloud-vm',
        routeId: 'sql-a',
        bindAddress: '127.0.0.1',
        localPort: 14331,
        enabled: true,
        sqlExpectedServerName: 'sql-a.internal.example',
      },
    ],
  };
}

export function parseCsvOrLines(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0),
    ),
  );
}

export function isValidCidr(value: string): boolean {
  const parts = value.split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixRaw] = parts;
  if (!ip || !prefixRaw) return false;
  const prefix = Number(prefixRaw);
  if (!Number.isInteger(prefix)) return false;
  if (ip.includes(':')) {
    return prefix >= 0 && prefix <= 128;
  }
  const octets = ip.split('.');
  if (octets.length !== 4) return false;
  if (
    !octets.every((o) => {
      if (!/^\d{1,3}$/.test(o)) return false;
      const n = Number(o);
      return n >= 0 && n <= 255;
    })
  ) {
    return false;
  }
  return prefix >= 0 && prefix <= 32;
}

export type FieldErrorMap = Record<string, string>;

function resolveNumericField(
  fieldKey: string,
  fallback: number,
  numericText?: Readonly<Record<string, string>>,
): number {
  const raw = numericText?.[fieldKey];
  if (raw === undefined) {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return Number.NaN;
  }
  return Number.parseInt(trimmed, 10);
}

export function validateWizardStep(
  step: WizardStepIndex,
  config: Config,
  options: {
    gatewaySecurityReviewed?: boolean;
    numericText?: Readonly<Record<string, string>>;
  } = {},
): FieldErrorMap {
  const errors: FieldErrorMap = {};
  const { numericText } = options;

  if (step === 0) {
    if (!ID_PATTERN.test(config.instanceId)) {
      errors.instanceId =
        'Instance ID must start with lowercase alphanumeric and contain only a-z, 0-9, _ or -.';
    }
    const mgmtPort = resolveNumericField('management.port', config.management.port, numericText);
    if (!Number.isInteger(mgmtPort) || mgmtPort < 1 || mgmtPort > 65535) {
      errors['management.port'] = 'Management port must be between 1 and 65535.';
    }
    if (!config.management.adminGroup.trim()) {
      errors['management.adminGroup'] = 'Admin group is required.';
    }
    if (!config.management.operatorGroup.trim()) {
      errors['management.operatorGroup'] = 'Operator group is required.';
    }
  }

  if (step === 1) {
    const cert =
      config.role === 'gateway' ? config.listener.certificate : config.profiles[0]?.certificate;
    const trust =
      config.role === 'gateway' ? config.listener.trust : config.profiles[0]?.trust;

    if (!cert || !SHA256_PATTERN.test(cert.fingerprintSha256.trim())) {
      errors['certificate.fingerprintSha256'] =
        'Certificate SHA-256 fingerprint must be exactly 64 hexadecimal characters.';
    }
    const roots = trust?.trustedRootFingerprints ?? [];
    if (roots.length === 0) {
      errors['trust.trustedRootFingerprints'] =
        'At least one trusted root SHA-256 fingerprint is required.';
    } else if (roots.some((fp) => !SHA256_PATTERN.test(fp.trim()))) {
      errors['trust.trustedRootFingerprints'] =
        'Every trusted root fingerprint must be exactly 64 hexadecimal characters.';
    }
  }

  if (step === 2) {
    if (config.role === 'gateway') {
      if (!config.listener.bindAddress.trim()) {
        errors['listener.bindAddress'] = 'Listener bind address is required.';
      }
      const listenerPort = resolveNumericField('listener.port', config.listener.port, numericText);
      if (!Number.isInteger(listenerPort) || listenerPort < 1 || listenerPort > 65535) {
        errors['listener.port'] = 'Listener port must be between 1 and 65535.';
      }
      if (config.listener.allowedSourceCidrs.length === 0) {
        errors['listener.allowedSourceCidrs'] = 'At least one allowed source CIDR is required.';
      } else if (config.listener.allowedSourceCidrs.some((c) => !isValidCidr(c))) {
        errors['listener.allowedSourceCidrs'] = 'All allowed source CIDRs must use valid IP/prefix notation (e.g. 10.30.0.0/24).';
      }
      const probeInterval = resolveNumericField(
        'probeIntervalSeconds',
        config.probeIntervalSeconds,
        numericText,
      );
      if (
        !Number.isInteger(probeInterval) ||
        probeInterval < 60 ||
        probeInterval > 3600
      ) {
        errors.probeIntervalSeconds = 'Probe interval must be between 60 and 3600 seconds.';
      }
    } else {
      const profile = config.profiles[0];
      if (!profile) {
        errors['profile.id'] = 'A gateway profile is required.';
      } else {
        if (!ID_PATTERN.test(profile.id)) {
          errors['profile.id'] = 'Profile ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.';
        }
        if (!profile.label.trim()) {
          errors['profile.label'] = 'Profile label is required.';
        }
        if (!profile.host.trim()) {
          errors['profile.host'] = 'Gateway host DNS or IP is required.';
        }
        const profilePort = resolveNumericField('profile.port', profile.port, numericText);
        if (!Number.isInteger(profilePort) || profilePort < 1 || profilePort > 65535) {
          errors['profile.port'] = 'Gateway port must be between 1 and 65535.';
        }
        if (!profile.expectedServerName.trim()) {
          errors['profile.expectedServerName'] = 'Expected TLS server name is required.';
        }
      }
    }
  }

  if (step === 3) {
    if (config.role === 'gateway') {
      const route = config.routes[0];
      const identity = config.identities[0];
      if (!route) {
        errors['route.id'] = 'At least one initial route is required.';
      } else {
        if (!ID_PATTERN.test(route.id)) {
          errors['route.id'] = 'Route ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.';
        }
        if (!route.label.trim()) {
          errors['route.label'] = 'Route label is required.';
        }
        if (!route.host.trim()) {
          errors['route.host'] = 'Destination SQL host is required.';
        }
        const routePort = resolveNumericField('route.port', route.port, numericText);
        if (!Number.isInteger(routePort) || routePort < 1 || routePort > 65535) {
          errors['route.port'] = 'Destination SQL port must be between 1 and 65535.';
        }
        if (route.allowedCidrs.length === 0 || route.allowedCidrs.some((c) => !isValidCidr(c))) {
          errors['route.allowedCidrs'] = 'At least one valid destination CIDR is required.';
        }
      }

      if (!identity) {
        errors['identity.id'] = 'At least one authorized client identity is required.';
      } else {
        if (!ID_PATTERN.test(identity.id)) {
          errors['identity.id'] = 'Identity ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.';
        }
        if (
          identity.fingerprints.length === 0 ||
          identity.fingerprints.some((fp) => !SHA256_PATTERN.test(fp.trim()))
        ) {
          errors['identity.fingerprints'] =
            'Provide at least one 64-character SHA-256 client certificate fingerprint.';
        }
      }
    } else {
      const mapping = config.mappings[0];
      if (!mapping) {
        errors['mapping.id'] = 'At least one initial local mapping is required.';
      } else {
        if (!ID_PATTERN.test(mapping.id)) {
          errors['mapping.id'] = 'Mapping ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.';
        }
        if (!mapping.label.trim()) {
          errors['mapping.label'] = 'Mapping label is required.';
        }
        if (!ID_PATTERN.test(mapping.routeId)) {
          errors['mapping.routeId'] = 'Remote Route ID must match ^[a-z0-9][a-z0-9_-]{0,63}$.';
        }
        const localPort = resolveNumericField('mapping.localPort', mapping.localPort, numericText);
        if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) {
          errors['mapping.localPort'] = 'Local port must be between 1 and 65535.';
        }
      }
    }
  }

  if (step === 4) {
    if (config.role === 'client' && !config.localTrustAccepted) {
      errors.localTrustAccepted =
        'You must explicitly accept the local loopback trust boundary (SEC-08) before continuing.';
    }
    if (config.role === 'gateway' && !options.gatewaySecurityReviewed) {
      errors.gatewaySecurityReviewed =
        'Confirm you have reviewed the gateway default-deny security posture before applying.';
    }
  }

  return errors;
}

export function sanitizeCandidateForApi(config: Config): Config {
  if (config.role === 'gateway') {
    const listener = {
      ...config.listener,
      certificate: {
        ...config.listener.certificate,
        fingerprintSha256: config.listener.certificate.fingerprintSha256.trim().toUpperCase(),
      },
      trust: {
        ...config.listener.trust,
        trustedRootFingerprints: config.listener.trust.trustedRootFingerprints.map((f) =>
          f.trim().toUpperCase(),
        ),
      },
      ...(config.listener.transport === 'WebSocket' ? { webSocketPath: '/tunnel/v1' as const } : {}),
    };
    if (listener.transport !== 'WebSocket') {
      delete (listener as { webSocketPath?: string }).webSocketPath;
    }
    return {
      ...config,
      listener,
      identities: config.identities.map((id) => ({
        ...id,
        fingerprints: id.fingerprints.map((f) => f.trim().toUpperCase()),
      })),
    };
  }

  return {
    ...config,
    profiles: config.profiles.map((p) => {
      const next = {
        ...p,
        certificate: {
          ...p.certificate,
          fingerprintSha256: p.certificate.fingerprintSha256.trim().toUpperCase(),
        },
        trust: {
          ...p.trust,
          trustedRootFingerprints: p.trust.trustedRootFingerprints.map((f) =>
            f.trim().toUpperCase(),
          ),
        },
        ...(p.transport === 'WebSocket' ? { webSocketPath: '/tunnel/v1' as const } : {}),
      };
      if (next.transport !== 'WebSocket') {
        delete (next as { webSocketPath?: string }).webSocketPath;
      }
      return next;
    }),
    mappings: config.mappings.map((m) => {
      const next = { ...m };
      if (!next.sqlExpectedServerName?.trim()) {
        delete next.sqlExpectedServerName;
      }
      if (!next.sqlServerSpn?.trim()) {
        delete next.sqlServerSpn;
      }
      return next;
    }),
  };
}
