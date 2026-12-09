/* eslint-disable */
// AUTO-GENERATED from contracts/openapi.json by scripts/generate-api-client.mjs.
// Do not edit manually. Run `npm run generate:api` to regenerate.

export interface Certificate {
  store: "LocalMachine" | "CurrentUser";
  fingerprintSha256: string;
}

export interface Trust {
  trustedRootFingerprints: readonly string[];
  revocationMode: "Online";
}

export interface Management {
  enabled: boolean;
  bindAddress: "127.0.0.1" | "::1";
  port: number;
  adminGroup: string;
  operatorGroup: string;
}

export interface Limits {
  maxSessions: number;
  maxPending: number;
  maxPerIdentity: number;
  acceptBacklog: number;
  handshakeSeconds: number;
  requestSeconds: number;
  targetConnectSeconds: number;
  clientSetupSeconds: number;
  gatewaySetupSeconds: number;
  halfCloseDrainSeconds: number;
  stopDrainSeconds: number;
  keepAliveIdleSeconds: number;
  keepAliveIntervalSeconds: number;
  keepAliveProbes: number;
}

export interface Logging {
  diagnosticRetentionDays: number;
  diagnosticFileMiB: number;
  diagnosticFileCount: number;
  auditRetentionDays: number;
  auditMaxMiB: number;
}

export interface Features {
  multipleGateways: boolean;
  webSocket: boolean;
  networkChangeMonitoring: boolean;
  ipv6: boolean;
  drain: boolean;
  routeQuota: boolean;
  productionProtection: boolean;
  certificateAlerts: boolean;
  profileImportExport: boolean;
  circuitBreaker: boolean;
  periodicProbes: boolean;
  connectionStrings: boolean;
  marsQualified: boolean;
  tray: boolean;
  supportBundle: boolean;
  offlineUpgrade: boolean;
  auditExport: boolean;
  secondaryGateway: boolean;
}

export interface GatewayConfig {
  schemaVersion: 1;
  revision: number;
  instanceId: string;
  management: Management;
  limits: Limits;
  logging: Logging;
  features: Features;
  role: "gateway";
  listener: {
    bindAddress: string;
    port: number;
    transport: "TcpTls" | "WebSocket";
    allowedSourceCidrs: readonly string[];
    certificate: Certificate;
    trust: Trust;
    webSocketPath?: "/tunnel/v1";
  };
  routes: readonly ({
    id: string;
    label: string;
    environment: "dev" | "test" | "staging" | "prod" | "other";
    host: string;
    port: number;
    allowedCidrs: readonly string[];
    enabled: boolean;
    protected: boolean;
    quota?: number;
  })[];
  identities: readonly {
    id: string;
    enabled: boolean;
    fingerprints: readonly string[];
    allowedRouteIds: readonly string[];
  }[];
  probeIntervalSeconds: number;
}

export interface ClientConfig {
  schemaVersion: 1;
  revision: number;
  instanceId: string;
  management: Management;
  limits: Limits;
  logging: Logging;
  features: Features;
  role: "client";
  localTrustAccepted: boolean;
  profiles: readonly ({
    id: string;
    label: string;
    host: string;
    port: number;
    transport: "TcpTls" | "WebSocket";
    expectedServerName: string;
    certificate: Certificate;
    trust: Trust;
    webSocketPath?: "/tunnel/v1";
  })[];
  mappings: readonly ({
    id: string;
    label: string;
    environment: "dev" | "test" | "staging" | "prod" | "other";
    profileId: string;
    routeId: string;
    bindAddress: "127.0.0.1" | "::1";
    localPort: number;
    enabled: boolean;
    sqlExpectedServerName?: string;
    sqlServerSpn?: string;
    secondaryProfileId?: string;
  })[];
}

export type Config = GatewayConfig | ClientConfig;

export type ErrorCode = "INVALID_CONFIG" | "INVALID_REQUEST" | "AUTH_REQUIRED" | "ACCESS_DENIED" | "ORIGIN_DENIED" | "NOT_FOUND" | "CONFLICT" | "REVISION_MISMATCH" | "PRECONDITION_REQUIRED" | "RATE_LIMITED" | "FEATURE_DISABLED" | "BIND_FAILED" | "GATEWAY_UNREACHABLE" | "TLS_VALIDATION_FAILED" | "ROUTE_DENIED" | "DNS_FAILED" | "TARGET_POLICY_FAILED" | "TARGET_REFUSED" | "TARGET_TIMEOUT" | "TARGET_UNAVAILABLE" | "CAPACITY_EXCEEDED" | "CIRCUIT_OPEN" | "PROTOCOL_UNSUPPORTED" | "PROTOCOL_INVALID" | "AUDIT_UNAVAILABLE" | "ROLLBACK_FAILED" | "INTERNAL_ERROR";

export interface Problem {
  type: string;
  title: string;
  status: number;
  detail: string;
  code: ErrorCode;
  correlationId: string;
  fieldErrors?: readonly {
    field: string;
    message: string;
  }[];
}

export interface Status {
  role: "gateway" | "client";
  version: string;
  instanceId: string;
  revision: number;
  serviceState: "starting" | "running" | "degraded" | "stopping" | "stopped";
  readiness: "ready" | "degraded" | "not-ready";
  managementHealthy: boolean;
  auditHealthy: boolean;
  loggingHealthy: boolean;
  startedAt: string;
  observedAt: string;
  activeSessions: number;
  pendingSessions: number;
  bytesUp: number;
  bytesDown: number;
  features: Features;
  canMutate: boolean;
}

export interface RouteSummary {
  id: string;
  label: string;
  environment: "dev" | "test" | "staging" | "prod" | "other";
  enabled: boolean;
  listenerState: "bound" | "disabled" | "bind-failed" | "starting";
  reachability: "unknown" | "reachable" | "unavailable" | "denied" | "stale" | "circuit-open";
  lastCheckedAt: string | null;
  activeSessions: number;
  localEndpoint: string | null;
  lastErrorCode: ErrorCode | null;
  draining?: boolean;
  drainUntil?: string | null;
  reachabilitySource?: "probe" | "observed" | "none" | null;
  profileId?: string | null;
  routeId?: string | null;
  protected?: boolean;
  quota?: number | null;
  sqlExpectedServerName?: string | null;
}

export interface Session {
  id: string;
  correlationId: string;
  routeId: string;
  identityId: string | null;
  state: "connecting" | "forwarding" | "closing";
  startedAt: string;
  bytesUp: number;
  bytesDown: number;
}

export interface LogEvent {
  timestamp: string;
  eventId: string;
  level: "debug" | "info" | "warning" | "error" | "critical";
  message: string;
  routeId: string | null;
  correlationId: string | null;
  errorCode: ErrorCode | null;
}

export interface CertificateSummary {
  fingerprintSha256: string;
  store: "LocalMachine" | "CurrentUser";
  subject: string;
  notBefore: string;
  notAfter: string;
  hasAccessibleKey: boolean;
  eligible: boolean;
  eku?: readonly string[];
  san?: readonly string[];
  configured?: boolean;
}

export interface Diagnostic {
  correlationId: string;
  routeId: string;
  observedAt: string;
  stages: readonly ({
    id: "local-listener" | "gateway-tcp" | "tls" | "authorization" | "destination-dns" | "destination-tcp" | "sql-auth";
    state: "passed" | "failed" | "skipped" | "unknown";
    durationMs: number;
    code: ErrorCode | null;
    detail: string;
  })[];
}

export interface Csrf {
  token: string;
}

export interface ConfigSummary {
  role: "gateway" | "client";
  revision: number;
  features: Features;
  routes: readonly RouteSummary[];
}

export interface ActionResult {
  correlationId: string;
  outcome: "accepted" | "completed";
}

export interface ImportPreview {
  valid: boolean;
  fieldErrors: readonly {
    field: string;
    message: string;
  }[];
  candidate: Config | null;
  warnings?: readonly string[];
  conflicts?: readonly {
    field: string;
    code: string;
    message: string;
  }[];
  addedProfileIds?: readonly string[];
  updatedProfileIds?: readonly string[];
  addedMappingIds?: readonly string[];
  updatedMappingIds?: readonly string[];
}

export interface RoutePage {
  items: readonly RouteSummary[];
  nextCursor: string | null;
}

export interface SessionPage {
  items: readonly Session[];
  nextCursor: string | null;
}

export interface LogPage {
  items: readonly LogEvent[];
  nextCursor: string | null;
}

export interface CertificatePage {
  items: readonly CertificateSummary[];
  nextCursor: string | null;
}

export const API_OPERATIONS = {
  "getStatus": {
    "method": "GET",
    "path": "/status",
    "role": "operator",
    "requiredFeature": null
  },
  "getCsrf": {
    "method": "GET",
    "path": "/csrf",
    "role": "operator",
    "requiredFeature": null
  },
  "getConfigSummary": {
    "method": "GET",
    "path": "/config/summary",
    "role": "operator",
    "requiredFeature": null
  },
  "getConfig": {
    "method": "GET",
    "path": "/config",
    "role": "admin",
    "requiredFeature": null
  },
  "putConfig": {
    "method": "PUT",
    "path": "/config",
    "role": "admin",
    "requiredFeature": null
  },
  "validateConfig": {
    "method": "POST",
    "path": "/config/validate",
    "role": "admin",
    "requiredFeature": null
  },
  "listRoutes": {
    "method": "GET",
    "path": "/routes",
    "role": "operator",
    "requiredFeature": null
  },
  "testRoute": {
    "method": "POST",
    "path": "/routes/{id}/test",
    "role": "operator",
    "requiredFeature": null
  },
  "drainRoute": {
    "method": "POST",
    "path": "/routes/{id}/drain",
    "role": "admin",
    "requiredFeature": "drain"
  },
  "listSessions": {
    "method": "GET",
    "path": "/sessions",
    "role": "operator",
    "requiredFeature": null
  },
  "terminateSession": {
    "method": "POST",
    "path": "/sessions/{id}/terminate",
    "role": "admin",
    "requiredFeature": null
  },
  "listCertificates": {
    "method": "GET",
    "path": "/certificates",
    "role": "operator",
    "requiredFeature": null
  },
  "listLogs": {
    "method": "GET",
    "path": "/logs",
    "role": "operator",
    "requiredFeature": null
  },
  "previewImport": {
    "method": "POST",
    "path": "/profiles/import-preview",
    "role": "admin",
    "requiredFeature": "profileImportExport"
  },
  "exportProfiles": {
    "method": "GET",
    "path": "/profiles/export",
    "role": "admin",
    "requiredFeature": "profileImportExport"
  },
  "exportSupport": {
    "method": "POST",
    "path": "/support/export",
    "role": "operator",
    "requiredFeature": "supportBundle"
  },
  "exportAudit": {
    "method": "POST",
    "path": "/audit/export",
    "role": "admin",
    "requiredFeature": "auditExport"
  }
} as const;

export type ApiOperationId = keyof typeof API_OPERATIONS;
