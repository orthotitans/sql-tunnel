import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build as esbuild } from 'esbuild';
import { chromium } from '@playwright/test';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_ROOT, '..', '..');
const OUTPUT_DIR = path.join(REPO_ROOT, 'docs', 'images', 'walkthrough');

const ROOT_CA_FP = '4F9C8E2A71B04D639E1F2A8C5D7B9E0134A6C8F012E4D6B89A0C2E4F6183A5C7';
const GW_CERT_FP = '7A1D9C3E5F0284B6D8E0F2A4C6E80123456789ABCDEF0123456789ABCDEF1024';
const GW_STANDBY_FP = '9B2E4F6A8C0D1E3F5A7B9C1D3E5F7A9B1C3D5E7F9A1B3C5D7E9F1A3B5C7D9E02';
const CLIENT_CERT_FP = '2C4E6F8A0B1D3E5F7A9C1E3F5B7D9F1A3C5E7A9B1D3F5A7C9E1B3D5F7A9C1E04';
const ETL_CERT_FP = '6D8F0A2C4E6F8A0B2D4F6A8C0E2F4A6B8D0F2A4C6E8A0B2D4F6A8C0E2F4A6B08';
const EXPIRED_CERT_FP = '1E3F5A7B9C1D3E5F7A9B1C3D5E7F9A1B3C5D7E9F1A3B5C7D9E1F3A5B7C9D1E00';
const CSRF_TOKEN = 'csrf-walkthrough-token-9876543210fedcba';

function makeDefaultFeatures(overrides = {}) {
  return {
    multipleGateways: true,
    webSocket: true,
    networkChangeMonitoring: true,
    ipv6: true,
    drain: true,
    routeQuota: true,
    productionProtection: true,
    certificateAlerts: true,
    profileImportExport: true,
    circuitBreaker: true,
    periodicProbes: true,
    connectionStrings: true,
    marsQualified: true,
    tray: true,
    supportBundle: true,
    offlineUpgrade: true,
    auditExport: true,
    secondaryGateway: false,
    ...overrides,
  };
}

function makeCertificates() {
  const now = Date.now();
  const isoOffset = (days) => new Date(now + days * 86_400_000).toISOString();
  return [
    {
      fingerprintSha256: GW_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=gw-east-01.corp.internal, O=Contoso Infrastructure, C=US',
      notBefore: isoOffset(-125),
      notAfter: isoOffset(240),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.1'],
      san: ['DNS:gw-east-01.corp.internal', 'IP:10.20.0.10'],
      configured: true,
    },
    {
      fingerprintSha256: CLIENT_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=dba-workstation-04.corp.internal, O=Contoso DBAs, C=US',
      notBefore: isoOffset(-185),
      notAfter: isoOffset(180),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.2'],
      san: ['DNS:dba-workstation-04.corp.internal'],
      configured: true,
    },
    {
      fingerprintSha256: GW_STANDBY_FP,
      store: 'LocalMachine',
      subject: 'CN=gw-east-01-standby.corp.internal, O=Contoso Infrastructure, C=US',
      notBefore: isoOffset(-347),
      notAfter: isoOffset(18),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.1'],
      san: ['DNS:gw-east-01-standby.corp.internal'],
      configured: false,
    },
    {
      fingerprintSha256: ETL_CERT_FP,
      store: 'CurrentUser',
      subject: 'CN=bi-etl-runner-02.corp.internal, O=Contoso Analytics, C=US',
      notBefore: isoOffset(-361),
      notAfter: isoOffset(4),
      hasAccessibleKey: true,
      eligible: true,
      eku: ['1.3.6.1.5.5.7.3.2'],
      san: ['DNS:bi-etl-runner-02.corp.internal'],
      configured: false,
    },
    {
      fingerprintSha256: EXPIRED_CERT_FP,
      store: 'LocalMachine',
      subject: 'CN=legacy-sql-gw-2025.corp.internal, O=Contoso Infrastructure, C=US',
      notBefore: isoOffset(-371),
      notAfter: isoOffset(-6),
      hasAccessibleKey: true,
      eligible: false,
      eku: ['1.3.6.1.5.5.7.3.1'],
      san: ['DNS:legacy-sql-gw-2025.corp.internal'],
      configured: false,
    },
  ];
}

function makeLogs(routeIds) {
  const baseMs = Date.parse('2026-11-24T18:15:00Z');
  const templates = [
    {
      level: 'info',
      eventId: 'tls.handshake.101',
      errorCode: null,
      msg: (r) => `mTLS 1.3 handshake completed (ALPN sqltunnel/1) for dba-workstation-04 on ${r}`,
    },
    {
      level: 'info',
      eventId: 'relay.session.201',
      errorCode: null,
      msg: (r) => `Session opened and forwarding STG1 stream to ${r}`,
    },
    {
      level: 'info',
      eventId: 'probe.target.301',
      errorCode: null,
      msg: (r) => `Periodic TCP probe succeeded for route ${r} in 9 ms`,
    },
    {
      level: 'warning',
      eventId: 'cert.expiry.401',
      errorCode: null,
      msg: () => 'Certificate CN=gw-east-01-standby.corp.internal expires in 18 days (<=30d threshold)',
    },
    {
      level: 'error',
      eventId: 'probe.target.502',
      errorCode: 'TARGET_TIMEOUT',
      msg: (r) => `TCP connect probe timed out after 10s for standby check on ${r}`,
    },
    {
      level: 'debug',
      eventId: 'policy.route.110',
      errorCode: null,
      msg: (r) => `Route grant verified for identity dba-workstation-04 -> ${r}`,
    },
  ];

  const events = [];
  for (let i = 0; i < 64; i += 1) {
    const tpl = templates[i % templates.length];
    const routeId = tpl.eventId === 'cert.expiry.401' ? null : routeIds[i % routeIds.length];
    const seqHex = (i + 1).toString(16).padStart(12, '0');
    events.push({
      timestamp: new Date(baseMs - i * 18_000).toISOString(),
      eventId: tpl.eventId,
      level: tpl.level,
      message: tpl.msg(routeId ?? 'system'),
      routeId,
      correlationId: `8b42f10a-7c3d-4e9b-9a12-${seqHex}`,
      errorCode: tpl.errorCode,
    });
  }
  return events;
}

function makeGatewayState() {
  const features = makeDefaultFeatures();
  const config = {
    schemaVersion: 1,
    revision: 7,
    instanceId: 'gw-east-01',
    management: {
      enabled: true,
      bindAddress: '127.0.0.1',
      port: 8787,
      adminGroup: 'SqlTunnelAdmins',
      operatorGroup: 'SqlTunnelOperators',
    },
    limits: {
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
    },
    logging: {
      diagnosticRetentionDays: 14,
      diagnosticFileMiB: 10,
      diagnosticFileCount: 10,
      auditRetentionDays: 90,
      auditMaxMiB: 1024,
    },
    features,
    role: 'gateway',
    listener: {
      bindAddress: '10.20.0.10',
      port: 7443,
      transport: 'TcpTls',
      allowedSourceCidrs: ['10.30.0.0/24', '10.32.4.0/24'],
      certificate: { store: 'LocalMachine', fingerprintSha256: GW_CERT_FP },
      trust: { trustedRootFingerprints: [ROOT_CA_FP], revocationMode: 'Online' },
    },
    routes: [
      {
        id: 'sql-prod-01',
        label: 'Core Ledger Primary (Prod)',
        environment: 'prod',
        host: 'sql-prod-01.corp.internal',
        port: 1433,
        allowedCidrs: ['10.20.1.0/24'],
        enabled: true,
        protected: true,
        quota: 40,
      },
      {
        id: 'sql-analytics-02',
        label: 'Analytics Warehouse (Staging)',
        environment: 'staging',
        host: 'sql-analytics-02.corp.internal',
        port: 1433,
        allowedCidrs: ['10.20.2.0/24'],
        enabled: true,
        protected: false,
        quota: 25,
      },
      {
        id: 'sql-dev-sandbox',
        label: 'Developer Sandbox SQL',
        environment: 'dev',
        host: 'sql-dev-01.corp.internal',
        port: 1433,
        allowedCidrs: ['10.20.3.0/24'],
        enabled: true,
        protected: false,
      },
    ],
    identities: [
      {
        id: 'dba-workstation-04',
        enabled: true,
        fingerprints: [CLIENT_CERT_FP],
        allowedRouteIds: ['sql-prod-01', 'sql-analytics-02', 'sql-dev-sandbox'],
      },
      {
        id: 'bi-etl-runner-02',
        enabled: true,
        fingerprints: [ETL_CERT_FP],
        allowedRouteIds: ['sql-analytics-02'],
      },
    ],
    probeIntervalSeconds: 60,
  };

  const routes = [
    {
      id: 'sql-prod-01',
      label: 'Core Ledger Primary (Prod)',
      environment: 'prod',
      enabled: true,
      listenerState: 'bound',
      reachability: 'reachable',
      lastCheckedAt: '2026-11-24T18:14:20Z',
      activeSessions: 2,
      localEndpoint: null,
      lastErrorCode: null,
      draining: false,
      drainUntil: null,
      reachabilitySource: 'probe',
      protected: true,
      quota: 40,
    },
    {
      id: 'sql-analytics-02',
      label: 'Analytics Warehouse (Staging)',
      environment: 'staging',
      enabled: true,
      listenerState: 'bound',
      reachability: 'reachable',
      lastCheckedAt: '2026-11-24T18:14:20Z',
      activeSessions: 1,
      localEndpoint: null,
      lastErrorCode: null,
      draining: false,
      drainUntil: null,
      reachabilitySource: 'probe',
      protected: false,
      quota: 25,
    },
    {
      id: 'sql-dev-sandbox',
      label: 'Developer Sandbox SQL',
      environment: 'dev',
      enabled: true,
      listenerState: 'bound',
      reachability: 'reachable',
      lastCheckedAt: '2026-11-24T18:14:20Z',
      activeSessions: 1,
      localEndpoint: null,
      lastErrorCode: null,
      draining: false,
      drainUntil: null,
      reachabilitySource: 'probe',
      protected: false,
      quota: null,
    },
  ];

  const now = Date.now();
  const sessions = [
    {
      id: '9a11c401-4e2b-4a8c-9d10-000000000101',
      correlationId: '3f22b810-1a94-4c6e-8b11-000000000101',
      routeId: 'sql-prod-01',
      identityId: 'dba-workstation-04',
      state: 'forwarding',
      startedAt: new Date(now - 942_000).toISOString(),
      bytesUp: 418_304,
      bytesDown: 12_845_056,
    },
    {
      id: '9a11c401-4e2b-4a8c-9d10-000000000102',
      correlationId: '3f22b810-1a94-4c6e-8b11-000000000102',
      routeId: 'sql-prod-01',
      identityId: 'dba-workstation-04',
      state: 'forwarding',
      startedAt: new Date(now - 315_000).toISOString(),
      bytesUp: 92_160,
      bytesDown: 2_359_296,
    },
    {
      id: '9a11c401-4e2b-4a8c-9d10-000000000103',
      correlationId: '3f22b810-1a94-4c6e-8b11-000000000103',
      routeId: 'sql-analytics-02',
      identityId: 'bi-etl-runner-02',
      state: 'forwarding',
      startedAt: new Date(now - 1_840_000).toISOString(),
      bytesUp: 1_572_864,
      bytesDown: 48_234_496,
    },
    {
      id: '9a11c401-4e2b-4a8c-9d10-000000000104',
      correlationId: '3f22b810-1a94-4c6e-8b11-000000000104',
      routeId: 'sql-dev-sandbox',
      identityId: 'dba-workstation-04',
      state: 'closing',
      startedAt: new Date(now - 45_000).toISOString(),
      bytesUp: 14_336,
      bytesDown: 98_304,
    },
  ];

  return {
    status: {
      role: 'gateway',
      version: '2.0.0',
      instanceId: 'gw-east-01',
      revision: 7,
      serviceState: 'running',
      readiness: 'ready',
      managementHealthy: true,
      auditHealthy: true,
      loggingHealthy: true,
      startedAt: '2026-11-24T12:00:00Z',
      observedAt: new Date().toISOString(),
      activeSessions: sessions.length,
      pendingSessions: 0,
      bytesUp: 2_097_664,
      bytesDown: 63_537_152,
      features,
      canMutate: true,
    },
    config,
    routes,
    sessions,
    certificates: makeCertificates(),
    logs: makeLogs(['sql-prod-01', 'sql-analytics-02', 'sql-dev-sandbox']),
    csrfToken: CSRF_TOKEN,
  };
}

function makeClientState({ initialized = true } = {}) {
  const features = makeDefaultFeatures();
  const config = initialized
    ? {
        schemaVersion: 1,
        revision: 4,
        instanceId: 'dba-workstation-04',
        management: {
          enabled: true,
          bindAddress: '127.0.0.1',
          port: 8788,
          adminGroup: 'SqlTunnelAdmins',
          operatorGroup: 'SqlTunnelOperators',
        },
        limits: {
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
        },
        logging: {
          diagnosticRetentionDays: 14,
          diagnosticFileMiB: 10,
          diagnosticFileCount: 10,
          auditRetentionDays: 90,
          auditMaxMiB: 1024,
        },
        features,
        role: 'client',
        localTrustAccepted: true,
        profiles: [
          {
            id: 'gw-east-01',
            label: 'US-East Production Gateway',
            host: 'gw-east-01.corp.internal',
            port: 7443,
            transport: 'TcpTls',
            expectedServerName: 'gw-east-01.corp.internal',
            certificate: { store: 'LocalMachine', fingerprintSha256: CLIENT_CERT_FP },
            trust: { trustedRootFingerprints: [ROOT_CA_FP], revocationMode: 'Online' },
          },
          {
            id: 'gw-west-dr',
            label: 'US-West DR Gateway (WSS)',
            host: 'gw-west-01.corp.internal',
            port: 7443,
            transport: 'WebSocket',
            expectedServerName: 'gw-west-01.corp.internal',
            certificate: { store: 'LocalMachine', fingerprintSha256: CLIENT_CERT_FP },
            trust: { trustedRootFingerprints: [ROOT_CA_FP], revocationMode: 'Online' },
            webSocketPath: '/tunnel/v1',
          },
        ],
        mappings: [
          {
            id: 'sql-prod-01',
            label: 'Core Ledger Primary (Prod)',
            environment: 'prod',
            profileId: 'gw-east-01',
            routeId: 'sql-prod-01',
            bindAddress: '127.0.0.1',
            localPort: 14331,
            enabled: true,
            sqlExpectedServerName: 'sql-prod-01.corp.internal',
            sqlServerSpn: 'MSSQLSvc/sql-prod-01.corp.internal:1433',
          },
          {
            id: 'sql-analytics-02',
            label: 'Analytics Warehouse (Staging)',
            environment: 'staging',
            profileId: 'gw-east-01',
            routeId: 'sql-analytics-02',
            bindAddress: '127.0.0.1',
            localPort: 14332,
            enabled: true,
            sqlExpectedServerName: 'sql-analytics-02.corp.internal',
            sqlServerSpn: 'MSSQLSvc/sql-analytics-02.corp.internal:1433',
          },
          {
            id: 'sql-dev-sandbox',
            label: 'Developer Sandbox SQL',
            environment: 'dev',
            profileId: 'gw-west-dr',
            routeId: 'sql-dev-sandbox',
            bindAddress: '127.0.0.1',
            localPort: 14333,
            enabled: true,
            sqlExpectedServerName: 'sql-dev-01.corp.internal',
          },
        ],
      }
    : null;

  const drainUntil = new Date(Date.now() + 240_000).toISOString();
  const routes = initialized
    ? [
        {
          id: 'sql-prod-01',
          label: 'Core Ledger Primary (Prod)',
          environment: 'prod',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T18:14:40Z',
          activeSessions: 2,
          localEndpoint: '127.0.0.1:14331',
          lastErrorCode: null,
          draining: false,
          drainUntil: null,
          reachabilitySource: 'probe',
          profileId: 'gw-east-01',
          routeId: 'sql-prod-01',
          sqlExpectedServerName: 'sql-prod-01.corp.internal',
        },
        {
          id: 'sql-analytics-02',
          label: 'Analytics Warehouse (Staging)',
          environment: 'staging',
          enabled: true,
          listenerState: 'bound',
          reachability: 'reachable',
          lastCheckedAt: '2026-11-24T18:14:40Z',
          activeSessions: 1,
          localEndpoint: '127.0.0.1:14332',
          lastErrorCode: null,
          draining: true,
          drainUntil,
          reachabilitySource: 'probe',
          profileId: 'gw-east-01',
          routeId: 'sql-analytics-02',
          sqlExpectedServerName: 'sql-analytics-02.corp.internal',
        },
        {
          id: 'sql-dev-sandbox',
          label: 'Developer Sandbox SQL',
          environment: 'dev',
          enabled: true,
          listenerState: 'bound',
          reachability: 'stale',
          lastCheckedAt: '2026-11-24T18:02:15Z',
          activeSessions: 0,
          localEndpoint: '127.0.0.1:14333',
          lastErrorCode: 'TARGET_TIMEOUT',
          draining: false,
          drainUntil: null,
          reachabilitySource: 'observed',
          profileId: 'gw-west-dr',
          routeId: 'sql-dev-sandbox',
          sqlExpectedServerName: 'sql-dev-01.corp.internal',
        },
      ]
    : [];

  const now = Date.now();
  const sessions = initialized
    ? [
        {
          id: 'c401a111-1111-4111-8111-000000000201',
          correlationId: 'd501b222-2222-4222-8222-000000000201',
          routeId: 'sql-prod-01',
          identityId: 'dba-workstation-04',
          state: 'forwarding',
          startedAt: new Date(now - 610_000).toISOString(),
          bytesUp: 312_400,
          bytesDown: 8_912_896,
        },
        {
          id: 'c401a111-1111-4111-8111-000000000202',
          correlationId: 'd501b222-2222-4222-8222-000000000202',
          routeId: 'sql-analytics-02',
          identityId: 'dba-workstation-04',
          state: 'forwarding',
          startedAt: new Date(now - 180_000).toISOString(),
          bytesUp: 45_056,
          bytesDown: 1_048_576,
        },
      ]
    : [];

  return {
    status: {
      role: 'client',
      version: '2.0.0',
      instanceId: config?.instanceId ?? 'dba-workstation-04',
      revision: config?.revision ?? 1,
      serviceState: 'running',
      readiness: initialized ? 'ready' : 'not-ready',
      managementHealthy: true,
      auditHealthy: true,
      loggingHealthy: true,
      startedAt: '2026-11-24T13:10:00Z',
      observedAt: new Date().toISOString(),
      activeSessions: sessions.length,
      pendingSessions: 0,
      bytesUp: 357_456,
      bytesDown: 9_961_472,
      features,
      canMutate: true,
    },
    config,
    routes,
    sessions,
    certificates: makeCertificates(),
    logs: makeLogs(['sql-prod-01', 'sql-analytics-02', 'sql-dev-sandbox']),
    csrfToken: CSRF_TOKEN,
    diagnosticOverrides: {
      'sql-prod-01': {
        correlationId: 'f771c309-88a1-4b5e-9c01-000000000901',
        routeId: 'sql-prod-01',
        observedAt: '2026-11-24T18:15:30Z',
        stages: [
          {
            id: 'local-listener',
            state: 'passed',
            durationMs: 2,
            code: null,
            detail: 'Local loopback listener bound on 127.0.0.1:14331.',
          },
          {
            id: 'gateway-tcp',
            state: 'passed',
            durationMs: 9,
            code: null,
            detail: 'TCP connected to gw-east-01.corp.internal:7443.',
          },
          {
            id: 'tls',
            state: 'passed',
            durationMs: 18,
            code: null,
            detail: 'Mutual TLS 1.3 handshake (ALPN sqltunnel/1) & online OCSP/CRL check passed.',
          },
          {
            id: 'authorization',
            state: 'passed',
            durationMs: 4,
            code: null,
            detail: "Identity 'dba-workstation-04' authorized for route 'sql-prod-01'.",
          },
          {
            id: 'destination-dns',
            state: 'passed',
            durationMs: 5,
            code: null,
            detail: 'Resolved sql-prod-01.corp.internal -> 10.20.1.14 (within allowed CIDR 10.20.1.0/24).',
          },
          {
            id: 'destination-tcp',
            state: 'passed',
            durationMs: 11,
            code: null,
            detail: 'TCP connect to 10.20.1.14:1433 succeeded (zero SQL login bytes transmitted).',
          },
          {
            id: 'sql-auth',
            state: 'skipped',
            durationMs: 0,
            code: null,
            detail: 'SQL Server login is intentionally never probed by tunnel diagnostics (SEC-01).',
          },
        ],
      },
    },
  };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function waitForHttpReady(url, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const check = () => {
      const req = http.get(url, (res) => {
        res.resume();
        if (res.statusCode && res.statusCode < 500) {
          resolve();
        } else if (Date.now() < deadline) {
          setTimeout(check, 200);
        } else {
          reject(new Error(`Preview server returned ${res.statusCode}`));
        }
      });
      req.on('error', () => {
        if (Date.now() < deadline) {
          setTimeout(check, 200);
        } else {
          reject(new Error(`Timed out waiting for preview server at ${url}`));
        }
      });
    };
    check();
  });
}

async function loadTestServerClass() {
  const tempBundle = path.join(os.tmpdir(), `sqltunnel-apiserver-${Date.now()}.mjs`);
  await esbuild({
    entryPoints: [path.join(WEB_ROOT, 'tests', 'e2e', 'apiServer.ts')],
    outfile: tempBundle,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    logLevel: 'silent',
  });
  const mod = await import(pathToFileURL(tempBundle).href);
  return { SqlTunnelTestServer: mod.SqlTunnelTestServer, tempBundle };
}

async function waitForPageSettled(page) {
  await page.waitForTimeout(250);
}

async function saveShot(page, fileName, options = {}) {
  const outPath = path.join(OUTPUT_DIR, fileName);
  await page.screenshot({ path: outPath, ...options });
  console.log(`Captured ${fileName}`);
}

async function captureModalCropped(page, locator, fileName, padding = 22) {
  await locator.waitFor({ state: 'visible' });
  await page.waitForTimeout(200);
  const box = await locator.boundingBox();
  if (!box) {
    throw new Error(`Missing boundingBox for ${fileName}`);
  }
  const viewport = page.viewportSize() ?? { width: 1280, height: 800 };
  const x = Math.max(0, Math.floor(box.x - padding));
  const y = Math.max(0, Math.floor(box.y - padding));
  const width = Math.min(viewport.width - x, Math.ceil(box.width + padding * 2));
  const height = Math.min(viewport.height - y, Math.ceil(box.height + padding * 2));
  await saveShot(page, fileName, { clip: { x, y, width, height } });
}

async function run() {
  const distIndex = path.join(WEB_ROOT, 'dist', 'index.html');
  try {
    await fs.access(distIndex);
  } catch {
    throw new Error(`Missing compiled UI at ${distIndex}. Run "npm run build" in src/SqlTunnel.Web first.`);
  }

  await fs.mkdir(OUTPUT_DIR, { recursive: true });

  const { SqlTunnelTestServer, tempBundle } = await loadTestServerClass();
  const previewPort = await getFreePort();
  const previewOrigin = `http://127.0.0.1:${previewPort}`;
  const viteBin = path.join(WEB_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
  const previewProc = spawn(
    process.execPath,
    [viteBin, 'preview', '--host', '127.0.0.1', '--port', String(previewPort), '--strictPort'],
    { cwd: WEB_ROOT, stdio: 'ignore', windowsHide: true },
  );

  let server = null;
  let browser = null;

  try {
    await waitForHttpReady(previewOrigin);
    server = new SqlTunnelTestServer(makeGatewayState(), previewOrigin);
    await server.start();

    browser = await chromium.launch({ headless: true });

    const newContext = async (width = 1280, height = 800, colorScheme = 'light') => {
      const ctx = await browser.newContext({
        viewport: { width, height },
        deviceScaleFactor: 2,
        colorScheme,
      });
      const page = await ctx.newPage();
      await page.addInitScript((scheme) => {
        window.localStorage.setItem('sqltunnel.theme', scheme);
      }, colorScheme);
      return { ctx, page };
    };

    // ------------------------------------------------------------------
    // PART A: Gateway Views (01, 10, 12, 13, 14a, 14b, 15)
    // ------------------------------------------------------------------
    {
      const { ctx, page } = await newContext(1280, 900, 'light');
      await page.goto(server.baseUrl);
      await page.getByTestId('connection-pill').waitFor({ state: 'visible' });
      await waitForPageSettled(page);

      // 01: Gateway Overview (Light theme - full balanced frame including Routes Status table)
      await saveShot(page, '01-gateway-overview.png', { fullPage: true });

      // 16: Gateway Routes Management View (Routes, Quotas & Protected Badges)
      await page.setViewportSize({ width: 1280, height: 860 });
      await page.locator('button[data-nav-tab="routes"]').click();
      await page.getByTestId('route-card-sql-prod-01').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '16-gateway-routes.png', { fullPage: true });

      // 10: Protected Route Typed-ID Confirmation Modal (CFG-08)
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.getByTestId('route-card-sql-prod-01').getByRole('button', { name: 'Delete' }).click();
      const protectedDialog = page.getByRole('dialog');
      await protectedDialog.locator('#protected-route-id-input').fill('sql-prod-01');
      await captureModalCropped(page, protectedDialog, '10-protected-route-confirm.png', 20);
      await page.keyboard.press('Escape');
      await protectedDialog.waitFor({ state: 'hidden' });

      // 12: Active Sessions Monitoring & Admin Termination (wide enough so Action column never clips)
      await page.setViewportSize({ width: 1480, height: 820 });
      await page.locator('button[data-nav-tab="sessions"]').click();
      await page.getByRole('heading', { name: 'Gateway Sessions' }).waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '12-sessions-live.png', { fullPage: true });

      // 13: Structured Paginated Logs + Support/Audit Export Controls
      await page.setViewportSize({ width: 1280, height: 880 });
      await page.locator('button[data-nav-tab="logs"]').click();
      await page.getByRole('heading', { name: 'Diagnostic Logs & Audit Exports' }).waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await page.getByRole('button', { name: 'Inspect JSON' }).first().click();
      await page.locator('.logs-json-pre').first().waitFor({ state: 'visible' });
      await page.waitForTimeout(150);
      await saveShot(page, '13-logs-and-exports.png');

      // 14c: Settings - Configuration, Management & Limits (top section before Feature Flags)
      await page.setViewportSize({ width: 1280, height: 860 });
      await page.locator('button[data-nav-tab="settings"]').click();
      await page.getByRole('heading', { name: 'Settings, Certificates & Profiles' }).waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '14c-settings-limits.png');

      // 14a: Settings - Configuration, Limits & Feature Flags (cleanly aligned to Feature Flags card below sticky header)
      const featuresCard = page.locator('.settings-card', { hasText: 'Feature Flags' });
      await featuresCard.waitFor({ state: 'visible' });
      await page.evaluate(() => {
        const cards = Array.from(document.querySelectorAll('.settings-card'));
        const target = cards.find((el) => el.textContent?.includes('Feature Flags'));
        const header = document.querySelector('.app-header');
        if (target) {
          const headerH = header ? header.getBoundingClientRect().height : 56;
          const y = target.getBoundingClientRect().top + window.scrollY - headerH - 16;
          window.scrollTo(0, Math.max(0, y));
        }
      });
      await page.waitForTimeout(200);
      await saveShot(page, '14a-settings-config.png');

      // 14b: Settings - Certificates Expiry Inventory (SEC-12)
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.getByRole('tab', { name: 'Certificates' }).click();
      await page.getByTestId('cert-expiry-banner').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '14b-settings-certs.png', { fullPage: true });

      // 14d: Settings - Profile Import / Export & Mandatory Diff Preview (CFG-07)
      await page.setViewportSize({ width: 1280, height: 920 });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.getByRole('tab', { name: 'Profile Import / Export' }).click();
      await page.getByRole('button', { name: 'Export Profile' }).waitFor({ state: 'visible' });
      const exportedCandidate = JSON.parse(JSON.stringify(makeGatewayState().config));
      exportedCandidate.limits.maxSessions = 120;
      exportedCandidate.probeIntervalSeconds = 90;
      await page.getByLabel('Profile JSON Candidate').fill(JSON.stringify(exportedCandidate, null, 2));
      await page.getByRole('button', { name: 'Preview Import' }).click();
      await page.getByTestId('import-diff-section').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '14d-settings-profile-import.png', { fullPage: true });

      await ctx.close();
    }

    // 15: Dark Mode Overview Showcase (Gateway)
    {
      const { ctx, page } = await newContext(1280, 900, 'dark');
      await page.goto(server.baseUrl);
      await page.getByTestId('connection-pill').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '15-dark-mode-overview.png', { fullPage: true });
      await ctx.close();
    }

    // ------------------------------------------------------------------
    // PART B: Client Operational Views (08, 09, 11)
    // ------------------------------------------------------------------
    await server.stop();
    server = new SqlTunnelTestServer(makeClientState({ initialized: true }), previewOrigin);
    await server.start();

    {
      const { ctx, page } = await newContext(1280, 900, 'light');
      await page.goto(server.baseUrl);
      await page.getByTestId('connection-pill').waitFor({ state: 'visible' });
      await waitForPageSettled(page);

      // 01b: Client Overview Dashboard
      await saveShot(page, '01b-client-overview.png', { fullPage: true });

      // 08: Client Mappings / Routes View (grouped by environment, showing reachability + draining pill)
      await page.locator('button[data-nav-tab="routes"]').click();
      await page.getByRole('heading', { name: 'Local Mappings' }).waitFor({ state: 'visible' });
      await page.getByLabel('Group by').selectOption('environment');
      await page.getByTestId('draining-pill-sql-analytics-02').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '08-client-mappings-routes.png', { fullPage: true });

      // 09: Tightly cropped Connection Strings & SSMS Helper Modal (tall viewport so all 5 boxes + Done button render unclipped)
      await page.setViewportSize({ width: 1280, height: 1380 });
      await page
        .getByTestId('route-card-sql-prod-01')
        .getByRole('button', { name: /Connection Strings/i })
        .click();
      const connDialog = page.getByRole('dialog');
      await connDialog.getByLabel('Database name').fill('CoreLedger');
      await page.waitForTimeout(200);
      await captureModalCropped(page, connDialog, '09-connection-string-helper.png', 20);
      await page.keyboard.press('Escape');
      await connDialog.waitFor({ state: 'hidden' });

      // 11: 7-Stage Interactive Diagnostics View (fullPage so all 7 stages appear cleanly)
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.locator('button[data-nav-tab="diagnostics"]').click();
      await page.getByRole('heading', { name: '7-Stage Connection Diagnostics' }).waitFor({ state: 'visible' });
      await page.getByLabel('Select Local Mapping').selectOption('sql-prod-01');
      await page.getByRole('button', { name: 'Run 7-Stage Diagnostic' }).click();
      await page.getByTestId('diag-stage-sql-auth').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '11-diagnostics-7stage.png', { fullPage: true });

      await ctx.close();
    }

    // ------------------------------------------------------------------
    // PART C: 6-Step Setup Wizard Walkthrough (02..07 on Client role)
    // ------------------------------------------------------------------
    await server.stop();
    server = new SqlTunnelTestServer(makeClientState({ initialized: false }), previewOrigin);
    await server.start();

    {
      const { ctx, page } = await newContext(1280, 820, 'light');
      await page.goto(server.baseUrl);
      await page.getByTestId('service-pill').waitFor({ state: 'visible' });
      await page.locator('button[data-nav-tab="setup"]').click();
      await page.getByTestId('wizard-step-0').waitFor({ state: 'visible' });
      // Hold subsequent background status polls during the multi-step wizard walkthrough so
      // polling refreshes do not trigger SetupWizardView's initial draft reload.
      const heldTimers = new Set();
      await page.route('**/api/v1/status', async (route) => {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 60_000);
          timer.unref?.();
          heldTimers.add(timer);
        });
        await route.continue().catch(() => {});
      });

      // 02: Step 1 (Role & Instance Basics)
      await page.getByLabel('Instance ID').fill('dba-workstation-04');
      await waitForPageSettled(page);
      await saveShot(page, '02-setup-wizard-step1-basics.png');
      await page.getByRole('button', { name: 'Next' }).click();

      // 03: Step 2 (PKI Trust Roots & Certificate - wide/tall single frame so sticky header never overlaps & table never clips)
      await page.setViewportSize({ width: 1440, height: 1160 });
      await page.getByTestId('wizard-step-1').waitFor({ state: 'visible' });
      await page.getByRole('button', { name: 'Use Certificate' }).nth(1).click();
      await page.getByLabel('Trusted Root SHA-256 Fingerprints').fill(ROOT_CA_FP);
      await waitForPageSettled(page);
      await saveShot(page, '03-setup-wizard-step2-certs.png');
      await page.getByRole('button', { name: 'Next' }).click();

      // 04: Step 3 (Gateway Profile)
      await page.setViewportSize({ width: 1280, height: 760 });
      await page.getByTestId('wizard-step-2').waitFor({ state: 'visible' });
      await page.getByLabel('Gateway Profile ID').fill('gw-east-01');
      await page.getByLabel('Profile Label').fill('US-East Production Gateway');
      await page.getByLabel('Gateway Host (DNS or IP)').fill('gw-east-01.corp.internal');
      await page.getByLabel('Expected TLS Server Name').fill('gw-east-01.corp.internal');
      await waitForPageSettled(page);
      await saveShot(page, '04-setup-wizard-step3-listener.png');
      await page.getByRole('button', { name: 'Next' }).click();

      // 05: Step 4 (Initial Local Mapping)
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.getByTestId('wizard-step-3').waitFor({ state: 'visible' });
      await page.getByLabel('Local Mapping ID').fill('sql-prod-01');
      await page.getByLabel('Mapping Label').fill('Core Ledger Primary (Prod)');
      await page.getByLabel('Environment').selectOption('prod');
      await page.getByLabel('Remote Gateway Route ID').fill('sql-prod-01');
      await page.getByLabel('Local Port').fill('14331');
      await page.getByLabel('SQL Expected Server Name (optional)').fill('sql-prod-01.corp.internal');
      await page.getByLabel('SQL Server SPN Hint (optional)').fill('MSSQLSvc/sql-prod-01.corp.internal:1433');
      await waitForPageSettled(page);
      await saveShot(page, '05-setup-wizard-step4-routes.png');
      await page.getByRole('button', { name: 'Next' }).click();

      // 06: Step 5 (Client Local Trust Acceptance disclosure)
      await page.setViewportSize({ width: 1280, height: 740 });
      await page.getByTestId('wizard-step-4').waitFor({ state: 'visible' });
      const trustCheckbox = page.getByTestId('wizard-step-4').getByRole('checkbox');
      await trustCheckbox.check();
      await waitForPageSettled(page);
      if (!(await trustCheckbox.isChecked())) {
        await trustCheckbox.check();
      }
      await saveShot(page, '06-setup-wizard-step5-trust.png');
      if (!(await trustCheckbox.isChecked())) {
        await trustCheckbox.check();
      }
      await page.getByRole('button', { name: 'Next' }).click();

      // 07: Step 6 (Pre-flight validateConfig Passed + Review & Apply)
      await page.setViewportSize({ width: 1280, height: 1020 });
      await page.getByTestId('wizard-step-5').waitFor({ state: 'visible' });
      await page.getByLabel(/Production Change Confirmation/i).check();
      await page.getByRole('button', { name: 'Validate Configuration' }).click();
      await page.getByTestId('wizard-validation-result').waitFor({ state: 'visible' });
      await waitForPageSettled(page);
      await saveShot(page, '07-setup-wizard-step6-review.png');

      for (const timer of heldTimers) {
        clearTimeout(timer);
      }
      heldTimers.clear();
      await page.unrouteAll({ behavior: 'ignoreErrors' });
      await ctx.close();
    }
  } finally {
    if (browser) {
      await browser.close();
    }
    if (server) {
      await server.stop();
    }
    previewProc.kill();
    await fs.rm(tempBundle, { force: true }).catch(() => {});
  }
}

run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
