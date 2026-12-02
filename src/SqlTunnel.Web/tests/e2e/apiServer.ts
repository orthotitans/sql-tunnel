import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { URL } from 'node:url';
import type {
  ActionResult,
  CertificateSummary,
  ClientConfig,
  Config,
  ConfigSummary,
  Diagnostic,
  ErrorCode,
  GatewayConfig,
  ImportPreview,
  LogEvent,
  Problem,
  RouteSummary,
  Session,
  Status,
} from '../../src/api/generated';

export interface RecordedApiRequest {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
  statusCode: number;
}

export interface TestServerState {
  status: Status;
  config: Config | null;
  routes: RouteSummary[];
  sessions: Session[];
  certificates: CertificateSummary[];
  logs: LogEvent[];
  csrfToken: string;
  /** Optional simulated failure on GET /status for offline/stale recovery tests. */
  statusFailureCode?: number;
  /** Optional simulated 412 conflict on the next PUT /config call. */
  injectNextPut412?: boolean;
  /** Optional custom diagnostic outcomes keyed by routeId. */
  diagnosticOverrides?: Record<string, Diagnostic | { status: number; problem: Problem }>;
  /** Optional rate-limit simulation on POST /routes/:id/test. */
  rateLimitNextTest?: boolean;
  /** Optional overrides for POST /profiles/import-preview extension fields. */
  importPreviewOverrides?: Partial<
    Pick<
      ImportPreview,
      | 'warnings'
      | 'conflicts'
      | 'addedProfileIds'
      | 'updatedProfileIds'
      | 'addedMappingIds'
      | 'updatedMappingIds'
    >
  >;
}

const UUID_1 = '11111111-1111-4111-8111-111111111111';
const SHA256_RE = /^[A-Fa-f0-9]{64}$/;
const ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function makeCorrelationId(seq: number): string {
  const tail = seq.toString(16).padStart(12, '0');
  return `aaaaaaaa-bbbb-4ccc-8ddd-${tail}`;
}

function buildMinimalZip(filename: string, contentText: string): Buffer {
  const nameBuf = Buffer.from(filename, 'utf8');
  const dataBuf = Buffer.from(contentText, 'utf8');

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0); // local file header signature
  localHeader.writeUInt16LE(20, 4); // version needed
  localHeader.writeUInt16LE(0, 6); // flags
  localHeader.writeUInt16LE(0, 8); // store (no compression)
  localHeader.writeUInt16LE(0, 10); // mod time
  localHeader.writeUInt16LE(0, 12); // mod date
  localHeader.writeUInt32LE(0, 14); // crc32 (0 ok for synthetic fixture)
  localHeader.writeUInt32LE(dataBuf.length, 18); // compressed size
  localHeader.writeUInt32LE(dataBuf.length, 22); // uncompressed size
  localHeader.writeUInt16LE(nameBuf.length, 26); // filename length
  localHeader.writeUInt16LE(0, 28); // extra length
  nameBuf.copy(localHeader, 30);

  const centralOffset = localHeader.length + dataBuf.length;
  const centralHeader = Buffer.alloc(46 + nameBuf.length);
  centralHeader.writeUInt32LE(0x02014b50, 0); // central dir header
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0, 8);
  centralHeader.writeUInt16LE(0, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(0, 16);
  centralHeader.writeUInt32LE(dataBuf.length, 20);
  centralHeader.writeUInt32LE(dataBuf.length, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42);
  nameBuf.copy(centralHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralHeader.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, dataBuf, centralHeader, eocd]);
}

function encodeCursor(offset: number): string {
  return Buffer.from(JSON.stringify({ offset }), 'utf8').toString('base64url');
}

function decodeCursor(cursor: string | null): number | null {
  if (!cursor) return 0;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as {
      offset?: unknown;
    };
    if (typeof parsed.offset === 'number' && Number.isInteger(parsed.offset) && parsed.offset >= 0) {
      return parsed.offset;
    }
    return null;
  } catch {
    return null;
  }
}

function paginate<T>(items: readonly T[], limitParam: string | null, cursorParam: string | null): {
  items: T[];
  nextCursor: string | null;
} | null {
  const limit = limitParam ? Number(limitParam) : 50;
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
    return null;
  }
  const offset = decodeCursor(cursorParam);
  if (offset === null) {
    return null;
  }
  const slice = items.slice(offset, offset + limit);
  const nextOffset = offset + slice.length;
  const nextCursor = nextOffset < items.length ? encodeCursor(nextOffset) : null;
  return { items: slice, nextCursor };
}

function validateCandidateConfig(candidate: unknown, expectedRole: 'gateway' | 'client'): {
  valid: boolean;
  fieldErrors: { field: string; message: string }[];
  normalized: Config | null;
} {
  const fieldErrors: { field: string; message: string }[] = [];
  if (!candidate || typeof candidate !== 'object') {
    return {
      valid: false,
      fieldErrors: [{ field: 'config', message: 'Configuration payload must be an object.' }],
      normalized: null,
    };
  }
  const cfg = candidate as Config;
  if (cfg.role !== expectedRole) {
    fieldErrors.push({
      field: 'role',
      message: `Role mismatch: expected '${expectedRole}', got '${String((cfg as { role?: unknown }).role)}'.`,
    });
  }
  if (!ID_RE.test(cfg.instanceId ?? '')) {
    fieldErrors.push({ field: 'instanceId', message: 'Invalid instanceId format.' });
  }
  if (cfg.features?.secondaryGateway) {
    fieldErrors.push({
      field: 'features.secondaryGateway',
      message: 'P2 secondaryGateway capability is not authorized.',
    });
  }

  if (cfg.role === 'gateway') {
    const gw = cfg as GatewayConfig;
    if (!SHA256_RE.test(gw.listener?.certificate?.fingerprintSha256 ?? '')) {
      fieldErrors.push({
        field: 'listener.certificate.fingerprintSha256',
        message: 'Must be a 64-character SHA-256 hex fingerprint.',
      });
    }
    if (!gw.listener?.trust?.trustedRootFingerprints?.length) {
      fieldErrors.push({
        field: 'listener.trust.trustedRootFingerprints',
        message: 'At least one trusted root fingerprint is required.',
      });
    }
    const seenIds = new Set<string>();
    for (const r of gw.routes ?? []) {
      if (!ID_RE.test(r.id)) {
        fieldErrors.push({ field: `routes.${r.id}.id`, message: 'Invalid route ID.' });
      }
      if (seenIds.has(r.id)) {
        fieldErrors.push({ field: `routes.${r.id}.id`, message: `Duplicate route ID '${r.id}'.` });
      }
      seenIds.add(r.id);
    }
  } else if (cfg.role === 'client') {
    const cl = cfg as ClientConfig;
    if (!cl.profiles?.length) {
      fieldErrors.push({ field: 'profiles', message: 'At least one gateway profile is required.' });
    } else {
      cl.profiles.forEach((p, idx) => {
        if (!SHA256_RE.test(p.certificate?.fingerprintSha256 ?? '')) {
          fieldErrors.push({
            field: `profiles[${idx}].certificate.fingerprintSha256`,
            message: 'Must be a 64-character SHA-256 hex fingerprint.',
          });
        }
        if (!p.trust?.trustedRootFingerprints?.length) {
          fieldErrors.push({
            field: `profiles[${idx}].trust.trustedRootFingerprints`,
            message: 'At least one trusted root fingerprint is required.',
          });
        }
      });
    }
    const seenEndpoints = new Set<string>();
    const seenIds = new Set<string>();
    for (const m of cl.mappings ?? []) {
      if (!ID_RE.test(m.id)) {
        fieldErrors.push({ field: `mappings.${m.id}.id`, message: 'Invalid mapping ID.' });
      }
      if (seenIds.has(m.id)) {
        fieldErrors.push({ field: `mappings.${m.id}.id`, message: `Duplicate mapping ID '${m.id}'.` });
      }
      seenIds.add(m.id);
      const ep = `${m.bindAddress}:${m.localPort}`;
      if (seenEndpoints.has(ep)) {
        fieldErrors.push({
          field: `mappings.${m.id}.localPort`,
          message: `Duplicate local endpoint ${ep}.`,
        });
      }
      seenEndpoints.add(ep);
    }
  }

  return {
    valid: fieldErrors.length === 0,
    fieldErrors,
    normalized: fieldErrors.length === 0 ? cfg : null,
  };
}

function syncRoutesFromConfig(config: Config, prevRoutes: RouteSummary[]): RouteSummary[] {
  const prevById = new Map(prevRoutes.map((r) => [r.id, r]));
  if (config.role === 'gateway') {
    return config.routes.map((r) => {
      const prev = prevById.get(r.id);
      return {
        id: r.id,
        label: r.label,
        environment: r.environment,
        enabled: r.enabled,
        listenerState: r.enabled ? 'bound' : 'disabled',
        reachability: prev?.reachability ?? (r.enabled ? 'reachable' : 'unknown'),
        lastCheckedAt: prev?.lastCheckedAt ?? '2026-11-24T10:00:00Z',
        activeSessions: r.enabled ? (prev?.activeSessions ?? 0) : 0,
        localEndpoint: null,
        lastErrorCode: prev?.lastErrorCode ?? null,
        draining: prev?.draining ?? false,
        drainUntil: prev?.drainUntil ?? null,
        reachabilitySource: prev?.reachabilitySource ?? 'probe',
        protected: r.protected,
        quota: r.quota ?? null,
      };
    });
  }

  return config.mappings.map((m) => {
    const prev = prevById.get(m.id);
    const hostLiteral = m.bindAddress === '::1' ? '[::1]' : m.bindAddress;
    return {
      id: m.id,
      label: m.label,
      environment: m.environment,
      enabled: m.enabled,
      listenerState: m.enabled ? 'bound' : 'disabled',
      reachability: prev?.reachability ?? (m.enabled ? 'reachable' : 'unknown'),
      lastCheckedAt: prev?.lastCheckedAt ?? '2026-11-24T10:00:00Z',
      activeSessions: m.enabled ? (prev?.activeSessions ?? 0) : 0,
      localEndpoint: m.enabled ? `${hostLiteral}:${m.localPort}` : null,
      lastErrorCode: prev?.lastErrorCode ?? null,
      draining: prev?.draining ?? false,
      drainUntil: prev?.drainUntil ?? null,
      reachabilitySource: prev?.reachabilitySource ?? 'probe',
      profileId: m.profileId,
      routeId: m.routeId,
      sqlExpectedServerName: m.sqlExpectedServerName ?? null,
    };
  });
}

const verifiedPreviewOrigins = new Set<string>();

async function verifyPreviewIsSqlTunnel(previewOrigin: string): Promise<void> {
  if (verifiedPreviewOrigins.has(previewOrigin)) {
    return;
  }
  const targetUrl = new URL('/', previewOrigin);
  const { statusCode, body } = await new Promise<{ statusCode: number; body: string }>(
    (resolve, reject) => {
      const req = http.get(targetUrl, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      });
      req.setTimeout(5_000, () => {
        req.destroy(new Error(`Timed out verifying preview server at ${previewOrigin}`));
      });
      req.on('error', reject);
    },
  );
  if (statusCode !== 200 || !body.includes('SQL Tunnel')) {
    throw new Error(
      `Preview origin ${previewOrigin} is not serving SqlTunnel.Web (status=${statusCode}). Refusing to run E2E tests against an unrelated process.`,
    );
  }
  verifiedPreviewOrigins.add(previewOrigin);
}

type ImportConflict = NonNullable<ImportPreview['conflicts']>[number];

function computeImportPreview(body: unknown, state: TestServerState): ImportPreview {
  const validation = validateCandidateConfig(body, state.status.role);
  const fieldErrors = [...validation.fieldErrors];
  const warnings: string[] = [];
  const conflicts: ImportConflict[] = fieldErrors.map((fe) => ({
    field: fe.field,
    code: 'VALIDATION_ERROR',
    message: fe.message,
  }));

  let addedProfileIds: string[] | undefined;
  let updatedProfileIds: string[] | undefined;
  let addedMappingIds: string[] | undefined;
  let updatedMappingIds: string[] | undefined;
  let candidateValid = validation.valid;
  let normalizedCandidate = validation.normalized;

  if (normalizedCandidate && normalizedCandidate.role === 'client') {
    const currentClient = state.config?.role === 'client' ? state.config : null;

    if (!normalizedCandidate.localTrustAccepted && normalizedCandidate.mappings.some((m) => m.enabled)) {
      warnings.push(
        'localTrustAccepted is false; explicit local trust acceptance is required before activating local listeners.',
      );
    }

    if (currentClient) {
      if (!currentClient.localTrustAccepted && normalizedCandidate.localTrustAccepted) {
        warnings.push(
          'Imported candidate sets localTrustAccepted=true; confirm local workstation trust policy before committing.',
        );
      }
      if (JSON.stringify(currentClient.features) !== JSON.stringify(normalizedCandidate.features)) {
        warnings.push(
          'Imported candidate modifies enabled feature flags compared to current configuration.',
        );
      }
      if (normalizedCandidate.revision !== currentClient.revision) {
        warnings.push(
          `Candidate revision (${normalizedCandidate.revision}) differs from current revision (${currentClient.revision}); commit must match current revision.`,
        );
      }

      const prevProfiles = new Map(currentClient.profiles.map((p) => [p.id, p]));
      const nextProfileIds = new Set<string>();
      addedProfileIds = [];
      updatedProfileIds = [];
      for (const p of normalizedCandidate.profiles) {
        nextProfileIds.add(p.id);
        const prev = prevProfiles.get(p.id);
        if (!prev) {
          addedProfileIds.push(p.id);
        } else if (JSON.stringify(prev) !== JSON.stringify(p)) {
          updatedProfileIds.push(p.id);
        }
      }
      for (const prevId of prevProfiles.keys()) {
        if (!nextProfileIds.has(prevId)) {
          warnings.push(
            `Existing profile '${prevId}' is omitted from imported candidate and will be removed on commit.`,
          );
        }
      }

      const prevMappings = new Map(currentClient.mappings.map((m) => [m.id, m]));
      const prevEndpointOwners = new Map(
        currentClient.mappings.map((m) => [`${m.bindAddress}:${m.localPort}`, m.id]),
      );
      const nextMappingIds = new Set<string>();
      addedMappingIds = [];
      updatedMappingIds = [];
      for (const m of normalizedCandidate.mappings) {
        nextMappingIds.add(m.id);
        const owner = prevEndpointOwners.get(`${m.bindAddress}:${m.localPort}`);
        if (owner && owner !== m.id) {
          const msg = `Incoming mapping '${m.id}' reuses local endpoint '${m.bindAddress}:${m.localPort}' currently assigned to '${owner}'.`;
          conflicts.push({
            field: `/mappings/${m.id}/localPort`,
            code: 'ENDPOINT_REASSIGNMENT',
            message: msg,
          });
          warnings.push(msg);
        }
        const prev = prevMappings.get(m.id);
        if (!prev) {
          addedMappingIds.push(m.id);
        } else if (JSON.stringify(prev) !== JSON.stringify(m)) {
          updatedMappingIds.push(m.id);
        }
      }
      for (const prevId of prevMappings.keys()) {
        if (!nextMappingIds.has(prevId)) {
          warnings.push(
            `Existing mapping '${prevId}' is omitted from imported candidate and will be removed on commit.`,
          );
        }
      }
    } else {
      addedProfileIds = normalizedCandidate.profiles.map((p) => p.id);
      addedMappingIds = normalizedCandidate.mappings.map((m) => m.id);
    }

    normalizedCandidate.profiles.forEach((p, idx) => {
      const cert = state.certificates.find(
        (c) =>
          c.store === p.certificate.store &&
          c.fingerprintSha256.toUpperCase() === p.certificate.fingerprintSha256.toUpperCase(),
      );
      if (cert && (!cert.eligible || !cert.hasAccessibleKey)) {
        const ptr = `/profiles/${idx}/certificate/fingerprintSha256`;
        const msg = `Certificate '${p.certificate.fingerprintSha256}' for profile '${p.id}' is ineligible or lacks an accessible private key.`;
        fieldErrors.push({ field: ptr, message: msg });
        conflicts.push({ field: ptr, code: 'INELIGIBLE_CERTIFICATE', message: msg });
        candidateValid = false;
      }
    });
    if (!candidateValid) {
      normalizedCandidate = null;
    }
  }

  const overrides = state.importPreviewOverrides;
  const resolvedWarnings = overrides?.warnings ?? (warnings.length > 0 ? warnings : undefined);
  const resolvedConflicts = overrides?.conflicts ?? (conflicts.length > 0 ? conflicts : undefined);
  const resolvedAddedProfiles = overrides?.addedProfileIds ?? addedProfileIds;
  const resolvedUpdatedProfiles = overrides?.updatedProfileIds ?? updatedProfileIds;
  const resolvedAddedMappings = overrides?.addedMappingIds ?? addedMappingIds;
  const resolvedUpdatedMappings = overrides?.updatedMappingIds ?? updatedMappingIds;

  return {
    valid: candidateValid,
    fieldErrors,
    candidate: normalizedCandidate,
    ...(resolvedWarnings ? { warnings: resolvedWarnings } : {}),
    ...(resolvedConflicts ? { conflicts: resolvedConflicts } : {}),
    ...(resolvedAddedProfiles ? { addedProfileIds: resolvedAddedProfiles } : {}),
    ...(resolvedUpdatedProfiles ? { updatedProfileIds: resolvedUpdatedProfiles } : {}),
    ...(resolvedAddedMappings ? { addedMappingIds: resolvedAddedMappings } : {}),
    ...(resolvedUpdatedMappings ? { updatedMappingIds: resolvedUpdatedMappings } : {}),
  };
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return undefined;
  return JSON.parse(raw) as unknown;
}

export class SqlTunnelTestServer {
  public readonly state: TestServerState;
  public readonly requests: RecordedApiRequest[] = [];
  private readonly previewOrigin: string;
  private server: http.Server | null = null;
  private seq = 1;
  private port = 0;

  constructor(initialState: TestServerState, previewOrigin?: string) {
    const resolvedOrigin =
      previewOrigin?.trim() ||
      process.env.SQLTUNNEL_WEB_URL?.trim() ||
      process.env.SQLTUNNEL_PREVIEW_ORIGIN?.trim() ||
      '';
    if (!resolvedOrigin) {
      throw new Error(
        'SqlTunnelTestServer requires an explicit previewOrigin (or SQLTUNNEL_WEB_URL / SQLTUNNEL_PREVIEW_ORIGIN).',
      );
    }
    this.state = initialState;
    this.previewOrigin = resolvedOrigin;
  }

  public get baseUrl(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  public async start(): Promise<string> {
    await verifyPreviewIsSqlTunnel(this.previewOrigin);
    this.server = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(0, '127.0.0.1', () => {
        const addr = this.server!.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
        }
        resolve();
      });
    });
    return this.baseUrl;
  }

  public async stop(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve) => {
      this.server!.close(() => resolve());
      this.server!.closeAllConnections?.();
    });
    this.server = null;
  }

  private nextCorr(): string {
    this.seq += 1;
    return makeCorrelationId(this.seq);
  }

  private sendProblem(
    res: ServerResponse,
    reqMeta: { method: string; path: string; query: string; headers: IncomingMessage['headers']; body: unknown },
    status: number,
    code: ErrorCode,
    title: string,
    detail: string,
    fieldErrors?: { field: string; message: string }[],
  ): void {
    const problem: Problem = {
      type: `urn:sqltunnel:error:${code}`,
      title,
      status,
      detail,
      code,
      correlationId: this.nextCorr(),
      ...(fieldErrors ? { fieldErrors } : {}),
    };
    this.requests.push({
      method: reqMeta.method,
      path: reqMeta.path,
      query: reqMeta.query,
      headers: reqMeta.headers,
      body: reqMeta.body,
      statusCode: status,
    });
    const payload = JSON.stringify(problem);
    res.writeHead(status, {
      'Content-Type': 'application/problem+json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(payload);
  }

  private sendJson(
    res: ServerResponse,
    reqMeta: { method: string; path: string; query: string; headers: IncomingMessage['headers']; body: unknown },
    status: number,
    data: unknown,
    extraHeaders: Record<string, string> = {},
  ): void {
    this.requests.push({
      method: reqMeta.method,
      path: reqMeta.path,
      query: reqMeta.query,
      headers: reqMeta.headers,
      body: reqMeta.body,
      statusCode: status,
    });
    const payload = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    });
    res.end(payload);
  }

  private async proxyToPreview(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const targetUrl = new URL(req.url ?? '/', this.previewOrigin);
    const headers = { ...req.headers, host: targetUrl.host };
    delete headers.connection;

    const chunks: Buffer[] = [];
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
    }
    const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : null;

    await new Promise<void>((resolve) => {
      const proxyReq = http.request(
        targetUrl,
        {
          method: req.method,
          headers: {
            ...headers,
            connection: 'close',
          },
        },
        (proxyRes) => {
          res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
          proxyRes.pipe(res);
          proxyRes.on('end', () => resolve());
        },
      );
      proxyReq.on('error', (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
        }
        res.end(`Preview proxy error: ${err.message}`);
        resolve();
      });
      if (bodyBuf) {
        proxyReq.write(bodyBuf);
      }
      proxyReq.end();
    });
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', `http://127.0.0.1:${this.port}`);
    if (!url.pathname.startsWith('/api/v1/')) {
      await this.proxyToPreview(req, res);
      return;
    }

    const method = (req.method ?? 'GET').toUpperCase();
    const apiPath = url.pathname.slice('/api/v1'.length);
    const query = url.search;

    let body: unknown = undefined;
    if (method === 'POST' || method === 'PUT') {
      try {
        body = await readJsonBody(req);
      } catch {
        this.sendProblem(
          res,
          { method, path: apiPath, query, headers: req.headers, body: undefined },
          400,
          'INVALID_REQUEST',
          'Invalid JSON',
          'Request body was not valid JSON.',
        );
        return;
      }
    }

    const reqMeta = { method, path: apiPath, query, headers: req.headers, body };

    // Origin check on mutations: must be loopback http://127.0.0.1:<port>
    const originHeader = req.headers.origin;
    if (originHeader && originHeader !== this.baseUrl) {
      this.sendProblem(
        res,
        reqMeta,
        403,
        'ORIGIN_DENIED',
        'Origin denied',
        `Untrusted Origin header: ${originHeader}`,
      );
      return;
    }

    // CSRF enforcement on every POST/PUT
    if (method === 'POST' || method === 'PUT') {
      const csrfHeader = req.headers['x-csrf-token'];
      if (typeof csrfHeader !== 'string' || csrfHeader !== this.state.csrfToken) {
        this.sendProblem(
          res,
          reqMeta,
          403,
          'ACCESS_DENIED',
          'Missing or invalid CSRF token',
          'Valid X-CSRF-Token header is required for state-changing operations.',
        );
        return;
      }
    }

    // GET /status
    if (method === 'GET' && apiPath === '/status') {
      if (this.state.statusFailureCode) {
        this.sendProblem(
          res,
          reqMeta,
          this.state.statusFailureCode,
          'INTERNAL_ERROR',
          'Management status unavailable',
          'Simulated temporary management API unavailability.',
        );
        return;
      }
      this.sendJson(res, reqMeta, 200, {
        ...this.state.status,
        observedAt: new Date().toISOString(),
        activeSessions: this.state.sessions.length,
      });
      return;
    }

    // GET /csrf
    if (method === 'GET' && apiPath === '/csrf') {
      this.sendJson(res, reqMeta, 200, { token: this.state.csrfToken });
      return;
    }

    // GET /config/summary
    if (method === 'GET' && apiPath === '/config/summary') {
      const summary: ConfigSummary = {
        role: this.state.status.role,
        revision: this.state.config?.revision ?? this.state.status.revision,
        features: this.state.status.features,
        routes: this.state.routes,
      };
      this.sendJson(res, reqMeta, 200, summary);
      return;
    }

    // GET /config
    if (method === 'GET' && apiPath === '/config') {
      if (!this.state.status.canMutate) {
        this.sendProblem(
          res,
          reqMeta,
          403,
          'ACCESS_DENIED',
          'Administrator role required',
          'Operator identity cannot read full configuration.',
        );
        return;
      }
      if (!this.state.config) {
        this.sendProblem(
          res,
          reqMeta,
          404,
          'NOT_FOUND',
          'Configuration not initialized',
          'No configuration has been committed yet.',
        );
        return;
      }
      this.sendJson(res, reqMeta, 200, this.state.config, {
        ETag: `"${this.state.config.revision}"`,
      });
      return;
    }

    // POST /config/validate
    if (method === 'POST' && apiPath === '/config/validate') {
      if (!this.state.status.canMutate) {
        this.sendProblem(
          res,
          reqMeta,
          403,
          'ACCESS_DENIED',
          'Administrator role required',
          'Operator identity cannot validate candidate configuration.',
        );
        return;
      }
      const result = validateCandidateConfig(body, this.state.status.role);
      const preview: ImportPreview = {
        valid: result.valid,
        fieldErrors: result.fieldErrors,
        candidate: result.normalized,
      };
      this.sendJson(res, reqMeta, 200, preview);
      return;
    }

    // PUT /config
    if (method === 'PUT' && apiPath === '/config') {
      if (!this.state.status.canMutate) {
        this.sendProblem(
          res,
          reqMeta,
          403,
          'ACCESS_DENIED',
          'Administrator role required',
          'Operator identity cannot commit configuration.',
        );
        return;
      }
      const ifMatch = req.headers['if-match'];
      if (typeof ifMatch !== 'string' || !/^"[0-9]+"$/.test(ifMatch)) {
        this.sendProblem(
          res,
          reqMeta,
          428,
          'PRECONDITION_REQUIRED',
          'If-Match header required',
          'Provide a quoted revision ETag in If-Match.',
        );
        return;
      }
      const currentRev = this.state.config?.revision ?? this.state.status.revision;
      if (this.state.injectNextPut412 || ifMatch !== `"${currentRev}"`) {
        this.state.injectNextPut412 = false;
        this.sendProblem(
          res,
          reqMeta,
          412,
          'REVISION_MISMATCH',
          'Revision mismatch',
          `Expected If-Match "${currentRev}", received ${ifMatch}.`,
        );
        return;
      }

      const validation = validateCandidateConfig(body, this.state.status.role);
      if (!validation.valid || !validation.normalized) {
        this.sendProblem(
          res,
          reqMeta,
          400,
          'INVALID_CONFIG',
          'Configuration validation failed',
          'One or more configuration fields are invalid.',
          validation.fieldErrors,
        );
        return;
      }

      // Check production/protected confirmation for gateway protected routes
      if (this.state.config?.role === 'gateway' && validation.normalized.role === 'gateway') {
        const prevProtected = new Map(
          this.state.config.routes.filter((r) => r.protected).map((r) => [r.id, r]),
        );
        const nextById = new Map(validation.normalized.routes.map((r) => [r.id, r]));
        let protectedTouched = false;
        for (const [id, prevR] of prevProtected.entries()) {
          const nextR = nextById.get(id);
          if (!nextR || JSON.stringify(prevR) !== JSON.stringify(nextR)) {
            protectedTouched = true;
            break;
          }
        }
        if (protectedTouched && req.headers['x-confirm-production'] !== 'true') {
          this.sendProblem(
            res,
            reqMeta,
            400,
            'INVALID_REQUEST',
            'Production confirmation required',
            'X-Confirm-Production: true is required when modifying or deleting a protected route.',
          );
          return;
        }
      }

      const nextRevision = currentRev + 1;
      const savedConfig: Config = {
        ...validation.normalized,
        revision: nextRevision,
      };
      this.state.config = savedConfig;
      this.state.status = {
        ...this.state.status,
        instanceId: savedConfig.instanceId,
        revision: nextRevision,
        features: savedConfig.features,
      };
      this.state.routes = syncRoutesFromConfig(savedConfig, this.state.routes);

      this.sendJson(res, reqMeta, 200, savedConfig, {
        ETag: `"${nextRevision}"`,
      });
      return;
    }

    // GET /routes
    if (method === 'GET' && apiPath === '/routes') {
      const page = paginate(
        this.state.routes,
        url.searchParams.get('limit'),
        url.searchParams.get('cursor'),
      );
      if (!page) {
        this.sendProblem(res, reqMeta, 400, 'INVALID_REQUEST', 'Invalid pagination', 'Invalid limit or cursor.');
        return;
      }
      this.sendJson(res, reqMeta, 200, page);
      return;
    }

    // POST /routes/:id/test
    const testMatch = /^\/routes\/([^/]+)\/test$/.exec(apiPath);
    if (method === 'POST' && testMatch) {
      const routeId = decodeURIComponent(testMatch[1]!);
      if (this.state.rateLimitNextTest) {
        this.state.rateLimitNextTest = false;
        this.sendProblem(
          res,
          reqMeta,
          429,
          'RATE_LIMITED',
          'Probe rate limited',
          'Diagnostic probe throttled for 4s before next attempt.',
        );
        return;
      }
      const route = this.state.routes.find((r) => r.id === routeId);
      if (!route) {
        this.sendProblem(res, reqMeta, 404, 'NOT_FOUND', 'Route not found', `Unknown route '${routeId}'.`);
        return;
      }
      const override = this.state.diagnosticOverrides?.[routeId];
      if (override && 'problem' in override) {
        this.sendProblem(
          res,
          reqMeta,
          override.status,
          override.problem.code,
          override.problem.title,
          override.problem.detail,
        );
        return;
      }
      const diagnostic: Diagnostic = override ?? {
        correlationId: this.nextCorr(),
        routeId,
        observedAt: new Date().toISOString(),
        stages: [
          {
            id: 'local-listener',
            state: this.state.status.role === 'gateway' ? 'skipped' : 'passed',
            durationMs: this.state.status.role === 'gateway' ? 0 : 2,
            code: null,
            detail:
              this.state.status.role === 'gateway'
                ? 'Skipped on gateway host probe.'
                : `Local listener bound at ${route.localEndpoint ?? '127.0.0.1:14331'}.`,
          },
          {
            id: 'gateway-tcp',
            state: this.state.status.role === 'gateway' ? 'skipped' : 'passed',
            durationMs: this.state.status.role === 'gateway' ? 0 : 9,
            code: null,
            detail:
              this.state.status.role === 'gateway'
                ? 'Skipped on gateway host probe.'
                : 'Connected to gateway TLS endpoint.',
          },
          {
            id: 'tls',
            state: this.state.status.role === 'gateway' ? 'skipped' : 'passed',
            durationMs: this.state.status.role === 'gateway' ? 0 : 18,
            code: null,
            detail:
              this.state.status.role === 'gateway'
                ? 'Skipped on gateway host probe.'
                : 'Mutual TLS 1.3 handshake and online revocation check passed.',
          },
          {
            id: 'authorization',
            state: this.state.status.role === 'gateway' ? 'skipped' : 'passed',
            durationMs: this.state.status.role === 'gateway' ? 0 : 4,
            code: null,
            detail:
              this.state.status.role === 'gateway'
                ? 'Skipped on gateway host probe.'
                : `Client identity authorized for route '${routeId}'.`,
          },
          {
            id: 'destination-dns',
            state: 'passed',
            durationMs: 5,
            code: null,
            detail: 'Resolved target SQL IP within allowed destination CIDRs.',
          },
          {
            id: 'destination-tcp',
            state: 'passed',
            durationMs: 11,
            code: null,
            detail: 'TCP connect to SQL target port succeeded (no SQL bytes transmitted).',
          },
          {
            id: 'sql-auth',
            state: 'skipped',
            durationMs: 0,
            code: null,
            detail: 'SQL login is intentionally not tested by diagnostics.',
          },
        ],
      };

      const hasFailure = diagnostic.stages.some((s) => s.state === 'failed');
      const failedStage = diagnostic.stages.find((s) => s.state === 'failed');
      route.lastCheckedAt = diagnostic.observedAt;
      route.reachability = hasFailure ? 'unavailable' : 'reachable';
      route.lastErrorCode = failedStage?.code ?? null;
      route.reachabilitySource = 'probe';

      this.sendJson(res, reqMeta, 200, diagnostic);
      return;
    }

    // POST /routes/:id/drain
    const drainMatch = /^\/routes\/([^/]+)\/drain$/.exec(apiPath);
    if (method === 'POST' && drainMatch) {
      if (!this.state.status.canMutate) {
        this.sendProblem(res, reqMeta, 403, 'ACCESS_DENIED', 'Admin required', 'Admin group required.');
        return;
      }
      if (!this.state.status.features.drain) {
        this.sendProblem(res, reqMeta, 409, 'FEATURE_DISABLED', 'Feature disabled', 'Drain feature flag is disabled.');
        return;
      }
      const routeId = decodeURIComponent(drainMatch[1]!);
      const seconds = Number(url.searchParams.get('seconds'));
      if (!Number.isInteger(seconds) || seconds < 1 || seconds > 3600) {
        this.sendProblem(res, reqMeta, 400, 'INVALID_REQUEST', 'Invalid drain seconds', 'seconds must be 1..3600.');
        return;
      }
      const route = this.state.routes.find((r) => r.id === routeId);
      if (!route) {
        this.sendProblem(res, reqMeta, 404, 'NOT_FOUND', 'Route not found', `Unknown route '${routeId}'.`);
        return;
      }
      route.draining = true;
      route.drainUntil = new Date(Date.now() + seconds * 1000).toISOString();
      const result: ActionResult = { correlationId: this.nextCorr(), outcome: 'accepted' };
      this.sendJson(res, reqMeta, 200, result);
      return;
    }

    // GET /sessions
    if (method === 'GET' && apiPath === '/sessions') {
      const page = paginate(
        this.state.sessions,
        url.searchParams.get('limit'),
        url.searchParams.get('cursor'),
      );
      if (!page) {
        this.sendProblem(res, reqMeta, 400, 'INVALID_REQUEST', 'Invalid pagination', 'Invalid limit or cursor.');
        return;
      }
      this.sendJson(res, reqMeta, 200, page);
      return;
    }

    // POST /sessions/:id/terminate
    const termMatch = /^\/sessions\/([^/]+)\/terminate$/.exec(apiPath);
    if (method === 'POST' && termMatch) {
      if (!this.state.status.canMutate) {
        this.sendProblem(res, reqMeta, 403, 'ACCESS_DENIED', 'Admin required', 'Admin group required.');
        return;
      }
      const sessionId = decodeURIComponent(termMatch[1]!);
      const idx = this.state.sessions.findIndex((s) => s.id === sessionId);
      if (idx === -1) {
        this.sendProblem(res, reqMeta, 404, 'NOT_FOUND', 'Session not found', `Session '${sessionId}' not found.`);
        return;
      }
      const [removed] = this.state.sessions.splice(idx, 1);
      if (removed) {
        const route = this.state.routes.find((r) => r.id === removed.routeId);
        if (route && route.activeSessions > 0) {
          route.activeSessions -= 1;
        }
      }
      this.state.status = {
        ...this.state.status,
        activeSessions: this.state.sessions.length,
      };
      const result: ActionResult = { correlationId: this.nextCorr(), outcome: 'completed' };
      this.sendJson(res, reqMeta, 200, result);
      return;
    }

    // GET /certificates
    if (method === 'GET' && apiPath === '/certificates') {
      const page = paginate(
        this.state.certificates,
        url.searchParams.get('limit'),
        url.searchParams.get('cursor'),
      );
      if (!page) {
        this.sendProblem(res, reqMeta, 400, 'INVALID_REQUEST', 'Invalid pagination', 'Invalid limit or cursor.');
        return;
      }
      this.sendJson(res, reqMeta, 200, page);
      return;
    }

    // GET /logs
    if (method === 'GET' && apiPath === '/logs') {
      const level = url.searchParams.get('level');
      const routeId = url.searchParams.get('routeId');
      const from = url.searchParams.get('from');
      const to = url.searchParams.get('to');

      const filtered = this.state.logs.filter((ev) => {
        if (level && ev.level !== level) return false;
        if (routeId && ev.routeId !== routeId) return false;
        if (from && Date.parse(ev.timestamp) < Date.parse(from)) return false;
        if (to && Date.parse(ev.timestamp) > Date.parse(to)) return false;
        return true;
      });
      const page = paginate(
        filtered,
        url.searchParams.get('limit'),
        url.searchParams.get('cursor'),
      );
      if (!page) {
        this.sendProblem(res, reqMeta, 400, 'INVALID_REQUEST', 'Invalid pagination', 'Invalid limit or cursor.');
        return;
      }
      this.sendJson(res, reqMeta, 200, page);
      return;
    }

    // POST /profiles/import-preview
    if (method === 'POST' && apiPath === '/profiles/import-preview') {
      if (!this.state.status.canMutate) {
        this.sendProblem(res, reqMeta, 403, 'ACCESS_DENIED', 'Admin required', 'Admin group required.');
        return;
      }
      if (!this.state.status.features.profileImportExport) {
        this.sendProblem(res, reqMeta, 409, 'FEATURE_DISABLED', 'Feature disabled', 'profileImportExport flag is off.');
        return;
      }
      const preview = computeImportPreview(body, this.state);
      this.sendJson(res, reqMeta, 200, preview);
      return;
    }

    // GET /profiles/export
    if (method === 'GET' && apiPath === '/profiles/export') {
      if (!this.state.status.canMutate) {
        this.sendProblem(res, reqMeta, 403, 'ACCESS_DENIED', 'Admin required', 'Admin group required.');
        return;
      }
      if (!this.state.status.features.profileImportExport) {
        this.sendProblem(res, reqMeta, 409, 'FEATURE_DISABLED', 'Feature disabled', 'profileImportExport flag is off.');
        return;
      }
      if (!this.state.config) {
        this.sendProblem(res, reqMeta, 404, 'NOT_FOUND', 'No config', 'No config initialized.');
        return;
      }
      this.sendJson(res, reqMeta, 200, this.state.config);
      return;
    }

    // POST /support/export
    if (method === 'POST' && apiPath === '/support/export') {
      if (!this.state.status.features.supportBundle) {
        this.sendProblem(res, reqMeta, 409, 'FEATURE_DISABLED', 'Feature disabled', 'supportBundle flag is off.');
        return;
      }
      const zip = buildMinimalZip(
        'support-manifest.json',
        JSON.stringify({ role: this.state.status.role, exportedAt: new Date().toISOString(), sanitized: true }),
      );
      this.requests.push({ method, path: apiPath, query, headers: req.headers, body, statusCode: 200 });
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename="sqltunnel-${this.state.status.role}-support.zip"`,
        'Content-Length': String(zip.length),
        'Cache-Control': 'no-store',
      });
      res.end(zip);
      return;
    }

    // POST /audit/export
    if (method === 'POST' && apiPath === '/audit/export') {
      if (!this.state.status.canMutate) {
        this.sendProblem(res, reqMeta, 403, 'ACCESS_DENIED', 'Admin required', 'Admin group required.');
        return;
      }
      if (!this.state.status.features.auditExport) {
        this.sendProblem(res, reqMeta, 409, 'FEATURE_DISABLED', 'Feature disabled', 'auditExport flag is off.');
        return;
      }
      const zip = buildMinimalZip(
        'audit-chain.json',
        JSON.stringify({ role: this.state.status.role, entries: 12, correlationId: UUID_1 }),
      );
      this.requests.push({ method, path: apiPath, query, headers: req.headers, body, statusCode: 200 });
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename="sqltunnel-${this.state.status.role}-audit.zip"`,
        'Content-Length': String(zip.length),
        'Cache-Control': 'no-store',
      });
      res.end(zip);
      return;
    }

    this.sendProblem(
      res,
      reqMeta,
      404,
      'NOT_FOUND',
      'Endpoint not found',
      `Unhandled API route: ${method} ${apiPath}`,
    );
  }
}
