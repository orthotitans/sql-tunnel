import type {
  ActionResult,
  CertificatePage,
  Config,
  ConfigSummary,
  Csrf,
  Diagnostic,
  ImportPreview,
  LogPage,
  Problem,
  RoutePage,
  SessionPage,
  Status,
} from './generated';

export class ApiProblemError extends Error {
  public readonly problem: Problem;
  public readonly httpStatus: number;

  constructor(problem: Problem, httpStatus: number) {
    super(`${problem.code}: ${problem.detail}`);
    this.name = 'ApiProblemError';
    this.problem = problem;
    this.httpStatus = httpStatus;
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

export class SqlTunnelApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private csrfToken: string | null = null;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = options.baseUrl ?? '/api/v1';
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public clearCsrf(): void {
    this.csrfToken = null;
  }

  public async ensureCsrf(signal?: AbortSignal): Promise<string> {
    if (this.csrfToken) {
      return this.csrfToken;
    }
    const { data } = await this.requestJson<Csrf>('GET', '/csrf', { signal });
    this.csrfToken = data.token;
    return data.token;
  }

  public async getStatus(signal?: AbortSignal): Promise<Status> {
    const { data } = await this.requestJson<Status>('GET', '/status', { signal });
    return data;
  }

  public async getConfigSummary(signal?: AbortSignal): Promise<ConfigSummary> {
    const { data } = await this.requestJson<ConfigSummary>('GET', '/config/summary', { signal });
    return data;
  }

  public async getConfig(signal?: AbortSignal): Promise<{ config: Config; etag: string | null }> {
    const { data, etag } = await this.requestJson<Config>('GET', '/config', { signal });
    return { config: data, etag };
  }

  public async putConfig(
    config: Config,
    ifMatch: string,
    options: { confirmProduction?: boolean; signal?: AbortSignal } = {},
  ): Promise<{ config: Config; etag: string | null }> {
    const headers: Record<string, string> = {
      'If-Match': ifMatch,
    };
    if (options.confirmProduction !== undefined) {
      headers['X-Confirm-Production'] = options.confirmProduction ? 'true' : 'false';
    }
    const { data, etag } = await this.requestJson<Config>('PUT', '/config', {
      body: config,
      headers,
      requiresCsrf: true,
      signal: options.signal,
    });
    return { config: data, etag };
  }

  public async validateConfig(config: Config, signal?: AbortSignal): Promise<ImportPreview> {
    const { data } = await this.requestJson<ImportPreview>('POST', '/config/validate', {
      body: config,
      requiresCsrf: true,
      signal,
    });
    return data;
  }

  public async listRoutes(params: { limit?: number; cursor?: string; signal?: AbortSignal } = {}): Promise<RoutePage> {
    const qs = buildQuery({ limit: params.limit, cursor: params.cursor });
    const { data } = await this.requestJson<RoutePage>('GET', `/routes${qs}`, { signal: params.signal });
    return data;
  }

  public async testRoute(id: string, signal?: AbortSignal): Promise<Diagnostic> {
    const { data } = await this.requestJson<Diagnostic>('POST', `/routes/${encodeURIComponent(id)}/test`, {
      requiresCsrf: true,
      signal,
    });
    return data;
  }

  public async drainRoute(id: string, seconds: number, signal?: AbortSignal): Promise<ActionResult> {
    const qs = buildQuery({ seconds });
    const { data } = await this.requestJson<ActionResult>('POST', `/routes/${encodeURIComponent(id)}/drain${qs}`, {
      requiresCsrf: true,
      signal,
    });
    return data;
  }

  public async listSessions(params: { limit?: number; cursor?: string; signal?: AbortSignal } = {}): Promise<SessionPage> {
    const qs = buildQuery({ limit: params.limit, cursor: params.cursor });
    const { data } = await this.requestJson<SessionPage>('GET', `/sessions${qs}`, { signal: params.signal });
    return data;
  }

  public async terminateSession(id: string, signal?: AbortSignal): Promise<ActionResult> {
    const { data } = await this.requestJson<ActionResult>('POST', `/sessions/${encodeURIComponent(id)}/terminate`, {
      requiresCsrf: true,
      signal,
    });
    return data;
  }

  public async listCertificates(params: { limit?: number; cursor?: string; signal?: AbortSignal } = {}): Promise<CertificatePage> {
    const qs = buildQuery({ limit: params.limit, cursor: params.cursor });
    const { data } = await this.requestJson<CertificatePage>('GET', `/certificates${qs}`, { signal: params.signal });
    return data;
  }

  public async listLogs(
    params: {
      limit?: number;
      cursor?: string;
      level?: string;
      routeId?: string;
      from?: string;
      to?: string;
      signal?: AbortSignal;
    } = {},
  ): Promise<LogPage> {
    const qs = buildQuery({
      limit: params.limit,
      cursor: params.cursor,
      level: params.level,
      routeId: params.routeId,
      from: params.from,
      to: params.to,
    });
    const { data } = await this.requestJson<LogPage>('GET', `/logs${qs}`, { signal: params.signal });
    return data;
  }

  public async previewImport(config: Config, signal?: AbortSignal): Promise<ImportPreview> {
    const { data } = await this.requestJson<ImportPreview>('POST', '/profiles/import-preview', {
      body: config,
      requiresCsrf: true,
      signal,
    });
    return data;
  }

  public async exportProfiles(signal?: AbortSignal): Promise<Config> {
    const { data } = await this.requestJson<Config>('GET', '/profiles/export', { signal });
    return data;
  }

  private async requestJson<T>(
    method: 'GET' | 'POST' | 'PUT',
    path: string,
    options: {
      body?: unknown;
      headers?: Record<string, string>;
      requiresCsrf?: boolean;
      signal?: AbortSignal;
    } = {},
  ): Promise<{ data: T; etag: string | null }> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...options.headers,
    };

    if (options.requiresCsrf) {
      headers['X-CSRF-Token'] = await this.ensureCsrf(options.signal);
    }

    let body: string | undefined;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.body);
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body,
      credentials: 'include',
      signal: options.signal,
    });

    if (!response.ok) {
      const text = await response.text();
      let problem: Problem;
      try {
        problem = JSON.parse(text) as Problem;
      } catch {
        problem = {
          type: 'urn:sqltunnel:error:INTERNAL_ERROR',
          title: response.statusText || 'Request failed',
          status: response.status,
          detail: text || `HTTP ${response.status}`,
          code: 'INTERNAL_ERROR',
          correlationId: '00000000-0000-0000-0000-000000000000',
        };
      }
      throw new ApiProblemError(problem, response.status);
    }

    const data = (await response.json()) as T;
    return { data, etag: response.headers.get('ETag') };
  }
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') {
      search.set(key, String(value));
    }
  }
  const str = search.toString();
  return str ? `?${str}` : '';
}
