import { ApiProblemError, SqlTunnelApiClient } from '../../api/client';
import type { LogEvent, Problem } from '../../api/generated';

const SENSITIVE_KEY_PATTERN = /(password|passwd|pwd|secret|token|privatekey|connectionstring|authorization|cookie|credential)/i;
const INLINE_SECRET_PATTERN = /\b(password|pwd|secret|token)\s*=\s*[^;\s]+/gi;

export function sanitizeLogValue(value: unknown, key?: string): unknown {
  if (key && SENSITIVE_KEY_PATTERN.test(key)) {
    return '[REDACTED]';
  }
  if (typeof value === 'string') {
    return value.replace(INLINE_SECRET_PATTERN, '$1=[REDACTED]');
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeLogValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [entryKey, entryVal] of Object.entries(value)) {
      out[entryKey] = sanitizeLogValue(entryVal, entryKey);
    }
    return out;
  }
  return value;
}

export function formatSanitizedLogJson(event: LogEvent): string {
  const sanitized = sanitizeLogValue(event);
  return JSON.stringify(sanitized, null, 2);
}

export function extractCategory(event: LogEvent): string {
  const explicit = (event as LogEvent & { category?: string }).category;
  if (typeof explicit === 'string' && explicit.length > 0) {
    return explicit;
  }
  const dotIdx = event.eventId.indexOf('.');
  if (dotIdx > 0) {
    return event.eventId.slice(0, dotIdx);
  }
  const colonIdx = event.eventId.indexOf(':');
  if (colonIdx > 0) {
    return event.eventId.slice(0, colonIdx);
  }
  const dashIdx = event.eventId.indexOf('-');
  if (dashIdx > 0) {
    return event.eventId.slice(0, dashIdx);
  }
  return event.eventId;
}

export function resolveFetchAndBaseUrl(
  client: SqlTunnelApiClient,
  fetchOverride?: typeof fetch,
): { fetchImpl: typeof fetch; baseUrl: string } {
  const internal = client as unknown as { fetchImpl?: typeof fetch; baseUrl?: string };
  const fetchImpl =
    fetchOverride ??
    internal.fetchImpl ??
    globalThis.fetch.bind(globalThis);
  const baseUrl = internal.baseUrl ?? '/api/v1';
  return { fetchImpl, baseUrl };
}

export function extractFilenameFromDisposition(
  headerValue: string | null,
  fallbackFilename: string,
): string {
  if (!headerValue) return fallbackFilename;
  const match = headerValue.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i);
  if (match?.[1]) {
    const clean = match[1].replace(/[\\/:*?"<>|]/g, '_').trim();
    if (clean.length > 0) return clean;
  }
  return fallbackFilename;
}

export async function exportZipBundle(
  client: SqlTunnelApiClient,
  endpointPath: '/support/export' | '/audit/export',
  fallbackFilename: string,
  options: { fetchImpl?: typeof fetch; signal?: AbortSignal } = {},
): Promise<{ filename: string; sizeBytes: number }> {
  const token = await client.ensureCsrf(options.signal);
  const { fetchImpl, baseUrl } = resolveFetchAndBaseUrl(client, options.fetchImpl);

  const response = await fetchImpl(`${baseUrl}${endpointPath}`, {
    method: 'POST',
    headers: {
      Accept: 'application/zip, application/problem+json',
      'X-CSRF-Token': token,
    },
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
        title: response.statusText || 'Export failed',
        status: response.status,
        detail: text || `HTTP ${response.status}`,
        code: 'INTERNAL_ERROR',
        correlationId: '00000000-0000-0000-0000-000000000000',
      };
    }
    throw new ApiProblemError(problem, response.status);
  }

  const blob = await response.blob();
  const filename = extractFilenameFromDisposition(
    response.headers.get('Content-Disposition'),
    fallbackFilename,
  );

  triggerBlobDownload(blob, filename);
  return { filename, sizeBytes: blob.size };
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  if (typeof URL.createObjectURL !== 'function') {
    return;
  }
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
  if (typeof URL.revokeObjectURL === 'function') {
    URL.revokeObjectURL(url);
  }
}
