import { SqlTunnelApiClient } from '../../api/client';
import type { LogEvent } from '../../api/generated';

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
  options: { signal?: AbortSignal } = {},
): Promise<{ filename: string; sizeBytes: number }> {
  const result =
    endpointPath === '/support/export'
      ? await client.exportSupport(options.signal, fallbackFilename)
      : await client.exportAudit(options.signal, fallbackFilename);

  triggerBlobDownload(result.blob, result.filename);
  return { filename: result.filename, sizeBytes: result.sizeBytes };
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
