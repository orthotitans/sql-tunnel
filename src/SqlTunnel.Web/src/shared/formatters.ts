/**
 * Formats a non-negative byte count into human-readable IEC units.
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

/**
 * Extracts and sanitizes a download filename from a Content-Disposition header.
 */
export function extractFilenameFromDisposition(
  headerValue: string | null,
  fallbackFilename: string,
): string {
  if (!headerValue) {
    return fallbackFilename;
  }
  const match = headerValue.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i);
  if (match?.[1]) {
    const clean = match[1].replace(/[\\/:*?"<>|]/g, '_').trim();
    if (clean.length > 0) {
      return clean;
    }
  }
  return fallbackFilename;
}

/**
 * Triggers a browser download for a Blob without leaving temporary DOM nodes behind.
 */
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
