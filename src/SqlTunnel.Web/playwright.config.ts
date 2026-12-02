import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, devices } from '@playwright/test';

const WEB_ROOT = dirname(fileURLToPath(import.meta.url));

function parsePort(raw: string, source: string): number {
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `Invalid ${source} value "${raw}": expected an integer TCP port between 1 and 65535.`,
    );
  }
  return port;
}

function findFreeEphemeralPortSync(): number {
  const probeScript = [
    "const net = require('node:net');",
    'const server = net.createServer();',
    "server.listen(0, '127.0.0.1', () => {",
    '  const addr = server.address();',
    "  if (!addr || typeof addr !== 'object') process.exit(1);",
    '  process.stdout.write(String(addr.port));',
    '  server.close(() => process.exit(0));',
    '});',
  ].join('');

  const raw = execFileSync(process.execPath, ['-e', probeScript], {
    encoding: 'utf8',
    windowsHide: true,
  }).trim();

  return parsePort(raw, 'ephemeral preview port');
}

const externalWebUrl = process.env.SQLTUNNEL_WEB_URL?.trim() || undefined;
let previewOrigin = externalWebUrl;
let previewPort: number | undefined;

if (!externalWebUrl) {
  const configuredPortRaw =
    process.env.PW_PREVIEW_PORT?.trim() || process.env.SQLTUNNEL_PREVIEW_PORT?.trim();
  previewPort = configuredPortRaw
    ? parsePort(
        configuredPortRaw,
        process.env.PW_PREVIEW_PORT ? 'PW_PREVIEW_PORT' : 'SQLTUNNEL_PREVIEW_PORT',
      )
    : findFreeEphemeralPortSync();

  previewOrigin = `http://127.0.0.1:${previewPort}`;
  // Propagate resolved preview coordinates to Playwright worker processes so workers never
  // re-probe a different port and never fall back to a shared default port.
  process.env.SQLTUNNEL_PREVIEW_PORT = String(previewPort);
  process.env.SQLTUNNEL_PREVIEW_ORIGIN = previewOrigin;
}

const viteCli = resolve(WEB_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
const previewCommand = existsSync(viteCli)
  ? `"${process.execPath}" "${viteCli}" preview --host 127.0.0.1 --port ${previewPort} --strictPort`
  : `npx vite preview --host 127.0.0.1 --port ${previewPort} --strictPort`;

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 30_000,
  expect: {
    timeout: 10_000,
  },
  reporter: 'list',
  use: {
    baseURL: previewOrigin,
    trace: 'on-first-retry',
    headless: true,
  },
  webServer: externalWebUrl
    ? undefined
    : {
        command: previewCommand,
        url: `${previewOrigin}/`,
        reuseExistingServer: false,
        timeout: 60_000,
        stdout: 'pipe',
        stderr: 'pipe',
      },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1280, height: 800 },
      },
    },
  ],
});
