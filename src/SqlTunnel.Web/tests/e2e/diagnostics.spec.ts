import { expect, test } from '@playwright/test';
import {
  CSRF_TOKEN,
  attachRuntimeMonitor,
  createClientState,
  startServer,
} from './fixtures';

const ORDERED_STAGE_IDS = [
  'local-listener',
  'gateway-tcp',
  'tls',
  'authorization',
  'destination-dns',
  'destination-tcp',
  'sql-auth',
] as const;

test.describe('7-Stage Diagnostics View (REL-04)', () => {
  test('runs 7-stage probe on client route and renders non-color-only badges and timings', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="diagnostics"]').click();
      await expect(page.getByRole('heading', { name: '7-Stage Connection Diagnostics' })).toBeVisible();

      await page.getByLabel('Select Local Mapping').selectOption('sql-dev');
      await page.getByRole('button', { name: 'Run 7-Stage Diagnostic' }).click();

      const stageItems = page.locator('ol[aria-label="Diagnostic stages"] > li');
      await expect(stageItems).toHaveCount(7);

      for (let i = 0; i < ORDERED_STAGE_IDS.length; i += 1) {
        const id = ORDERED_STAGE_IDS[i]!;
        const stageEl = page.getByTestId(`diag-stage-${id}`);
        await expect(stageEl).toBeVisible();
        await expect(stageEl).toContainText(`Stage ${i + 1}:`);
        await expect(stageEl.locator('.diag-latency')).toContainText(/\d+ ms/);
        if (id === 'sql-auth') {
          await expect(stageEl.locator('.diag-badge')).toContainText('—');
          await expect(stageEl.locator('.diag-badge')).toContainText('Skipped');
        } else {
          await expect(stageEl.locator('.diag-badge')).toContainText('✓');
          await expect(stageEl.locator('.diag-badge')).toContainText('Passed');
        }
      }

      const testReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/routes/sql-dev/test',
      );
      expect(testReq).toBeDefined();
      expect(testReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(testReq!.statusCode).toBe(200);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('renders failed stage remediation guidance and handles 429 rate-limit countdown', async ({
    page,
  }) => {
    const state = createClientState();
    state.diagnosticOverrides = {
      'sql-prod': {
        correlationId: '99999999-9999-4999-8999-999999999999',
        routeId: 'sql-prod',
        observedAt: '2026-11-24T10:05:00Z',
        stages: [
          { id: 'local-listener', state: 'passed', durationMs: 2, code: null, detail: 'Bound.' },
          { id: 'gateway-tcp', state: 'passed', durationMs: 8, code: null, detail: 'Connected.' },
          { id: 'tls', state: 'passed', durationMs: 14, code: null, detail: 'mTLS valid.' },
          { id: 'authorization', state: 'passed', durationMs: 3, code: null, detail: 'Granted.' },
          { id: 'destination-dns', state: 'passed', durationMs: 5, code: null, detail: 'Resolved.' },
          {
            id: 'destination-tcp',
            state: 'failed',
            durationMs: 25,
            code: 'TARGET_REFUSED',
            detail: 'Connection refused by SQL target port 1433.',
          },
          {
            id: 'sql-auth',
            state: 'skipped',
            durationMs: 0,
            code: null,
            detail: 'Not tested.',
          },
        ],
      },
    };
    const server = await startServer(state);
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="diagnostics"]').click();
      await page.getByLabel('Select Local Mapping').selectOption('sql-prod');
      await page.getByRole('button', { name: 'Run 7-Stage Diagnostic' }).click();

      const failedStage = page.getByTestId('diag-stage-destination-tcp');
      await expect(failedStage.locator('.diag-badge')).toContainText('✕');
      await expect(failedStage.locator('.diag-badge')).toContainText('Failed');
      await expect(failedStage.locator('.diag-error-code')).toContainText('TARGET_REFUSED');
      await expect(failedStage.locator('.diag-remediation')).toContainText('SQL Server TCP/IP');

      // Trigger 429 rate-limit response on next probe
      server.state.rateLimitNextTest = true;
      await page.getByRole('button', { name: 'Run 7-Stage Diagnostic' }).click();
      await expect(page.getByRole('alert')).toContainText('[RATE LIMITED]');
      await expect(page.getByRole('button', { name: /Retry in \d+s/ })).toBeDisabled();

      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
