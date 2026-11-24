import { expect, test } from '@playwright/test';
import {
  CSRF_TOKEN,
  attachRuntimeMonitor,
  createClientState,
  startServer,
} from './fixtures';

test.describe('Logs Filtering, Cursor Pagination & Bundle Exports (MGT-05, OBS-05, SEC-10)', () => {
  test('filters logs, paginates via opaque cursor, inspects sanitized JSON, and downloads support & audit ZIP bundles', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="logs"]').click();
      await expect(page.getByRole('heading', { name: 'Diagnostic Logs & Audit Exports' })).toBeVisible();

      // Page 1 shows 50 events out of 65
      await expect(page.getByText('Page 1 (50 shown)')).toBeVisible();
      const nextBtn = page.getByRole('button', { name: 'Next' });
      const prevBtn = page.getByRole('button', { name: 'Previous' });
      await expect(prevBtn).toBeDisabled();
      await expect(nextBtn).toBeEnabled();

      // Paginate via opaque cursor to Page 2 (15 events)
      await nextBtn.click();
      await expect(page.getByText('Page 2 (15 shown)')).toBeVisible();
      await expect(prevBtn).toBeEnabled();
      await expect(nextBtn).toBeDisabled();

      const cursorReq = server.requests.find(
        (r) => r.method === 'GET' && r.path === '/logs' && r.query.includes('cursor='),
      );
      expect(cursorReq).toBeDefined();

      // Go back to Page 1
      await prevBtn.click();
      await expect(page.getByText('Page 1 (50 shown)')).toBeVisible();

      // Filter by severity level = error
      await page.getByLabel('Severity Level').selectOption('error');
      await expect(page.getByText(/Page 1 \(13 shown\)/)).toBeVisible();
      const levelReq = server.requests.find(
        (r) => r.method === 'GET' && r.path === '/logs' && r.query.includes('level=error'),
      );
      expect(levelReq).toBeDefined();

      // Inspect JSON row
      await page.getByRole('button', { name: 'Inspect JSON' }).first().click();
      const pre = page.locator('.logs-json-pre').first();
      await expect(pre).toBeVisible();
      const jsonText = await pre.innerText();
      expect(jsonText).toContain('"level": "error"');
      expect(jsonText).not.toMatch(/password\s*=\s*[^[\s]/i);

      // Clear filters
      await page.getByRole('button', { name: 'Clear' }).click();
      await expect(page.getByText('Page 1 (50 shown)')).toBeVisible();

      // Download Support Bundle (OBS-05)
      const [supportDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Export Support Bundle' }).click(),
      ]);
      expect(supportDownload.suggestedFilename()).toBe('sqltunnel-client-support.zip');
      const supportStream = await supportDownload.createReadStream();
      const supportChunks: Buffer[] = [];
      for await (const chunk of supportStream) {
        supportChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const supportBytes = Buffer.concat(supportChunks);
      expect(supportBytes.subarray(0, 2).toString('utf8')).toBe('PK');

      const supportReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/support/export',
      );
      expect(supportReq).toBeDefined();
      expect(supportReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      // Download Audit Bundle (SEC-10)
      const [auditDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Export Audit Bundle' }).click(),
      ]);
      expect(auditDownload.suggestedFilename()).toBe('sqltunnel-client-audit.zip');
      const auditReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/audit/export',
      );
      expect(auditReq).toBeDefined();
      expect(auditReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
