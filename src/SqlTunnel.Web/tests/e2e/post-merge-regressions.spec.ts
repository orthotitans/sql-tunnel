import { expect, test } from '@playwright/test';
import {
  attachRuntimeMonitor,
  createClientState,
  startServer,
} from './fixtures';

test.describe('Post-Merge Coordinator UI & Accessibility Regressions (WEB-001..003, A11Y-001)', () => {
  test('retains Setup Wizard draft across live /status polling cycles (WEB-001)', async ({ page }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="setup"]').click();
      await expect(page.getByTestId('wizard-step-0')).toBeVisible();

      const instanceInput = page.getByLabel('Instance ID');
      await expect(instanceInput).toHaveValue('workstation-01');
      await instanceInput.fill('workstation-poll-retention');
      const statusCallsBefore = server.requests.filter(
        (r) => r.method === 'GET' && r.path === '/status',
      ).length;

      await expect
        .poll(
          () =>
            server.requests.filter((r) => r.method === 'GET' && r.path === '/status').length -
            statusCallsBefore,
          { timeout: 10_000 },
        )
        .toBeGreaterThanOrEqual(1);

      await expect(instanceInput).toHaveValue('workstation-poll-retention');
      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('renders bracketed IPv6 SSMS endpoint in Overview, validates RouteFormModal a11y + Escape dialog, validates Logs UTC filters, and rejects >1 MiB import files', async ({
    page,
  }) => {
    const state = createClientState();
    if (state.routes[0]) {
      state.routes[0].localEndpoint = '[::1]:14331';
    }
    if (state.config && state.config.role === 'client' && state.config.mappings[0]) {
      state.config.mappings[0].bindAddress = '::1';
    }

    const server = await startServer(state);
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);

      // WEB-002: IPv6 loopback endpoint formatted consistently as tcp:[::1],14331 in Overview
      await expect(page.getByRole('button', { name: /tcp:\[::1\],14331/i })).toBeVisible();

      // A11Y-001: RouteFormModal validation linkage (aria-invalid + aria-describedby) + Escape confirm guard
      await page.locator('button[data-nav-tab="routes"]').click();
      await expect(page.getByRole('heading', { name: 'Local Mappings' })).toBeVisible();
      await page.getByRole('button', { name: 'Add Mapping' }).click();

      const formDialog = page.getByRole('dialog');
      await expect(formDialog).toBeVisible();
      const idInput = formDialog.getByLabel('Mapping ID');
      await idInput.fill('BAD ID!');
      await expect(formDialog.getByRole('button', { name: 'Create Mapping' })).toBeDisabled();

      await expect(idInput).toHaveAttribute('aria-invalid', 'true');
      const describedBy = await idInput.getAttribute('aria-describedby');
      expect(describedBy).toBeTruthy();
      await expect(formDialog.locator(`#${describedBy}`)).toBeVisible();

      await idInput.focus();
      await page.keyboard.press('Escape');
      const discardDialog = page.getByRole('alertdialog');
      await expect(discardDialog).toBeVisible();
      const keepEditingBtn = discardDialog.getByRole('button', { name: 'Keep Editing' });
      await expect(keepEditingBtn).toBeFocused();
      await keepEditingBtn.click();
      await expect(discardDialog).toBeHidden();
      await expect(formDialog).toBeVisible();
      await expect(idInput).toBeFocused();

      await page.keyboard.press('Escape');
      await expect(discardDialog).toBeVisible();
      await discardDialog.getByRole('button', { name: 'Discard Changes' }).click();
      await expect(formDialog).toBeHidden();

      // WEB-003 (Logs): From (UTC) / To (UTC) validation and query transmission
      await page.locator('button[data-nav-tab="logs"]').click();
      await expect(page.getByLabel('From (UTC)')).toBeVisible();

      await page.getByLabel('From (UTC)').fill('not-a-timestamp');
      await page.getByRole('button', { name: 'Apply Filters' }).click();
      await expect(page.getByTestId('logs-filter-error')).toBeVisible();
      expect(
        server.requests.some((r) => r.path === '/logs' && r.query.includes('not-a-timestamp')),
      ).toBe(false);

      await page.getByLabel('From (UTC)').fill('2026-11-24T09:50:00Z');
      await page.getByLabel('To (UTC)').fill('2026-11-24T10:00:00Z');
      await page.getByRole('button', { name: 'Apply Filters' }).click();
      await expect
        .poll(() =>
          server.requests.some(
            (r) =>
              r.path === '/logs' &&
              r.query.includes('from=2026-11-24T09%3A50%3A00Z') &&
              r.query.includes('to=2026-11-24T10%3A00%3A00Z'),
          ),
        )
        .toBe(true);

      // WEB-003 (Settings): Reject > 1 MiB uploaded profile JSON file before reading/parsing
      await page.locator('button[data-nav-tab="settings"]').click();
      await page.getByRole('tab', { name: 'Profile Import / Export' }).click();
      const oversizedPayload = Buffer.alloc(1024 * 1024 + 64, ' ');
      await page.locator('#profile-import-file').setInputFiles({
        name: 'oversized-profile.json',
        mimeType: 'application/json',
        buffer: oversizedPayload,
      });
      await expect(page.getByTestId('profile-import-file-error')).toContainText('1 MiB');

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
