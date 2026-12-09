import { expect, test } from '@playwright/test';
import {
  CSRF_TOKEN,
  attachRuntimeMonitor,
  createClientState,
  createGatewayState,
  startServer,
} from './fixtures';

test.describe('Sessions View (MGT-04)', () => {
  test('views live sessions, cancels via Escape, and terminates a session with X-CSRF-Token', async ({
    page,
  }) => {
    const server = await startServer(createGatewayState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');
      await page.locator('button[data-nav-tab="sessions"]').click();
      await expect(page.getByRole('heading', { name: 'Gateway Sessions' })).toBeVisible();

      const session1 = '33333333-3333-4333-8333-000000000001';
      const session2 = '33333333-3333-4333-8333-000000000002';

      await expect(page.getByTestId(`session-row-${session1}`)).toBeVisible();
      await expect(page.getByTestId(`session-row-${session2}`)).toBeVisible();
      await expect(page.getByLabel('Global session utilization')).toContainText('2 active / 100 max');

      // Non-color-only state badge verification (icon + label)
      await expect(page.getByTestId(`session-row-${session1}`)).toContainText('⇄');
      await expect(page.getByTestId(`session-row-${session1}`)).toContainText('Forwarding');

      // Filter by state
      await page.getByLabel('State').selectOption('closing');
      await expect(page.getByTestId(`session-row-${session2}`)).toBeVisible();
      await expect(page.getByTestId(`session-row-${session1}`)).toBeHidden();
      await page.getByLabel('State').selectOption('all');

      // Open terminate confirmation modal and close with Escape
      const termBtn = page.getByRole('button', { name: `Terminate session ${session1}` });
      await termBtn.click();
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();
      await expect(dialog).toContainText(session1);
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await expect(page.getByTestId(`session-row-${session1}`)).toBeVisible();

      // Reopen and confirm termination
      await termBtn.click();
      await expect(dialog).toBeVisible();
      await dialog.getByRole('button', { name: 'Confirm Terminate' }).click();
      await expect(dialog).toBeHidden();

      await expect(page.getByTestId(`session-row-${session1}`)).toBeHidden();
      await expect(page.getByTestId(`session-row-${session2}`)).toBeVisible();

      const termReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === `/sessions/${session1}/terminate`,
      );
      expect(termReq).toBeDefined();
      expect(termReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(termReq!.statusCode).toBe(200);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('operator role sees read-only session metadata without Terminate action', async ({
    page,
  }) => {
    const server = await startServer(createClientState({ canMutate: false }));
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('access-mode-badge')).toContainText('Read-Only Operator');
      await page.locator('button[data-nav-tab="sessions"]').click();
      await expect(page.getByRole('heading', { name: 'Local Sessions' })).toBeVisible();
      await expect(page.getByText(/Operator read-only mode/i)).toBeVisible();
      await expect(page.getByRole('button', { name: /Terminate session/i })).toHaveCount(0);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
