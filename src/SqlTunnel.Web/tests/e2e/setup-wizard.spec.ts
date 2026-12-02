import { expect, test } from '@playwright/test';
import {
  CLIENT_CERT_FP,
  CSRF_TOKEN,
  ROOT_FP,
  attachRuntimeMonitor,
  createClientState,
  createGatewayState,
  startServer,
} from './fixtures';

test.describe('6-Step Setup Wizard (MGT-08)', () => {
  test('client role walks through all 6 steps, enforces localTrustAccepted gate, and commits with X-CSRF-Token and If-Match', async ({
    page,
  }) => {
    const server = await startServer(createClientState({ initialized: false }));
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('overview-empty-routes')).toBeVisible();
      await page.getByRole('button', { name: 'Launch Setup Wizard' }).click();

      // Step 1: Instance & Role Basics
      await expect(page.getByTestId('wizard-step-0')).toBeVisible();
      const instanceInput = page.getByLabel('Instance ID');
      await instanceInput.fill('INVALID ID!');
      await page.getByRole('button', { name: 'Next' }).click();
      await expect(page.getByTestId('wizard-step-0')).toBeVisible();
      await expect(page.locator('.field__error')).toContainText('Instance ID');

      await instanceInput.fill('workstation-e2e');
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 2: Trust Roots & Certificates
      await expect(page.getByTestId('wizard-step-1')).toBeVisible();
      await page.getByRole('button', { name: 'Use Certificate' }).first().click();
      await page.getByLabel('Trusted Root SHA-256 Fingerprints').fill(ROOT_FP);
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 3: Gateway Profile
      await expect(page.getByTestId('wizard-step-2')).toBeVisible();
      await page.getByLabel('Gateway Host (DNS or IP)').fill('gw-east.corp.internal');
      await page.getByLabel('Expected TLS Server Name').fill('gw-east.corp.internal');
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 4: Initial Local Mapping
      await expect(page.getByTestId('wizard-step-3')).toBeVisible();
      await page.getByLabel('Local Mapping ID').fill('sql-finance');
      await page.getByLabel('Mapping Label').fill('Finance SQL');
      await page.getByLabel('Remote Gateway Route ID').fill('sql-finance');
      await page.getByLabel('Local Port').fill('14339');
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 5: Local Trust Acceptance (SEC-08) blocks Next until checked
      await expect(page.getByTestId('wizard-step-4')).toBeVisible();
      const trustCheckbox = page.getByTestId('wizard-step-4').getByRole('checkbox');
      await expect(trustCheckbox).not.toBeChecked();
      await page.getByRole('button', { name: 'Next' }).click();

      // Blocked on Step 5
      await expect(page.getByTestId('wizard-step-4')).toBeVisible();
      await expect(page.getByTestId('wizard-step-4').getByRole('alert')).toContainText('SEC-08');

      // Check localTrustAccepted and proceed
      await trustCheckbox.check();
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 6: Validate & Apply
      await expect(page.getByTestId('wizard-step-5')).toBeVisible();
      const applyBtn = page.getByRole('button', { name: 'Apply Configuration' });
      await expect(applyBtn).toBeDisabled();

      await page.getByRole('button', { name: 'Validate Configuration' }).click();
      await expect(page.getByTestId('wizard-validation-result')).toContainText('Validation Passed');
      await expect(applyBtn).toBeEnabled();

      // Also verify going Back to uncheck localTrustAccepted blocks Apply if unchecked
      await page.getByRole('button', { name: 'Back' }).click();
      await expect(page.getByTestId('wizard-step-4')).toBeVisible();
      await page.getByTestId('wizard-step-4').getByRole('checkbox').uncheck();
      await page.getByRole('button', { name: 'Next' }).click();
      // Blocked from advancing while unchecked!
      await expect(page.getByTestId('wizard-step-4')).toBeVisible();
      await page.getByTestId('wizard-step-4').getByRole('checkbox').check();
      await page.getByRole('button', { name: 'Next' }).click();

      // Re-validate and Apply
      await page.getByRole('button', { name: 'Validate Configuration' }).click();
      await expect(applyBtn).toBeEnabled();
      await applyBtn.click();

      await expect(page.getByTestId('wizard-success-panel')).toBeVisible();
      await expect(page.getByTestId('wizard-success-panel')).toContainText(
        'Revision 2 committed cleanly',
      );
      await expect(page.getByTestId('wizard-success-panel')).toContainText('tcp:127.0.0.1,14339');

      // Verify actual HTTP requests sent X-CSRF-Token and If-Match
      const validateReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/config/validate',
      );
      expect(validateReq).toBeDefined();
      expect(validateReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(validateReq!.statusCode).toBe(200);

      const putReq = server.requests.find((r) => r.method === 'PUT' && r.path === '/config');
      expect(putReq).toBeDefined();
      expect(putReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(putReq!.headers['if-match']).toBe('"1"');
      expect(putReq!.statusCode).toBe(200);
      expect(server.state.config?.revision).toBe(2);

      // Note: initial 404 on uninitialized /config is expected on first-run; assert no uncaught page errors
      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  test('operator role sees read-only setup banner and cannot commit configuration', async ({
    page,
  }) => {
    const server = await startServer(createGatewayState({ canMutate: false }));
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('access-mode-badge')).toContainText('Read-Only Operator');
      await page.locator('button[data-nav-tab="setup"]').click();

      await expect(page.getByTestId('wizard-readonly-banner')).toBeVisible();
      // Step 1 -> Step 2
      await expect(page.getByTestId('wizard-step-0')).toBeVisible();
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 2: Select certificate & trusted root so validation passes to inspect later steps
      await expect(page.getByTestId('wizard-step-1')).toBeVisible();
      await page.getByRole('button', { name: 'Use Certificate' }).first().click();
      await page.getByLabel('Trusted Root SHA-256 Fingerprints').fill(ROOT_FP);
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 3: Gateway Listener
      await expect(page.getByTestId('wizard-step-2')).toBeVisible();
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 4: Initial Route & Identity
      await expect(page.getByTestId('wizard-step-3')).toBeVisible();
      await page.getByLabel('Authorized Client Fingerprints (SHA-256)').fill(CLIENT_CERT_FP);
      await page.getByRole('button', { name: 'Next' }).click();

      // Step 5: Security Summary
      await expect(page.getByTestId('wizard-step-4')).toBeVisible();
      await page.getByTestId('wizard-step-4').getByRole('checkbox').check();
      await page.getByRole('button', { name: 'Next' }).click();

      await expect(page.getByTestId('wizard-step-5')).toBeVisible();
      await expect(page.getByRole('button', { name: 'Validate Configuration' })).toBeDisabled();
      await expect(page.getByRole('button', { name: 'Apply Configuration' })).toBeDisabled();

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('preserves draft across dirty Cancel modal Escape/Continue and exposes aria-invalid on Step 1 errors', async ({
    page,
  }) => {
    const server = await startServer(createClientState({ initialized: false }));
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.getByRole('button', { name: 'Launch Setup Wizard' }).click();
      await expect(page.getByTestId('wizard-step-0')).toBeVisible();

      const instanceInput = page.getByLabel('Instance ID');
      await instanceInput.fill('INVALID!');
      await page.getByRole('button', { name: 'Next' }).click();
      await expect(instanceInput).toHaveAttribute('aria-invalid', 'true');
      await expect(page.locator('.field__error')).toContainText('Instance ID');

      await instanceInput.fill('workstation-draft');
      await expect(page.getByText('Unsaved Draft')).toBeVisible();

      // Cancel opens accessible ConfirmModal; Escape dismisses modal keeping draft intact
      const cancelBtn = page.getByRole('button', { name: 'Cancel', exact: true });
      await cancelBtn.click();
      const confirmDialog = page.getByRole('dialog');
      await expect(confirmDialog).toBeVisible();
      await expect(confirmDialog).toHaveAttribute('aria-modal', 'true');
      await expect(confirmDialog).toContainText('Discard setup draft?');

      await page.keyboard.press('Escape');
      await expect(confirmDialog).toBeHidden();
      await expect(cancelBtn).toBeFocused();
      await expect(instanceInput).toHaveValue('workstation-draft');

      // Continue Setup button also keeps draft intact
      await cancelBtn.click();
      await expect(confirmDialog).toBeVisible();
      await confirmDialog.getByRole('button', { name: 'Continue Setup' }).click();
      await expect(confirmDialog).toBeHidden();
      await expect(instanceInput).toHaveValue('workstation-draft');

      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
