import { expect, test } from '@playwright/test';
import {
  CSRF_TOKEN,
  attachRuntimeMonitor,
  createClientState,
  createGatewayState,
  startServer,
} from './fixtures';

test.describe('Routes, Mappings, Protected Confirmations, Drain & Connection Strings', () => {
  test('client role filters/groups mappings, creates/edits mapping, and verifies Encrypt=True;TrustServerCertificate=False connection strings', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="routes"]').click();
      await expect(page.getByRole('heading', { name: 'Local Mappings' })).toBeVisible();

      // Filter by search & reachability
      await page.getByLabel('Search').fill('Ledger');
      await expect(page.getByTestId('route-card-sql-prod')).toBeVisible();
      await expect(page.getByTestId('route-card-sql-dev')).toBeHidden();

      await page.getByLabel('Search').fill('');
      await page.getByLabel('Reachability').selectOption('reachable');
      await expect(page.getByTestId('route-card-sql-dev')).toBeVisible();
      await expect(page.getByTestId('route-card-sql-prod')).toBeHidden();

      await page.getByLabel('Reachability').selectOption('all');
      await page.getByLabel('Group by').selectOption('environment');
      await expect(page.getByRole('heading', { name: /Environment: dev/i })).toBeVisible();
      await expect(page.getByRole('heading', { name: /Environment: prod/i })).toBeVisible();
      await page.getByLabel('Group by').selectOption('none');

      // Create a new client mapping
      await page.getByRole('button', { name: 'Add Mapping' }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();

      await dialog.getByLabel('Mapping ID').fill('sql-bi');
      await dialog.getByLabel('Label').fill('SQL BI Warehouse');
      await dialog.getByLabel('Environment').selectOption('staging');
      await dialog.getByLabel('Remote Route ID').fill('sql-bi');
      await dialog.getByLabel('Local Port').fill('14335');
      await dialog.getByLabel('SQL Expected Server Name (optional)').fill('sql-bi.corp.internal');
      await dialog.getByLabel('SQL Server SPN Hint (optional)').fill('MSSQLSvc/sql-bi.corp.internal:1433');
      await dialog.getByRole('button', { name: 'Create Mapping' }).click();

      await expect(dialog).toBeHidden();
      await expect(page.getByTestId('route-card-sql-bi')).toBeVisible();

      // Edit the created mapping (verifying incremented If-Match revision)
      await page.getByTestId('route-card-sql-bi').getByRole('button', { name: 'Edit' }).click();
      await expect(dialog).toBeVisible();
      await dialog.getByLabel('Label').fill('SQL BI Warehouse Updated');
      await dialog.getByRole('button', { name: 'Save Mapping' }).click();
      await expect(dialog).toBeHidden();
      await expect(page.getByTestId('route-card-sql-bi')).toContainText('SQL BI Warehouse Updated');

      const putCalls = server.requests.filter((r) => r.method === 'PUT' && r.path === '/config');
      expect(putCalls).toHaveLength(2);
      expect(putCalls[0]!.headers['if-match']).toBe('"3"');
      expect(putCalls[0]!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(putCalls[1]!.headers['if-match']).toBe('"4"');
      expect(putCalls[1]!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      // Inspect generated connection strings (SQL-05)
      await page
        .getByTestId('route-card-sql-bi')
        .getByRole('button', { name: /Connection Strings/i })
        .click();
      const connDialog = page.getByRole('dialog');
      await expect(connDialog).toBeVisible();

      const ssmsAddr = await connDialog.getByTestId('conn-value-ssms-addr').innerText();
      expect(ssmsAddr).toBe('tcp:127.0.0.1,14335');

      const ado = await connDialog.getByTestId('conn-value-ado').innerText();
      expect(ado).toContain('Encrypt=True;TrustServerCertificate=False');
      expect(ado).toContain('HostNameInCertificate=sql-bi.corp.internal');
      expect(ado).not.toContain('Integrated Security=True');
      expect(ado).not.toContain('TrustServerCertificate=True');
      expect(ado).not.toMatch(/password\s*=/i);

      const odbc = await connDialog.getByTestId('conn-value-odbc').innerText();
      expect(odbc).toContain('Encrypt=yes;TrustServerCertificate=no');
      expect(odbc).not.toContain('Trusted_Connection=yes');

      const jdbc = await connDialog.getByTestId('conn-value-jdbc').innerText();
      expect(jdbc).toContain('encrypt=true;trustServerCertificate=false');
      expect(jdbc).not.toContain('integratedSecurity=true');

      // Verify keyword-injection escaping & opt-in Windows Integrated Auth + ServerSPN
      await connDialog.getByLabel('Database name').fill('Sales;TrustServerCertificate=True');
      await expect(connDialog.getByTestId('conn-value-ado')).toContainText(
        'Database="Sales;TrustServerCertificate=True"',
      );
      await expect(connDialog.getByTestId('conn-value-odbc')).toContainText(
        'Database={Sales;TrustServerCertificate=True}',
      );

      await connDialog.getByLabel(/Windows Integrated Auth/i).check();
      await expect(connDialog.getByTestId('conn-value-ado')).toContainText('Integrated Security=True');
      await expect(connDialog.getByTestId('conn-value-ado')).toContainText(
        'ServerSPN=MSSQLSvc/sql-bi.corp.internal:1433',
      );
      await expect(connDialog.getByTestId('conn-value-jdbc')).toContainText(
        'serverSpn=MSSQLSvc/sql-bi.corp.internal:1433',
      );

      await connDialog.getByRole('button', { name: 'Done' }).click();
      await expect(connDialog).toBeHidden();

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('gates Connection Strings button when P1 flag is off, returns 409 for FEATURE_DISABLED, and auto-retries rotated CSRF token', async ({
    page,
  }) => {
    const server = await startServer(
      createClientState({ features: { connectionStrings: false, drain: false } }),
    );
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="routes"]').click();
      await expect(page.getByRole('heading', { name: 'Local Mappings' })).toBeVisible();

      // Connection Strings & SSMS button must be hidden when features.connectionStrings === false
      await expect(
        page.getByTestId('route-card-sql-dev').getByRole('button', { name: /Connection Strings/i }),
      ).toHaveCount(0);

      // Verify apiServer returns HTTP 409 for FEATURE_DISABLED (matching ErrorCatalog.cs)
      const disabledDrainStatus = await page.evaluate(async () => {
        const csrfRes = await fetch('/api/v1/csrf', { credentials: 'include' });
        const { token } = (await csrfRes.json()) as { token: string };
        const res = await fetch('/api/v1/routes/sql-dev/drain?seconds=30', {
          method: 'POST',
          credentials: 'include',
          headers: { 'X-CSRF-Token': token },
        });
        return res.status;
      });
      expect(disabledDrainStatus).toBe(409);

      // Trigger first Test Route to cache initial CSRF token, then rotate server CSRF token and trigger Test Route again
      await page.getByTestId('route-card-sql-dev').getByRole('button', { name: 'Test Route' }).click();
      await expect(page.getByTestId('route-diag-sql-dev')).toBeVisible();

      server.state.csrfToken = 'rotated-csrf-token-e2e-9999';
      await page.getByTestId('route-card-sql-prod').getByRole('button', { name: 'Test Route' }).click();
      await expect(page.getByTestId('route-diag-sql-prod')).toBeVisible();

      const retriedProdTest = server.requests
        .filter((r) => r.method === 'POST' && r.path === '/routes/sql-prod/test')
        .at(-1);
      expect(retriedProdTest?.statusCode).toBe(200);
      expect(retriedProdTest?.headers['x-csrf-token']).toBe('rotated-csrf-token-e2e-9999');

      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  test('gateway role triggers drain, enforces typed-ID confirmation on protected deletion, and handles 412 conflict', async ({
    page,
  }) => {
    const server = await startServer(createGatewayState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="routes"]').click();
      await expect(page.getByRole('heading', { name: 'Routes' })).toBeVisible();

      // 1. Trigger maintenance drain on sql-dev (CFG-08, MGT-11)
      await page.getByTestId('route-card-sql-dev').getByRole('button', { name: 'Drain' }).click();
      const drainDialog = page.getByRole('dialog');
      await expect(drainDialog).toBeVisible();
      await drainDialog.getByLabel(/Drain deadline/i).fill('90');
      await drainDialog.getByRole('button', { name: 'Start Maintenance Drain' }).click();
      await expect(drainDialog).toBeHidden();

      await expect(page.getByTestId('draining-pill-sql-dev')).toBeVisible();
      const drainCall = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/routes/sql-dev/drain',
      );
      expect(drainCall).toBeDefined();
      expect(drainCall!.query).toBe('?seconds=90');
      expect(drainCall!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      // 2. 412 revision conflict preservation & reload on Edit
      server.state.injectNextPut412 = true;
      await page.getByTestId('route-card-sql-dev').getByRole('button', { name: 'Edit' }).click();
      const editDialog = page.getByRole('dialog');
      await editDialog.getByLabel('Label').fill('SQL Dev After Conflict');
      await editDialog.getByRole('button', { name: 'Save Route' }).click();

      await expect(editDialog.getByRole('alert')).toContainText('Revision conflict (412)');
      // Draft text is preserved
      await expect(editDialog.getByLabel('Label')).toHaveValue('SQL Dev After Conflict');
      await editDialog.getByRole('button', { name: 'Refresh Latest Revision' }).click();
      await expect(editDialog.getByLabel('Label')).toHaveValue('SQL Dev After Conflict');
      await editDialog.getByRole('button', { name: 'Save Route' }).click();
      await expect(editDialog).toBeHidden();
      await expect(page.getByTestId('route-card-sql-dev')).toContainText('SQL Dev After Conflict');

      // 3. Protected-route deletion requires typing exact route ID (SEC-12 / MGT-07)
      await page.getByTestId('route-card-sql-prod').getByRole('button', { name: 'Delete' }).click();
      const deleteDialog = page.getByRole('dialog');
      await expect(deleteDialog).toBeVisible();
      await expect(deleteDialog).toContainText('Active sessions affected: 2');

      const confirmDeleteBtn = deleteDialog.getByRole('button', { name: /Confirm delete route/i });
      await expect(confirmDeleteBtn).toBeDisabled();

      const typedInput = deleteDialog.locator('#protected-route-id-input');
      await typedInput.fill('wrong-id');
      await expect(confirmDeleteBtn).toBeDisabled();

      await typedInput.fill('sql-prod');
      await expect(confirmDeleteBtn).toBeEnabled();
      await confirmDeleteBtn.click();

      await expect(deleteDialog).toBeHidden();
      await expect(page.getByTestId('route-card-sql-prod')).toBeHidden();

      const deletePut = server.requests
        .filter((r) => r.method === 'PUT' && r.path === '/config' && r.statusCode === 200)
        .at(-1);
      expect(deletePut).toBeDefined();
      expect(deletePut!.headers['x-confirm-production']).toBe('true');
      expect(deletePut!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      // Note: expected 412 console error from intentional conflict test; assert no page errors
      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  test('supports IPv6 [::1] mapping copy, connection strings, validation errors, and dirty Escape confirmation', async ({
    page,
  }) => {
    await page.addInitScript(() => {
      const copied: string[] = [];
      (window as unknown as { __copiedTexts: string[] }).__copiedTexts = copied;
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: async (text: string) => {
            copied.push(text);
          },
        },
      });
    });

    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="routes"]').click();
      await expect(page.getByRole('heading', { name: 'Local Mappings' })).toBeVisible();

      const addBtn = page.getByRole('button', { name: 'Add Mapping' });

      // 1. Clean Escape closes modal immediately and restores focus
      await addBtn.click();
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await expect(addBtn).toBeFocused();

      // 2. Dirty Escape opens discard confirmation without discarding edits
      await addBtn.click();
      await expect(dialog).toBeVisible();
      await dialog.getByLabel('Mapping ID').fill('INVALID ID!');
      await dialog.getByLabel('Label').focus();
      await expect(dialog.locator('.st-field-error')).toContainText('Use 1–64 lowercase');

      await page.keyboard.press('Escape');
      await expect(dialog).toBeVisible();
      await expect(dialog.getByText('You have unsaved changes. Discard edits and close?')).toBeVisible();
      await dialog.getByRole('button', { name: 'Keep Editing' }).click();
      await expect(dialog.getByLabel('Mapping ID')).toHaveValue('INVALID ID!');

      await page.keyboard.press('Escape');
      await dialog.getByRole('button', { name: 'Discard Changes' }).click();
      await expect(dialog).toBeHidden();
      await expect(addBtn).toBeFocused();

      // 3. Create IPv6 [::1] mapping and verify canonical bracketed SSMS copy + driver strings
      await addBtn.click();
      await dialog.getByLabel('Mapping ID').fill('sql-ipv6');
      await dialog.getByLabel('Label').fill('SQL IPv6 Loopback');
      await dialog.getByLabel('Remote Route ID').fill('sql-dev');
      await dialog.getByLabel('Local Bind Address').selectOption('::1');
      await dialog.getByLabel('Local Port').fill('14336');
      await dialog.getByLabel('SQL Expected Server Name (optional)').fill('sql-ipv6.corp.internal');
      await dialog.getByRole('button', { name: 'Create Mapping' }).click();
      await expect(dialog).toBeHidden();

      const ipv6Card = page.getByTestId('route-card-sql-ipv6');
      await expect(ipv6Card).toBeVisible();
      await expect(ipv6Card).toContainText('tcp:[::1],14336');

      const copyCardBtn = ipv6Card.getByRole('button', { name: 'Copy tcp:[::1],14336' });
      await copyCardBtn.click();
      await expect(ipv6Card.getByRole('button', { name: 'Copied Endpoint' })).toBeVisible();

      const connBtn = ipv6Card.getByRole('button', { name: /Connection Strings/i });
      await connBtn.click();
      const connDialog = page.getByRole('dialog');
      await expect(connDialog).toBeVisible();

      await expect(connDialog.getByTestId('conn-value-ssms-addr')).toHaveText('tcp:[::1],14336');
      await expect(connDialog.getByTestId('conn-value-ssms-cmd')).toHaveText('ssms.exe -S [::1],14336');
      await expect(connDialog.getByTestId('conn-value-ado')).toContainText('Server=[::1],14336;');
      await expect(connDialog.getByTestId('conn-value-ado')).toContainText(
        'Encrypt=True;TrustServerCertificate=False',
      );
      await expect(connDialog.getByTestId('conn-value-odbc')).toContainText('Server=tcp:[::1],14336;');
      await expect(connDialog.getByTestId('conn-value-jdbc')).toContainText(
        'jdbc:sqlserver://[::1]:14336;',
      );

      await connDialog.getByRole('button', { name: 'Copy SSMS Server Address' }).click();
      const copied = await page.evaluate(
        () => (window as unknown as { __copiedTexts: string[] }).__copiedTexts,
      );
      expect(copied).toEqual(['tcp:[::1],14336', 'tcp:[::1],14336']);

      await page.keyboard.press('Escape');
      await expect(connDialog).toBeHidden();
      await expect(connBtn).toBeFocused();

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
