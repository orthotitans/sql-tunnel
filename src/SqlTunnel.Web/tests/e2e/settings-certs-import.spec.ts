import { expect, test } from '@playwright/test';
import {
  CLIENT_CERT_FP,
  CRIT_CERT_FP,
  CSRF_TOKEN,
  EXPIRED_CERT_FP,
  WARN_CERT_FP,
  attachRuntimeMonitor,
  createClientState,
  startServer,
} from './fixtures';

test.describe('Settings, Certificates, Profile Import Preview & Theme Persistence (CFG-07, SEC-12, MGT-09)', () => {
  test('verifies P2 flags locked, cert expiry alerts, profile import diff preview, and light/dark theme persistence', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);

      // 1. Light/dark theme toggle persistence across reload (MGT-09)
      const themeToggle = page.getByTestId('theme-toggle');
      const initialTheme = await page.evaluate(() =>
        document.documentElement.getAttribute('data-theme'),
      );
      await themeToggle.click();
      const toggledTheme = await page.evaluate(() =>
        document.documentElement.getAttribute('data-theme'),
      );
      expect(toggledTheme).not.toBe(initialTheme);
      expect(['light', 'dark']).toContain(toggledTheme);

      await page.reload();
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');
      const persistedTheme = await page.evaluate(() =>
        document.documentElement.getAttribute('data-theme'),
      );
      expect(persistedTheme).toBe(toggledTheme);

      // Navigate to Settings
      await page.locator('button[data-nav-tab="settings"]').click();
      await expect(
        page.getByRole('heading', { name: 'Settings, Certificates & Profiles' }),
      ).toBeVisible();

      // 2. Verify P2 flags are disabled/locked on Configuration & Limits tab
      const secondaryGwCheckbox = page
        .locator('label.settings-feature-locked', { hasText: 'Secondary Gateway Failover' })
        .locator('input[type="checkbox"]');
      await expect(secondaryGwCheckbox).toBeDisabled();
      await expect(secondaryGwCheckbox).not.toBeChecked();

      const net06Checkbox = page.getByRole('checkbox', {
        name: /RDP Virtual-Channel Transport \(NET-06\)/i,
      });
      await expect(net06Checkbox).toBeDisabled();
      const sql07Checkbox = page.getByRole('checkbox', {
        name: /Availability Group Listener Redirection \(SQL-07\)/i,
      });
      await expect(sql07Checkbox).toBeDisabled();

      // Update Max Concurrent Sessions and save with If-Match & X-CSRF-Token
      await page.getByLabel('Max Concurrent Sessions').fill('150');
      await page.getByRole('button', { name: 'Save Configuration' }).click();
      await expect(page.getByText('Configuration saved at revision 4.')).toBeVisible();

      // 3. Certificates tab: expiry warning/critical/expired alerts (SEC-11 / SEC-12)
      await page.getByRole('tab', { name: 'Certificates' }).click();
      await expect(page.getByTestId('cert-expiry-banner')).toBeVisible();
      await expect(page.getByTestId('cert-expiry-banner')).toContainText('1 expired.');
      await expect(page.getByTestId('cert-expiry-banner')).toContainText('1 critical (<=7 days).');
      await expect(page.getByTestId('cert-expiry-banner')).toContainText('1 warning (<=30 days).');

      await expect(page.getByTestId(`cert-card-${CLIENT_CERT_FP}`)).toContainText('Valid');
      await expect(page.getByTestId(`cert-card-${WARN_CERT_FP}`)).toContainText('WARNING:');
      await expect(page.getByTestId(`cert-card-${CRIT_CERT_FP}`)).toContainText('CRITICAL:');
      await expect(page.getByTestId(`cert-card-${EXPIRED_CERT_FP}`)).toContainText('EXPIRED');

      // 4. Profile Import / Export tab: export, preview diff, confirm & apply (CFG-07)
      await page.getByRole('tab', { name: 'Profile Import / Export' }).click();
      await page.getByRole('button', { name: 'Export Profile' }).click();
      const exportedPre = page.getByLabel('Exported sanitized profile JSON');
      await expect(exportedPre).toBeVisible();
      const exportedText = await exportedPre.innerText();
      const parsed = JSON.parse(exportedText) as {
        limits: { maxPending: number };
        [key: string]: unknown;
      };
      parsed.limits.maxPending = 35;

      await page.getByLabel('Profile JSON Candidate').fill(JSON.stringify(parsed, null, 2));
      await page.getByRole('button', { name: 'Preview Import' }).click();

      const diffSection = page.getByTestId('import-diff-section');
      await expect(diffSection).toBeVisible();
      await expect(diffSection).toContainText('limits.maxPending');
      await expect(diffSection).toContainText('35');

      const applyImportBtn = diffSection.getByRole('button', {
        name: 'Apply Imported Configuration',
      });
      await expect(applyImportBtn).toBeDisabled();
      await diffSection.getByRole('checkbox').check();
      await expect(applyImportBtn).toBeEnabled();
      await applyImportBtn.click();

      await expect(page.getByText('Imported configuration committed successfully.')).toBeVisible();

      const previewReq = server.requests.find(
        (r) => r.method === 'POST' && r.path === '/profiles/import-preview',
      );
      expect(previewReq).toBeDefined();
      expect(previewReq!.headers['x-csrf-token']).toBe(CSRF_TOKEN);

      const finalPut = server.requests
        .filter((r) => r.method === 'PUT' && r.path === '/config')
        .at(-1);
      expect(finalPut).toBeDefined();
      expect(finalPut!.headers['if-match']).toBe('"4"');
      expect(finalPut!.headers['x-csrf-token']).toBe(CSRF_TOKEN);
      expect(server.state.config?.revision).toBe(5);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('verifies ImportPreview OpenAPI warnings, conflicts, and diff IDs on import-preview', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await page.locator('button[data-nav-tab="settings"]').click();
      await page.getByRole('tab', { name: 'Profile Import / Export' }).click();

      await page.getByRole('button', { name: 'Export Profile' }).click();
      const exportedPre = page.getByLabel('Exported sanitized profile JSON');
      await expect(exportedPre).toBeVisible();
      const candidate = JSON.parse(await exportedPre.innerText()) as {
        profiles: Array<{ id: string; certificate: { fingerprintSha256: string } }>;
        mappings: Array<{
          id: string;
          label: string;
          environment: string;
          profileId: string;
          routeId: string;
          bindAddress: string;
          localPort: number;
          enabled: boolean;
        }>;
        localTrustAccepted: boolean;
        [key: string]: unknown;
      };

      // Omit dr-vm profile, move sql-dev to 14341, and add sql-analytics taking over 127.0.0.1:14331
      candidate.profiles = candidate.profiles.filter((p) => p.id === 'cloud-vm');
      candidate.mappings = [
        {
          ...candidate.mappings[0]!,
          label: 'SQL Dev Updated Label',
          localPort: 14341,
        },
        {
          id: 'sql-analytics',
          label: 'SQL Analytics Reassigned Port',
          environment: 'dev',
          profileId: 'cloud-vm',
          routeId: 'sql-analytics',
          bindAddress: '127.0.0.1',
          localPort: 14331,
          enabled: true,
        },
      ];

      await page.getByLabel('Profile JSON Candidate').fill(JSON.stringify(candidate, null, 2));
      const [previewRes] = await Promise.all([
        page.waitForResponse(
          (res) => res.url().endsWith('/api/v1/profiles/import-preview') && res.request().method() === 'POST',
        ),
        page.getByRole('button', { name: 'Preview Import' }).click(),
      ]);

      expect(previewRes.status()).toBe(200);
      const previewJson = (await previewRes.json()) as {
        valid: boolean;
        warnings?: string[];
        conflicts?: Array<{ field: string; code: string; message: string }>;
        addedMappingIds?: string[];
        updatedMappingIds?: string[];
      };
      expect(previewJson.valid).toBe(true);
      expect(previewJson.addedMappingIds).toContain('sql-analytics');
      expect(previewJson.updatedMappingIds).toContain('sql-dev');
      expect(previewJson.warnings?.some((w) => w.includes("'dr-vm'"))).toBe(true);
      expect(
        previewJson.conflicts?.some(
          (c) => c.code === 'ENDPOINT_REASSIGNMENT' && c.field === '/mappings/sql-analytics/localPort',
        ),
      ).toBe(true);

      const diffSection = page.getByTestId('import-diff-section');
      await expect(diffSection).toBeVisible();
      await expect(diffSection).toContainText('SQL Dev Updated Label');

      // Now submit an ineligible/expired certificate reference and verify INELIGIBLE_CERTIFICATE conflict + UI rejection
      candidate.profiles[0]!.certificate.fingerprintSha256 = EXPIRED_CERT_FP;
      await page.getByLabel('Profile JSON Candidate').fill(JSON.stringify(candidate, null, 2));
      const [rejectedRes] = await Promise.all([
        page.waitForResponse(
          (res) => res.url().endsWith('/api/v1/profiles/import-preview') && res.request().method() === 'POST',
        ),
        page.getByRole('button', { name: 'Preview Import' }).click(),
      ]);

      expect(rejectedRes.status()).toBe(200);
      const rejectedJson = (await rejectedRes.json()) as {
        valid: boolean;
        conflicts?: Array<{ field: string; code: string; message: string }>;
      };
      expect(rejectedJson.valid).toBe(false);
      expect(rejectedJson.conflicts?.some((c) => c.code === 'INELIGIBLE_CERTIFICATE')).toBe(true);
      await expect(page.getByRole('alert')).toContainText('[IMPORT REJECTED]');

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
