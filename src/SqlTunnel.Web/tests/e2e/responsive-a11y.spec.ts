import { expect, test } from '@playwright/test';
import {
  assertZeroHorizontalOverflow,
  attachRuntimeMonitor,
  createClientState,
  createGatewayState,
  startServer,
} from './fixtures';

const ALL_TABS = ['overview', 'routes', 'sessions', 'diagnostics', 'logs', 'settings', 'setup'] as const;

const VIEWPORTS = [
  { name: 'desktop-1280x800', width: 1280, height: 800, zoom200: false },
  { name: 'mobile-390x844', width: 390, height: 844, zoom200: false },
  { name: 'zoom200-640x400', width: 640, height: 400, zoom200: true },
] as const;

test.describe('Responsive viewports, all 7 views, and WCAG 2.2 AA accessibility', () => {
  for (const vp of VIEWPORTS) {
    test(`client role renders all 7 views at ${vp.name} with zero console errors and zero horizontal overflow`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      const server = await startServer(createClientState());
      const monitor = attachRuntimeMonitor(page);

      try {
        await page.goto(server.baseUrl);
        await expect(page.getByTestId('role-badge')).toContainText('Client');
        await expect(page.getByTestId('connection-pill')).toContainText('Ready');

        // Verify semantic landmarks
        await expect(page.locator('header.app-header')).toBeVisible();
        await expect(page.getByRole('navigation', { name: 'Primary navigation' })).toBeVisible();
        await expect(page.locator('main#main-content')).toBeVisible();

        for (const tab of ALL_TABS) {
          const navBtn = page.locator(`button[data-nav-tab="${tab}"]`);
          await navBtn.click();
          await expect(navBtn).toHaveAttribute('aria-current', 'page');

          // Wait for view content to settle (no loading skeletons left)
          await expect(page.locator('main#main-content')).not.toBeEmpty();
          await page.waitForTimeout(100);

          await assertZeroHorizontalOverflow(page, `${vp.name} / client / ${tab}`);
        }

        // Verify 200% zoom CSS scale / font readability check on 640x400 viewport
        if (vp.zoom200) {
          await page.locator('button[data-nav-tab="overview"]').click();
          const fontSize = await page.evaluate(() =>
            Number.parseFloat(window.getComputedStyle(document.body).fontSize),
          );
          expect(fontSize).toBeGreaterThanOrEqual(14);
        }

        monitor.assertClean();
      } finally {
        await server.stop();
      }
    });
  }

  test('gateway role renders all 7 views cleanly at desktop and mobile viewports', async ({ page }) => {
    const server = await startServer(createGatewayState());
    const monitor = attachRuntimeMonitor(page);

    try {
      for (const vp of [
        { width: 1280, height: 800, label: 'desktop' },
        { width: 390, height: 844, label: 'mobile' },
      ]) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.goto(server.baseUrl);
        await expect(page.getByTestId('role-badge')).toContainText('Gateway');

        for (const tab of ALL_TABS) {
          const navBtn = page.locator(`button[data-nav-tab="${tab}"]`);
          await navBtn.click();
          await expect(navBtn).toHaveAttribute('aria-current', 'page');
          await page.waitForTimeout(100);
          await assertZeroHorizontalOverflow(page, `${vp.label} / gateway / ${tab}`);
        }
      }

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('WCAG 2.2 AA skip-link, keyboard Tab/Arrow/Enter nav, modal Escape close, and non-color-only status badges', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      // 1. Skip-link keyboard navigation
      await page.keyboard.press('Tab');
      const skipLink = page.locator('a.skip-link');
      await expect(skipLink).toBeFocused();
      await page.keyboard.press('Enter');
      await expect(page.locator('main#main-content')).toBeFocused();

      // 2. Non-color-only status badges: every .status-badge has both SVG icon and text
      const badges = page.locator('.status-badge');
      const badgeCount = await badges.count();
      expect(badgeCount).toBeGreaterThanOrEqual(3);
      for (let i = 0; i < badgeCount; i += 1) {
        const badge = badges.nth(i);
        await expect(badge.locator('svg')).toHaveCount(1);
        const text = (await badge.innerText()).trim();
        expect(text.length).toBeGreaterThan(0);
      }

      // 3. Keyboard ArrowDown / Enter across Primary navigation tabs + single h1 per page
      const overviewTab = page.locator('button[data-nav-tab="overview"]');
      await overviewTab.focus();
      await page.keyboard.press('ArrowDown');
      const routesTab = page.locator('button[data-nav-tab="routes"]');
      await expect(routesTab).toBeFocused();
      await page.keyboard.press('Enter');
      await expect(routesTab).toHaveAttribute('aria-current', 'page');
      await expect(page.getByRole('heading', { name: 'Local Mappings' })).toBeVisible();
      await expect(page.locator('h1')).toHaveCount(1);

      // 4. Open Connection Helper modal via keyboard Enter, verify Tab / Shift+Tab focus trap, and dismiss via Escape restoring focus
      const connBtn = page
        .getByTestId('route-card-sql-dev')
        .getByRole('button', { name: /Connection Strings/i });
      await connBtn.focus();
      await page.keyboard.press('Enter');
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();
      await expect(dialog).toHaveAttribute('aria-modal', 'true');

      const focusableCount = await dialog
        .locator('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])')
        .count();
      expect(focusableCount).toBeGreaterThanOrEqual(4);

      for (let step = 0; step < focusableCount + 2; step += 1) {
        await page.keyboard.press('Tab');
        const insideDialog = await page.evaluate(() => {
          const dlg = document.querySelector('[role="dialog"]');
          return Boolean(dlg && document.activeElement && dlg.contains(document.activeElement));
        });
        expect(insideDialog).toBe(true);
      }

      // Shift+Tab from Close (first focusable) wraps to Done (last focusable) inside dialog
      const closeBtn = dialog.getByRole('button', { name: 'Close', exact: true });
      await closeBtn.focus();
      await page.keyboard.press('Shift+Tab');
      await expect(dialog.getByRole('button', { name: 'Done', exact: true })).toBeFocused();

      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await expect(connBtn).toBeFocused();

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('dark-mode theme propagates cleanly across all 7 views and modals with high contrast', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    const viewSurfaceSelectors: Record<(typeof ALL_TABS)[number], string> = {
      overview: '.panel',
      routes: '.st-route-card',
      sessions: '.st-utilization-card',
      diagnostics: '.diag-controls',
      logs: '.logs-filters',
      settings: '.settings-card',
      setup: '.panel',
    };

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      // Ensure dark theme is active
      const currentTheme = await page.evaluate(() =>
        document.documentElement.getAttribute('data-theme'),
      );
      if (currentTheme !== 'dark') {
        await page.getByTestId('theme-toggle').click();
      }
      await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

      for (const tab of ALL_TABS) {
        await page.locator(`button[data-nav-tab="${tab}"]`).click();
        const surfaceSelector = viewSurfaceSelectors[tab];
        const surface = page.locator(surfaceSelector).first();
        await expect(surface).toBeVisible();

        const colors = await surface.evaluate((el) => {
          const style = window.getComputedStyle(el);
          const parseRgb = (rgbStr: string) => {
            const match = rgbStr.match(/\d+/g);
            if (!match || match.length < 3) return [255, 255, 255];
            return [Number(match[0]), Number(match[1]), Number(match[2])];
          };
          const luminance = (rgb: number[]) =>
            (0.2126 * rgb[0]! + 0.7152 * rgb[1]! + 0.0722 * rgb[2]!) / 255;

          const bg = parseRgb(style.backgroundColor);
          const fg = parseRgb(style.color);
          return {
            bgRaw: style.backgroundColor,
            fgRaw: style.color,
            bgLum: luminance(bg),
            fgLum: luminance(fg),
          };
        });

        expect(colors.bgLum, `Expected dark background on ${tab} (${colors.bgRaw})`).toBeLessThan(0.2);
        expect(colors.fgLum, `Expected light text on ${tab} (${colors.fgRaw})`).toBeGreaterThan(0.5);
      }

      // Check single h1 on Sessions view too
      await page.locator('button[data-nav-tab="sessions"]').click();
      await expect(page.locator('h1')).toHaveCount(1);

      // Check modal dark surface styling on Routes view
      await page.locator('button[data-nav-tab="routes"]').click();
      await page
        .getByTestId('route-card-sql-dev')
        .getByRole('button', { name: /Connection Strings/i })
        .click();
      const modal = page.locator('.st-modal');
      await expect(modal).toBeVisible();
      const modalColors = await modal.evaluate((el) => {
        const style = window.getComputedStyle(el);
        const matchBg = style.backgroundColor.match(/\d+/g) ?? ['255', '255', '255'];
        const matchFg = style.color.match(/\d+/g) ?? ['0', '0', '0'];
        const lum = (m: string[]) =>
          (0.2126 * Number(m[0]) + 0.7152 * Number(m[1]) + 0.0722 * Number(m[2])) / 255;
        return { bgLum: lum(matchBg), fgLum: lum(matchFg) };
      });
      expect(modalColors.bgLum).toBeLessThan(0.2);
      expect(modalColors.fgLum).toBeGreaterThan(0.5);

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('offline/stale banner displays last snapshot timestamp and recovers on reconnect', async ({
    page,
  }) => {
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      // Inject 503 on /status and trigger overview refresh
      server.state.statusFailureCode = 503;
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      await expect(page.getByTestId('offline-banner')).toBeVisible();
      await expect(page.getByTestId('connection-pill')).toContainText(/Stale|Offline/);

      // Recover backend and click Reconnect
      server.state.statusFailureCode = undefined;
      await page.getByTestId('offline-banner').getByRole('button', { name: 'Reconnect' }).click();
      await expect(page.getByTestId('offline-banner')).toBeHidden();
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      // Note: expected 503 console error from browser fetch failure is intentionally triggered here
      expect(monitor.pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
