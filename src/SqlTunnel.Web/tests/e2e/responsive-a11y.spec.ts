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

      // 1. Skip-link keyboard navigation (including Windows High Contrast / forced-colors)
      await page.emulateMedia({ forcedColors: 'active' });
      await page.keyboard.press('Tab');
      const skipLink = page.locator('a.skip-link');
      await expect(skipLink).toBeFocused();
      await expect(skipLink).toHaveCSS('outline-style', /(solid|auto)/);
      await page.keyboard.press('Enter');
      const mainRegion = page.locator('main#main-content');
      await expect(mainRegion).toBeFocused();
      await expect(mainRegion).toHaveCSS('outline-style', /(solid|auto)/);
      await page.emulateMedia({ forcedColors: 'none' });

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

  test('WCAG 2.2 AA contrast (>= 4.5:1) holds across both light and dark themes on all 7 views and modals', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    async function auditContrastOnCurrentView(label: string) {
      const violations = await page.evaluate(() => {
        const parseColor = (raw: string): [number, number, number, number] | null => {
          const m = raw.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
          if (!m) return null;
          return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1];
        };
        const blendOver = (
          fg: [number, number, number, number],
          bg: [number, number, number],
        ): [number, number, number] => {
          const a = fg[3];
          return [
            fg[0] * a + bg[0] * (1 - a),
            fg[1] * a + bg[1] * (1 - a),
            fg[2] * a + bg[2] * (1 - a),
          ];
        };
        const effectiveBackground = (el: Element): [number, number, number] => {
          const chain: Array<[number, number, number, number]> = [];
          let cur: Element | null = el;
          while (cur) {
            const c = parseColor(window.getComputedStyle(cur).backgroundColor);
            if (c && c[3] > 0) {
              chain.push(c);
              if (c[3] >= 0.999) break;
            }
            cur = cur.parentElement;
          }
          const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
          let base: [number, number, number] = isDark ? [11, 17, 27] : [255, 255, 255];
          for (let i = chain.length - 1; i >= 0; i -= 1) {
            base = blendOver(chain[i]!, base);
          }
          return base;
        };
        const relLum = (rgb: [number, number, number]): number => {
          const ch = rgb.map((v) => {
            const s = v / 255;
            return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
          });
          return 0.2126 * ch[0]! + 0.7152 * ch[1]! + 0.0722 * ch[2]!;
        };

        const selector =
          'h1, h2, h3, h4, p, label, button, a, th, td, .status-badge, .st-badge, .settings-badge, .kpi-card__label, .kpi-card__value, .kpi-card__meta, .field__hint, .settings-hint, .st-routes-subtitle';
        const issues: string[] = [];

        for (const el of document.querySelectorAll<HTMLElement>(selector)) {
          if (el.closest('.sr-only, .st-sr-only, .skip-link')) continue;
          if (el.matches(':disabled, [aria-disabled="true"]') || el.closest('[aria-disabled="true"], .settings-feature-locked')) {
            continue;
          }
          const style = window.getComputedStyle(el);
          if (style.display === 'none' || style.visibility === 'hidden') continue;
          const rect = el.getBoundingClientRect();
          if (rect.width < 1 || rect.height < 1) continue;

          // Only audit elements with direct non-whitespace text so wrapper tags don't duplicate
          const directText = Array.from(el.childNodes)
            .filter((n) => n.nodeType === Node.TEXT_NODE)
            .map((n) => n.textContent ?? '')
            .join('')
            .trim();
          if (!directText && !el.matches('button, a, .status-badge, .st-badge, .settings-badge')) {
            continue;
          }
          const text = el.innerText.trim();
          if (!text) continue;

          const fgRaw = parseColor(style.color);
          if (!fgRaw) continue;
          const bg = effectiveBackground(el);
          const fg = blendOver(fgRaw, bg);
          const l1 = relLum(fg);
          const l2 = relLum(bg);
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);

          const fontSize = Number.parseFloat(style.fontSize);
          const fontWeight = Number.parseInt(style.fontWeight, 10) || 400;
          const isLarge = fontSize >= 24 || (fontSize >= 18.66 && fontWeight >= 700);
          const minRatio = isLarge ? 3.0 : 4.5;

          if (ratio < minRatio) {
            issues.push(
              `${el.tagName}.${el.className || '-'}: "${text.slice(0, 32)}" ratio=${ratio.toFixed(2)} < ${minRatio} (fg=${style.color}, bg=rgb(${bg.map((n) => Math.round(n)).join(',')}))`,
            );
          }
        }
        return issues;
      });

      expect(violations, `WCAG AA contrast violations on ${label}:\n${violations.join('\n')}`).toEqual(
        [],
      );
    }

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      for (const theme of ['light', 'dark'] as const) {
        const currentTheme = await page.evaluate(() =>
          document.documentElement.getAttribute('data-theme'),
        );
        if (currentTheme !== theme) {
          await page.getByTestId('theme-toggle').click();
        }
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

        for (const tab of ALL_TABS) {
          await page.locator(`button[data-nav-tab="${tab}"]`).click();
          await expect(page.locator('main#main-content')).not.toBeEmpty();
          await auditContrastOnCurrentView(`${theme}/${tab}`);
        }

        // Open Connection Strings modal and audit modal contrast in both themes
        await page.locator('button[data-nav-tab="routes"]').click();
        await page
          .getByTestId('route-card-sql-dev')
          .getByRole('button', { name: /Connection Strings/i })
          .click();
        await expect(page.getByRole('dialog')).toBeVisible();
        await auditContrastOnCurrentView(`${theme}/routes-modal`);
        await page.keyboard.press('Escape');
        await expect(page.getByRole('dialog')).toBeHidden();
      }

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });

  test('WCAG 2.5.8 interactive controls and checkbox labels meet >= 24x24px target size across all 7 views', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const server = await startServer(createClientState());
    const monitor = attachRuntimeMonitor(page);

    try {
      await page.goto(server.baseUrl);
      await expect(page.getByTestId('connection-pill')).toContainText('Ready');

      for (const tab of ALL_TABS) {
        await page.locator(`button[data-nav-tab="${tab}"]`).click();
        await expect(page.locator('main#main-content')).not.toBeEmpty();

        const undersized = await page.evaluate(() => {
          const issues: string[] = [];
          const selector =
            'button:not([disabled]), a[href]:not(.skip-link), select:not([disabled]), input:not([disabled]):not([type="checkbox"]):not([type="radio"]):not([type="file"]), [role="tab"]:not([disabled])';

          for (const el of document.querySelectorAll<HTMLElement>(selector)) {
            const style = window.getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden') continue;
            const rect = el.getBoundingClientRect();
            if (rect.width === 0 && rect.height === 0) continue;
            if (rect.width < 24 || rect.height < 24) {
              issues.push(
                `${el.tagName}.${el.className || '-'} ("${(el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 30)}"): ${rect.width.toFixed(1)}x${rect.height.toFixed(1)}px`,
              );
            }
          }

          for (const cb of document.querySelectorAll<HTMLInputElement>('input[type="checkbox"]:not([disabled])')) {
            const target = cb.closest('label') ?? cb;
            const rect = target.getBoundingClientRect();
            if (rect.width === 0 && rect.height === 0) continue;
            if (rect.width < 24 || rect.height < 24) {
              issues.push(
                `checkbox target ("${(target.textContent || cb.getAttribute('aria-label') || '').trim().slice(0, 30)}"): ${rect.width.toFixed(1)}x${rect.height.toFixed(1)}px`,
              );
            }
          }
          return issues;
        });

        expect(
          undersized,
          `Undersized (<24x24px) interactive targets on ${tab}:\n${undersized.join('\n')}`,
        ).toEqual([]);
      }

      monitor.assertClean();
    } finally {
      await server.stop();
    }
  });
});
