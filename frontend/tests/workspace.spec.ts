import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('historical accounts without a username use a neutral label', async ({ page }) => {
  await mockWorkspace(page);
  await page.route('**/api/auth/me', async (route) => {
    const response = await route.fetch();
    const session = await response.json();
    await route.fulfill({
      response,
      json: {
        ...session,
        account: { ...session.account, username: null, displayName: 'Nombre anterior' },
      },
    });
  });
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.locator('.sidebar-account')).toContainText('Cuenta');
  await expect(page.locator('.sidebar-account')).not.toContainText('Nombre anterior');
  await expect(page.locator('.metric-card')).toHaveCount(3);
});

test('skip link focuses the current view without changing its saved context', async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/findings?module=lib&severity=critical`);
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  const current = page.url();
  await page.getByRole('link', { name: 'Saltar al contenido' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('main')).toBeFocused();
  expect(page.url()).toBe(current);
  await expect(page.getByRole('heading', { name: 'Hallazgos', exact: true })).toBeVisible();
});

test('overview charts navigate to exact findings, affected dependencies and unique CVE signals', async ({
  page,
}) => {
  const data = await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByRole('heading', { name: 'Panorama del proyecto' })).toBeVisible();
  await expect(page.locator('.metric-card')).toHaveCount(3);
  await expect(page.locator('.eyebrow, .nav-caption')).toHaveCount(0);
  await expect(page.getByRole('link', { name: /Hallazgos observados/ })).toContainText('53');
  await page.getByRole('link', { name: 'Crítica 1', exact: true }).click();
  await expect(page).toHaveURL(/severity=critical/);
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  await expect(page.getByRole('link', { name: 'Quitar filtro severity' })).toBeVisible();
  await page.reload();
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  await page.getByRole('link', { name: 'Quitar filtro severity' }).click();
  await expect(page.locator('.finding-rows>li')).toHaveCount(20);
  await page.getByRole('button', { name: 'Siguiente', exact: true }).click();
  await expect(page).toHaveURL(/offset=20/);
  await expect(page.getByRole('status')).toContainText('21–40 de 53');
  await page.getByRole('link', { name: 'Panorama', exact: true }).click();
  await page.getByRole('link', { name: /Catálogo KEV/ }).click();
  await expect(page.getByRole('heading', { name: 'Señales KEV' })).toBeVisible();
  await expect(page.locator('.signal-finding-list>li')).toHaveCount(1);
  await page.getByRole('link', { name: 'Hallazgos asociados' }).click();
  await expect(page.getByRole('status')).toContainText('de 27 hallazgos');
  expect(data.requests.some((url) => /\/routes/.test(url))).toBe(false);
});

test('evidence drawer supports keyboard, exact corrections, safe references, long text and focus return', async ({
  page,
}) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/findings?severity=critical`);
  const opener = page.getByRole('button', { name: 'Evidencias', exact: true });
  await opener.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('heading', { name: 'OSV-1', exact: true })).toBeVisible();
  await expect(dialog.locator('.fix-summary')).toContainText('2.0');
  await expect(dialog.locator('.fix-summary')).not.toContainText('99.0');
  await dialog.getByText('Descripción del aviso', { exact: true }).click();
  await expect(dialog.getByText(/Descripción guardada/)).toBeVisible();
  await dialog.getByText('Referencias', { exact: false }).first().click();
  await expect(dialog.locator('a[href^="javascript:"]')).toHaveCount(0);
  await expect(
    dialog.getByText('<script>Resumen conservado</script>', { exact: true }).first(),
  ).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(opener).toBeFocused();
  await page.getByLabel('Severidad', { exact: true }).selectOption('none');
  await expect(page.locator('.finding-rows')).toContainText('0.0');
});

test('dependencies retain real fifty-row paging and context filters survive route changes', async ({
  page,
}) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/components`);
  await expect(page.locator('.dependency-rows>li')).toHaveCount(50);
  await page.getByRole('button', { name: 'Siguiente', exact: true }).click();
  await expect(page.locator('.dependency-rows>li')).toHaveCount(3);
  await page.getByLabel('Módulo', { exact: true }).selectOption('lib');
  await expect(page.locator('.dependency-rows>li')).toHaveCount(1);
  await page.getByRole('link', { name: 'Panorama', exact: true }).click();
  await expect(page).toHaveURL(/module=lib/);
  await expect(page.getByRole('link', { name: /Dependencias observadas/ })).toContainText('1');
  await page.reload();
  await expect(page.getByLabel('Módulo', { exact: true })).toHaveValue('lib');
});

test('layout fits three viewports without decorative card bars and respects reduced motion', async ({
  page,
}, info) => {
  await mockWorkspace(page);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto(`/#analysis/${workspaceId}`);
  for (const width of [1440, 768, 320]) {
    await page.setViewportSize({ width, height: 1000 });
    await expect(page.locator('.metric-card')).toHaveCount(3);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    expect(
      await page
        .locator('.metric-card')
        .first()
        .evaluate((node) => getComputedStyle(node).borderTopWidth),
    ).toBe('1px');
    await page.screenshot({ path: info.outputPath(`workspace-${width}.png`), fullPage: true });
  }
  await page.getByRole('link', { name: /Hallazgos observados/ }).click();
  await page.getByRole('button', { name: 'Evidencias', exact: true }).first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath('evidence-320.png'), fullPage: true });
});

test('Python declares its limitation and does not manufacture a transitive distribution', async ({
  page,
}) => {
  await mockWorkspace(page, true);
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByRole('heading', { name: 'Requisitos declarados' })).toBeVisible();
  await expect(page.locator('.distribution-legend')).not.toContainText('transitivas');
  await page.getByRole('link', { name: 'Dependencias', exact: true }).click();
  await expect(page.getByLabel('Relación de dependencia')).toHaveCount(0);
  await expect(page.locator('.dependency-rows').first()).toContainText('Declarada');
});

test('expired sessions unmount private data without leaving it in browser storage', async ({
  page,
}) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.locator('.metric-card')).toHaveCount(3);
  await page.route(`**/api/analyses/${workspaceId}/dependencies**`, (route) =>
    route.fulfill({ status: 401, json: { detail: 'Inicia sesión para continuar.' } }),
  );
  await page.getByRole('link', { name: 'Dependencias', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
  await expect(page.locator('.metric-card')).toHaveCount(0);
  expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
});
