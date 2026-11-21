import { test, expect } from '@playwright/test';
import { registerAndLogin, startFixtureAnalysis } from './fixtures';
import { randomUUID } from 'node:crypto';

test('authentication layout adapts to desktop and mobile without hiding form controls', async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 1369, height: 803 });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
  await expect(page.locator('header')).toHaveCount(0);
  const brand = await page.locator('.auth-branding').boundingBox();
  const form = await page.locator('.auth-form-panel').boundingBox();
  expect(brand!.y + brand!.height).toBeLessThanOrEqual(form!.y + 1);
  await expect(page.locator('form input')).toHaveCount(2);
  await page.getByLabel('Usuario', { exact: true }).focus();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Contraseña', { exact: true })).toBeFocused();
  await page.screenshot({ path: testInfo.outputPath('login-desktop.png'), fullPage: true });
  await page.getByRole('button', { name: 'Crear una cuenta' }).click();
  await expect(page.locator('form input')).toHaveCount(2);
  await expect(page.getByLabel('Nombre', { exact: true })).toHaveCount(0);
  await expect(page.getByLabel('Confirmar contraseña')).toHaveCount(0);
  await expect(page.locator('.eyebrow')).toHaveCount(0);
  await expect(page.getByText(/Google|Olvidaste tu contraseña/)).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath('register-desktop.png'), fullPage: true });
  await page.setViewportSize({ width: 320, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.getByRole('button', { name: 'Registrar cuenta' }).scrollIntoViewIfNeeded();
  await expect(page.getByRole('button', { name: 'Registrar cuenta' })).toBeInViewport();
  await page.screenshot({ path: testInfo.outputPath('register-mobile.png'), fullPage: true });
});

test('@uat CU-ACC-01 registers through the UI, logs in, keeps personal history and clears it at logout', async ({
  page,
}) => {
  const username = `ui-${randomUUID().replaceAll('-', '').slice(0, 20)}`;
  const password = `${randomUUID()} personal phrase`;
  await page.goto('/#login?google=error');
  await expect(page.getByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
  await expect(page.getByText(/Google/i)).toHaveCount(0);
  await page.getByRole('button', { name: 'Crear una cuenta' }).click();
  await expect(page.getByText(/Google/i)).toHaveCount(0);
  await page.getByLabel('Usuario', { exact: true }).fill(username);
  await page.getByLabel('Contraseña', { exact: true }).fill(password);
  const submitted = page.waitForRequest(
    (r) => r.url().endsWith('/api/auth/register') && r.method() === 'POST',
  );
  await page.getByRole('button', { name: 'Registrar cuenta' }).click();
  expect((await submitted).postDataJSON()).toEqual({ username, password });
  await expect(page.getByRole('status')).toHaveText('Cuenta creada. Ya puedes iniciar sesión.');
  await page.getByLabel('Contraseña', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByRole('heading', { name: 'Analizar un proyecto' })).toBeVisible();
  await expect(page.locator('.sidebar-account')).toContainText(username);
  await expect(page.locator('.eyebrow, .nav-caption')).toHaveCount(0);
  await page.goto(`/#analysis/${await startFixtureAnalysis(page.request, 'maven-basic')}`);
  await expect(page).toHaveURL(/#analysis\/[a-f0-9-]{36}$/);
  const location = page.url();
  await page.reload();
  await expect(page.getByRole('timer')).toBeVisible();
  await page.getByRole('link', { name: 'Ejecuciones', exact: true }).click();
  await expect(page.locator('.execution-item')).toContainText(location.split('#analysis/')[1]);
  await page.getByRole('button', { name: 'Cerrar sesión' }).click();
  await expect(page.getByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Ejecuciones', exact: true })).toHaveCount(0);
  await page.goto(location);
  await expect(page.getByRole('heading', { name: 'Iniciar sesión' })).toBeVisible();
  expect(
    await page.evaluate(
      () => Object.keys(localStorage).length + Object.keys(sessionStorage).length,
    ),
  ).toBe(0);
});

test('@uat CU-PRIV-01 another browser cannot open or export a private analysis even when its identifier is known', async ({
  browser,
  baseURL,
}) => {
  const alice = await browser.newContext({ baseURL });
  const bob = await browser.newContext({ baseURL });
  try {
    await registerAndLogin(alice.request);
    await registerAndLogin(bob.request);
    const token = await (await alice.request.get('/api/auth/csrf')).json();
    const created = await alice.request.post('/api/analyses', {
      data: { projectId: 'maven-basic' },
      headers: { [token.headerName]: token.token },
    });
    expect(created.status()).toBe(202);
    const id = (await created.json()).id;
    expect((await bob.request.get(`/api/analyses/${id}/export`)).status()).toBe(404);
    expect((await bob.request.get('/api/analyses')).ok()).toBe(true);
    expect((await (await bob.request.get('/api/analyses')).json()).items).toEqual([]);
    const page = await bob.newPage();
    await page.goto(`/#analysis/${id}`);
    await expect(page.getByRole('alert')).toContainText('El análisis no existe.');
  } finally {
    await alice.close();
    await bob.close();
  }
});

test('validates the username pattern and logs in with an existing short password', async ({
  page,
  request,
}) => {
  const username = `ui.${randomUUID().replaceAll('-', '').slice(0, 16)}_-`;
  const password = 'a3!';
  const csrf = await (await request.get('/api/auth/csrf')).json();
  const registration = await request.post('/api/auth/register', {
    data: { username, password },
    headers: { [csrf.headerName]: csrf.token },
  });
  expect(registration.status()).toBe(201);
  await page.goto('/');
  const input = page.getByLabel('Usuario', { exact: true });
  const pattern = await input.getAttribute('pattern');
  expect(
    await page.evaluate((pattern) => {
      const regex = new RegExp(`^(?:${pattern})$`, 'v');
      return (
        ['user.name', 'user-name', 'user_name'].every((value) => regex.test(value)) &&
        !regex.test('user/name')
      );
    }, pattern),
  ).toBe(true);
  await input.fill(username);
  await page.getByLabel('Contraseña', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByRole('heading', { name: 'Analizar un proyecto' })).toBeVisible();
});
