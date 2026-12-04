import { test, expect } from './fixtures';

const snapshot = {
  collectedAt: '2026-12-04T16:00:00Z',
  processStartedAt: '2026-12-04T12:00:00Z',
  analysesByStatus: { FINALIZADO: 8, FALLIDO: 2, EN_COLA: 1 },
  analysesByEcosystem: { maven: 6, pypi: 5 },
  averageDurationSeconds: 42,
  dailyAnalyses: [{ date: '2026-12-04', analyses: 11, failed: 2 }],
  requests: 120,
  serverErrors: 0,
  averageRequestMs: 4,
  heapUsedBytes: 104857600,
  heapMaxBytes: 536870912,
};

test('normal accounts have no global telemetry link and do not request global data', async ({
  page,
}) => {
  let reads = 0;
  await page.route('**/api/telemetry', (route) => {
    reads++;
    return route.fulfill({ status: 403 });
  });
  await page.goto('/#telemetry');
  await expect(page.getByRole('link', { name: 'Telemetría', exact: true })).toHaveCount(0);
  await expect(page.getByRole('alert')).toContainText('No tienes acceso');
  expect(reads).toBe(0);
});

test('technical accounts can read aggregate charts, text alternatives and zero error counts on mobile', async ({
  page,
  request,
}) => {
  const session = await (await request.get('/api/auth/me')).json();
  await page.route('**/api/auth/me', (route) =>
    route.fulfill({
      json: { ...session, account: { ...session.account, role: 'TECHNICAL' } },
    }),
  );
  let denied = false;
  await page.route('**/api/telemetry', (route) =>
    denied
      ? route.fulfill({ status: 403, json: { detail: 'Permiso revocado' } })
      : route.fulfill({ json: snapshot }),
  );
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/#telemetry');
  await expect(page.getByRole('heading', { name: 'Telemetría', exact: true })).toBeVisible();
  await expect(page.locator('.telemetry-cards')).toContainText('120');
  await expect(page.locator('.telemetry-cards article').last()).toContainText('0');
  await page.getByText('Datos del gráfico', { exact: true }).click();
  await expect(page.getByRole('table')).toContainText('2026-12-04');
  await expect(page.getByText(/Los contadores HTTP se reinician/)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  denied = true;
  await page.getByRole('button', { name: 'Actualizar', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Permiso revocado');
  await expect(page.locator('.telemetry-cards')).toHaveCount(0);
});
