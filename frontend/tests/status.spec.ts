import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId, observedAt } from './workspace-fixture';

test('metrics failure leaves independent saved evidence and downloads available', async ({
  page,
}) => {
  const data = await mockWorkspace(page);
  await page.route(`**/api/analyses/${workspaceId}/metrics**`, (route) =>
    route.fulfill({ status: 503, json: { detail: 'Métricas no disponibles' } }),
  );
  await page.route(`**/api/analyses/${workspaceId}/export`, (route) =>
    route.fulfill({ json: { schemaVersion: '2.0' } }),
  );
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByText('Sin SBOM de referencia')).toBeVisible();
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Descargar análisis JSON', exact: true }).click();
  await downloaded;
  await expect(page.getByRole('alert')).toContainText('Métricas no disponibles');
  await expect(
    page.getByRole('button', { name: 'Descargar análisis JSON', exact: true }),
  ).toBeEnabled();
  await expect(page.getByText('Sin SBOM de referencia', { exact: false })).toBeVisible();
  await page.getByText('Explorar evidencias', { exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Evidencias', exact: true })).toBeVisible();
  expect(data.requests.some((url) => url.endsWith('/sources'))).toBe(true);
});

test('terminal duration is fixed and sources are read only when opened', async ({ page }) => {
  const data = await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByRole('timer')).toHaveText('1 min 5 s');
  expect(data.requests.some((r) => r.endsWith('/sources'))).toBe(false);
  await page.getByText('Explorar evidencias', { exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Evidencias', exact: true })).toBeVisible();
  await expect
    .poll(() => data.requests.filter((r) => r.endsWith('/sources')).length)
    .toBeGreaterThan(0);
  await page.reload();
  await expect(page.getByRole('timer')).toHaveText('1 min 5 s');
  await expect(page.getByText(/OpenSSF|Scorecard|inteligencia artificial|API de IA/i)).toHaveCount(
    0,
  );
});

test('status polling stops when terminal and a missing finish time stays unknown', async ({
  page,
}) => {
  await mockWorkspace(page);
  let terminal = false,
    calls = 0;
  await page.route(`**/api/analyses/${workspaceId}/status`, (route) => {
    calls++;
    return route.fulfill({
      json: {
        id: workspaceId,
        projectName: 'Reference',
        status: terminal ? 'FINALIZADO' : 'EN_EJECUCION',
        configuration: {
          modules: ['.'],
          profiles: [],
          scopes: ['compile'],
          environmentId: 'java-21',
        },
        createdAt: observedAt,
        finishedAt: null,
        currentStep: 'stored',
        diagnostics: [],
      },
    });
  });
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByText('Analizando el proyecto', { exact: true })).toBeVisible();
  terminal = true;
  await expect(page.getByRole('status').filter({ hasText: 'Finalizado' })).toBeVisible({
    timeout: 10000,
  });
  await expect(page.getByRole('timer')).toHaveText('Duración no disponible');
  const stopped = calls;
  await page.waitForTimeout(3500);
  expect(calls).toBe(stopped);
  await page.reload();
  await expect(page.getByRole('timer')).toHaveText('Duración no disponible');
});
