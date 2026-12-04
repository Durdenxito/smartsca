import { test, expect } from './fixtures';

test('source and inline configuration form a private reversible workspace', async ({ page }) => {
  const project = {
    id: 'import-' + 'a'.repeat(32),
    name: 'Proyecto conectado',
    sourceReference: 'git+https://github.com/demo/repo@' + 'b'.repeat(40),
    analyzedReference: 'sha:123',
    modules: ['.', 'app'],
    profiles: ['production'],
    ecosystem: 'maven',
  };
  let submitted: unknown;
  await page.route('**/api/analyses', (route) => {
    submitted = route.request().postDataJSON();
    return route.fulfill({
      status: 202,
      json: { id: '99999999-9999-4999-8999-999999999999' },
    });
  });
  await page.route('**/api/projects/import/git', (route) =>
    route.fulfill({ status: 201, json: project }),
  );
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'GitHub', exact: true })).toHaveAttribute(
    'aria-pressed',
    'true',
  );
  await expect(page.getByRole('button', { name: 'Registrar análisis', exact: true })).toHaveCount(
    0,
  );
  await page.getByLabel('URL del repositorio GitHub').fill('https://github.com/demo/repo');
  await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('Proyecto importado:');
  await page.getByRole('checkbox', { name: 'app', exact: true }).check();
  await expect(
    page.getByRole('checkbox', {
      name: 'Raíz y reactor completo',
      exact: true,
    }),
  ).not.toBeChecked();
  await page.getByRole('checkbox', { name: 'compile', exact: true }).uncheck();
  await page.getByLabel('URL del repositorio GitHub').fill('https://github.com/demo/next');
  await expect(page.getByRole('button', { name: 'Registrar análisis', exact: true })).toHaveCount(
    0,
  );
  await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
  await expect(page.getByRole('checkbox', { name: 'compile', exact: true })).not.toBeChecked();
  await page.getByText('Perfiles Maven', { exact: true }).click();
  await page.getByRole('checkbox', { name: 'production', exact: true }).check();
  await page.getByRole('button', { name: 'Registrar análisis', exact: true }).click();
  await expect
    .poll(() => submitted)
    .toMatchObject({
      projectId: project.id,
      configuration: {
        modules: ['.'],
        profiles: ['production'],
        scopes: ['runtime'],
        declaredDeployment: null,
      },
    });
});

test('no import, missing configuration and unavailable options cannot register an execution', async ({
  page,
}) => {
  let failed = true;
  await page.route('**/api/projects', (route) =>
    failed
      ? route.fulfill({
          status: 503,
          json: { detail: 'Opciones no disponibles' },
        })
      : route.fulfill({
          json: {
            projects: [],
            scopes: ['compile', 'runtime'],
            defaults: {
              modules: ['.'],
              profiles: [],
              scopes: ['compile', 'runtime'],
              environmentId: 'java-21',
              declaredDeployment: null,
            },
          },
        }),
  );
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('Opciones no disponibles');
  failed = false;
  await page.getByRole('button', { name: 'Reintentar', exact: true }).click();
  await expect(page.getByLabel('URL del repositorio GitHub')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Registrar análisis', exact: true })).toHaveCount(
    0,
  );
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('inline analysis controls stay usable on a narrow screen and invalidate the imported project on source changes', async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.route('**/api/projects/import/git', (route) =>
    route.fulfill({
      status: 201,
      json: {
        id: 'import-' + 'c'.repeat(32),
        name: 'Proyecto de nombre largo para comprobar la distribución móvil',
        sourceReference: 'git+https://github.com/demo/repo@' + 'd'.repeat(40),
        analyzedReference: 'sha:test',
        modules: ['.'],
        profiles: [],
        ecosystem: 'maven',
      },
    }),
  );
  await page.goto('/');
  await page.getByLabel('URL del repositorio GitHub').fill('https://github.com/demo/repo');
  await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
  const launch = page.getByRole('button', {
    name: 'Registrar análisis',
    exact: true,
  });
  await expect(launch).toBeEnabled();
  await page.getByRole('checkbox', { name: 'Raíz y reactor completo', exact: true }).uncheck();
  await expect(launch).toBeDisabled();
  await page.getByRole('checkbox', { name: 'Raíz y reactor completo', exact: true }).check();
  await expect(launch).toBeEnabled();
  await page.getByText('Origen y huella', { exact: true }).click();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
  await expect(launch).toHaveCount(0);
});
