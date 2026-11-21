import { test, expect, startFixtureAnalysis } from './fixtures';

test('history keeps exact project filtering, actual pagination, escaped values and ignores legacy state', async ({
  page,
}) => {
  const urls: string[] = [];
  const item = {
    id: '99999999-9999-4999-8999-999999999999',
    projectId: 'maven-basic',
    projectName: '<script>Proyecto guardado</script>',
    sourceReference: 'catalog:fixture',
    analyzedReference: 'sha:old',
    configuration: { modules: ['.'], profiles: [], scopes: ['compile'], environmentId: 'java-21' },
    status: 'PARCIAL',
    createdAt: new Date().toISOString(),
    startedAt: null,
    finishedAt: null,
  };
  await page.route('**/api/analyses?*', (route) => {
    const url = new URL(route.request().url());
    urls.push(url.search);
    return route.fulfill({
      json: {
        items: url.searchParams.get('offset') === '20' ? [] : [item],
        offset: Number(url.searchParams.get('offset') ?? 0),
        nextOffset: url.searchParams.get('offset') === '20' ? null : 20,
        navigationLimited: false,
      },
    });
  });
  await page.goto('/#history?projectId=maven-basic&status=FALLIDO');
  await expect(page.getByRole('heading', { name: 'Ejecuciones', exact: true })).toBeVisible();
  await expect(page.locator('.execution-item')).toContainText('<script>Proyecto guardado</script>');
  await expect(page.locator('.execution-item')).not.toContainText('PARCIAL');
  await expect(page.locator('.execution-item a')).toHaveAttribute('href', '#analysis/' + item.id);
  await page.getByRole('button', { name: 'Siguiente', exact: true }).click();
  await expect(page).toHaveURL(/offset=20/);
  await expect(page.getByText('Aún no hay ejecuciones', { exact: true })).toBeVisible();
  expect(urls.every((url) => !url.includes('status='))).toBe(true);
  expect(urls.every((url) => url.includes('projectId=maven-basic'))).toBe(true);
});

test('history storage errors are retryable without inventing a total', async ({ page }) => {
  let failed = true;
  await page.route('**/api/analyses?*', (route) =>
    failed
      ? route.fulfill({ status: 503, json: { detail: 'Historial no disponible' } })
      : route.fulfill({
          json: { items: [], offset: 0, nextOffset: null, navigationLimited: false },
        }),
  );
  await page.goto('/#history');
  await expect(page.getByRole('alert')).toContainText('Historial no disponible');
  failed = false;
  await page.getByRole('button', { name: 'Reintentar', exact: true }).click();
  await expect(page.getByText('0 ejecuciones en esta página.', { exact: true })).toBeVisible();
});

test('two real executions keep their original scopes when reopened', async ({ page, request }) => {
  const first = await startFixtureAnalysis(request, 'maven-basic', {
    modules: ['.'],
    profiles: [],
    scopes: ['compile'],
    environmentId: 'java-21',
    declaredDeployment: null,
  });
  const second = await startFixtureAnalysis(request, 'maven-basic', {
    modules: ['.'],
    profiles: [],
    scopes: ['runtime'],
    environmentId: 'java-21',
    declaredDeployment: null,
  });
  await page.goto('/#history?projectId=maven-basic');
  await expect(page.locator(`a[href="#analysis/${first}"]`)).toHaveCount(1);
  await expect(page.locator(`a[href="#analysis/${second}"]`)).toHaveCount(1);
  await page.locator(`a[href="#analysis/${first}"]`).click();
  await expect(page.getByLabel('Scope', { exact: true })).toContainText('compile');
  expect(
    (await (await request.get('/api/analyses/' + first + '/status')).json()).configuration.scopes,
  ).toEqual(['compile']);
});
