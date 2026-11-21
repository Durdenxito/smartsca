import { test, expect, startFixtureAnalysis } from './fixtures';
import { readFile } from 'node:fs/promises';
import { mockWorkspace, workspaceId } from './workspace-fixture';

for (const [header, filename] of [
  ['attachment; filename="saved-analysis-v1.json"', 'saved-analysis-v1.json'],
  ['attachment; filename="../unsafe.json"', `smartsca-${workspaceId}-analysis-v1.json`],
]) {
  test(`download uses a safe server filename: ${header}`, async ({ page }) => {
    await mockWorkspace(page);
    await page.route(`**/api/analyses/${workspaceId}/export`, (route) =>
      route.fulfill({ headers: { 'Content-Disposition': header }, json: { schemaVersion: '1.0' } }),
    );
    await page.goto(`/#analysis/${workspaceId}`);
    const event = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Descargar análisis JSON', exact: true }).click();
    expect((await event).suggestedFilename()).toBe(filename);
  });
}

test('exports an entire real saved snapshot with its original selection by keyboard', async ({
  page,
  request,
}) => {
  const id = await startFixtureAnalysis(request, 'maven-multimodule');
  await page.goto(`/#analysis/${id}`);
  await expect(page.getByRole('status').filter({ hasText: 'Finalizado' })).toBeVisible({
    timeout: 120000,
  });
  const before = await (await request.get(`/api/analyses/${id}`)).json();
  const button = page.getByRole('button', { name: 'Descargar análisis JSON', exact: true });
  await button.focus();
  const event = page.waitForEvent('download');
  await page.keyboard.press('Enter');
  const download = await event;
  expect(download.suggestedFilename()).toBe(`smartsca-${id}-analysis-v2.json`);
  const exported = JSON.parse(await readFile((await download.path())!, 'utf8'));
  expect(exported.schemaVersion).toBe('2.0');
  expect(exported.analysis).toEqual(before);
  expect(exported.analysis.configuration).toEqual(before.configuration);
  expect(exported.limitations).toBeInstanceOf(Array);
});

test('download rejects HTTP and content-type failures without clearing usable results and can retry', async ({
  page,
}) => {
  await mockWorkspace(page);
  let mode = 'error';
  await page.route(`**/api/analyses/${workspaceId}/export`, (route) =>
    mode === 'error'
      ? route.fulfill({ status: 503, json: { detail: 'Almacenamiento no disponible' } })
      : mode === 'html'
        ? route.fulfill({ contentType: 'text/html', body: 'not json' })
        : route.fulfill({ json: { saved: true } }),
  );
  await page.goto(`/#analysis/${workspaceId}`);
  const button = page.getByRole('button', { name: 'Descargar análisis JSON', exact: true });
  await button.click();
  await expect(page.getByRole('alert')).toContainText('Almacenamiento no disponible');
  await expect(page.locator('.metric-card')).toHaveCount(3);
  mode = 'html';
  await button.click();
  await expect(page.getByRole('alert')).toContainText('documento JSON esperado');
  mode = 'ok';
  const event = page.waitForEvent('download');
  await button.click();
  expect(JSON.parse(await readFile((await (await event).path())!, 'utf8'))).toEqual({
    saved: true,
  });
  await expect(page.getByRole('alert')).toHaveCount(0);
});
