import { test, expect, startFixtureAnalysis } from './fixtures';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('stored CycloneDX download remains byte-identical after the UI redesign', async ({
  page,
  request,
}) => {
  const id = await startFixtureAnalysis(request, 'maven-multimodule');
  await page.goto(`/#analysis/${id}`);
  await expect(page.getByRole('status').filter({ hasText: 'Finalizado' })).toBeVisible({
    timeout: 120000,
  });
  const expected = await (await request.get(`/api/analyses/${id}/sbom`)).body();
  const button = page.getByRole('button', { name: 'Descargar SBOM CycloneDX JSON', exact: true });
  await button.focus();
  const event = page.waitForEvent('download');
  await page.keyboard.press('Enter');
  const download = await event,
    bytes = await readFile((await download.path())!);
  expect(download.suggestedFilename()).toBe(`smartsca-${id}-cyclonedx-1.6.json`);
  expect(createHash('sha256').update(bytes).digest('hex')).toBe(
    createHash('sha256').update(expected).digest('hex'),
  );
  const sbom = JSON.parse(bytes.toString('utf8'));
  expect(sbom.specVersion).toBe('1.6');
  expect(sbom.serialNumber).toBe(`urn:uuid:${id}`);
  await expect(page.getByText(/SHA-256 del documento/)).toHaveCount(0);
});

test('unavailable SBOM and integrity failures retain the dashboard and offer recovery', async ({
  page,
}) => {
  await mockWorkspace(page);
  let available = false;
  await page.route(`**/api/analyses/${workspaceId}/sbom/status`, (route) =>
    route.fulfill({
      json: {
        available,
        schemaVersion: '1.6',
        generatedAt: null,
        diagnostic: 'Sin documento guardado',
      },
    }),
  );
  await page.route(`**/api/analyses/${workspaceId}/sbom`, (route) =>
    route.fulfill({ status: 409, json: { detail: 'Integridad no verificada' } }),
  );
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByText('Sin documento guardado', { exact: true })).toBeVisible();
  available = true;
  await page
    .getByRole('button', { name: 'Actualizar disponibilidad del SBOM', exact: true })
    .click();
  await page.getByRole('button', { name: 'Descargar SBOM CycloneDX JSON', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Integridad no verificada');
  await expect(page.locator('.metric-card')).toHaveCount(3);
});
