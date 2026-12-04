import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('Panorama has no CycloneDX section and the stored graph remains interactive', async ({ page }) => {
  const data = await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}`);
  await expect(page.getByRole('heading', { name: 'Panorama del proyecto' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Descargar análisis JSON', exact: true })).toBeEnabled();
  await expect(page.getByText(/CycloneDX|Previsualizar SBOM|SBOM visual|Dependencias · SBOM/)).toHaveCount(0);
  await expect(page.locator('.sbom-preview, .findings-dashboard, .evidence-chart')).toHaveCount(0);
  await page.getByRole('link', { name: 'Grafo', exact: true }).click();
  await expect(page.getByLabel('Grafo interactivo de dependencias')).toBeVisible();
  await expect(page.getByText('Relaciones en formato textual', { exact: true })).toBeVisible();
  expect(data.requests.some((url) => url.includes('/sbom'))).toBe(false);
});
