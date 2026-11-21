import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('graph scopes are limited to the saved analysis selection', async ({ page }) => {
  const data = await mockWorkspace(page);
  const first = data.graph.edges[0];
  data.graph.edges.push({
    ...first,
    context: { ...first.context, originalScope: 'test', normalizedContext: 'test' },
  });
  await page.goto(`/#analysis/${workspaceId}/graph`);
  const scopes = page.getByLabel('Filtrar relaciones por scope');
  await expect(scopes.getByRole('button', { name: 'compile', exact: true })).toBeVisible();
  await expect(scopes.getByRole('button', { name: 'test', exact: true })).toHaveCount(0);
  await scopes.getByRole('button', { name: 'runtime', exact: true }).click();
  await expect(page).toHaveURL(/scope=runtime/);
  await page
    .getByRole('navigation', { name: 'Navegación principal' })
    .getByRole('link', { name: 'Panorama', exact: true })
    .click();
  await expect(page.getByLabel('Scope', { exact: true })).toHaveValue('runtime');
  expect(data.requests.some((url) => url.includes('scope=test'))).toBe(false);
});

test('graph supports zoom, fitting, pan, dragging and real bounded neighbor pages', async ({
  page,
}, info) => {
  const data = await mockWorkspace(page);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto(`/#analysis/${workspaceId}/graph`);
  const svg = page.getByLabel('Grafo interactivo de dependencias');
  await expect(svg.locator('[data-graph-node]')).toHaveCount(25);
  await expect(page.getByLabel('Nivel de zoom')).toHaveText('100 %');
  await page.getByRole('button', { name: 'Acercar grafo', exact: true }).click();
  await expect(page.getByLabel('Nivel de zoom')).toHaveText('115 %');
  await page.getByRole('button', { name: 'Centrar grafo', exact: true }).click();
  const transform = () => svg.locator('g').first().getAttribute('transform');
  const original = await transform();
  const box = (await svg.boundingBox())!;
  await page.mouse.move(box.x + 15, box.y + 15);
  await page.mouse.down();
  await page.mouse.move(box.x + 75, box.y + 45, { steps: 5 });
  await page.mouse.up();
  expect(await transform()).not.toBe(original);
  await page.getByRole('button', { name: 'Centrar grafo', exact: true }).click();
  const root = svg.locator('[data-graph-node]').first(),
    nodeBox = (await root.boundingBox())!,
    before = await root.getAttribute('transform');
  await page.mouse.move(nodeBox.x + 25, nodeBox.y + 15);
  await page.mouse.down();
  await page.mouse.move(nodeBox.x + 90, nodeBox.y + 45, { steps: 6 });
  await page.mouse.up();
  expect(await root.getAttribute('transform')).not.toBe(before);
  expect(page.url()).not.toContain('component=');
  await page.getByRole('button', { name: 'Ajustar todos los nodos' }).click();
  await page.screenshot({ path: info.outputPath('graph-fitted-1440.png'), fullPage: true });
  await page.getByRole('button', { name: 'Más vecinos', exact: true }).click();
  await expect(page).toHaveURL(/neighborOffset=24/);
  await expect(svg.locator('[data-graph-node]')).toHaveCount(25);
  await page.getByRole('button', { name: 'Más vecinos', exact: true }).click();
  await expect(svg.locator('[data-graph-node]')).toHaveCount(4);
  await expect(page.getByRole('button', { name: 'Más vecinos', exact: true })).toBeDisabled();
  expect(data.requests.filter((url) => url.includes('/routes'))).toEqual([]);
});

test('keyboard selection returns to the previous focus and scope/module controls preserve real relationships', async ({
  page,
}) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/graph`);
  const list = page.getByRole('region', {
    name: 'Dependencias directas desplazables',
    exact: true,
  });
  await expect(list.locator('li')).toHaveCount(10);
  await list.focus();
  await page.keyboard.press('End');
  await expect(list.locator('li')).toHaveCount(20);
  const button = list.getByRole('button', {
    name: 'Seleccionar demo:library-00 @ 1.0',
    exact: true,
  });
  await button.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.graph-detail>h2')).toHaveText('demo:library-00');
  await expect(
    page.getByRole('button', { name: 'Volver al componente anterior', exact: true }),
  ).toBeEnabled();
  await page.getByRole('button', { name: 'Volver al componente anterior', exact: true }).click();
  await expect(page.locator('.graph-detail>h2')).toHaveText('demo:root');
  await page.getByLabel('Módulo del grafo').selectOption('lib');
  await expect(list.locator('li')).toHaveCount(1);
  await page.getByText('Relaciones en formato textual', { exact: true }).click();
  await expect(page.getByRole('table')).toContainText('demo:other-root');
  await page.setViewportSize({ width: 320, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('selecting an SVG node changes focus and keeps it after reloading', async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/graph?module=lib`);
  const node = page.getByRole('button', { name: 'Explorar demo:library-00 @ 1.0', exact: true });
  await node.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/component=/);
  await expect(page.locator('.graph-detail>h2')).toHaveText('demo:library-00');
  await page.reload();
  await expect(page.locator('.graph-detail>h2')).toHaveText('demo:library-00');
});
