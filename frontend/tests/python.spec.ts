import { test, expect } from './fixtures';
import { mkdtemp, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('@uat CU-PY-01 imports pinned Python dependencies and preserves inventory, graph, exports and history', async ({
  page,
  request,
}) => {
  const folder = await mkdtemp(join(tmpdir(), 'smartsca-ui-python-'));
  try {
    await writeFile(join(folder, 'requirements.txt'), 'Flask==2.2.0\nrequests==2.31.0\n');
    await writeFile(join(folder, 'setup.py'), "raise RuntimeError('must never execute')");
    const zip = join(folder, 'python-service.zip');
    execFileSync('jar', [
      '--create',
      '--file',
      zip,
      '--no-manifest',
      '-C',
      folder,
      'requirements.txt',
      '-C',
      folder,
      'setup.py',
    ]);
    await page.goto('/');
    await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
    await page.getByLabel('Archivo ZIP del proyecto').setInputFiles(zip);
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    await expect(page.getByRole('checkbox', { name: 'runtime', exact: true })).toBeChecked();
    await expect(page.getByRole('checkbox', { name: 'compile', exact: true })).toHaveCount(0);
    await page.getByRole('button', { name: 'Revisar configuración', exact: true }).click();
    await page.getByRole('button', { name: 'Registrar análisis', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Finalizado' })).toBeVisible({
      timeout: 30000,
    });
    const id = page.url().split('#analysis/')[1];
    await expect(page.getByRole('heading', { name: 'Requisitos declarados' })).toBeVisible();
    await page.getByRole('link', { name: 'Dependencias', exact: true }).click();
    await expect(page.locator('.dependency-rows>li')).toHaveCount(2);
    await expect(page.locator('.dependency-rows')).toContainText('Declarada');
    await page
      .getByRole('navigation', { name: 'Navegación principal' })
      .getByRole('link', { name: 'Grafo', exact: true })
      .click();
    await expect(page.getByLabel('Grafo interactivo de dependencias')).toBeVisible();
    await expect(page.getByText(/No se incluyen relaciones transitivas inferidas/)).toBeVisible();
    await page.getByRole('link', { name: 'Panorama', exact: true }).click();
    const event = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Descargar SBOM CycloneDX JSON', exact: true }).click();
    const sbom = JSON.parse(await readFile((await (await event).path())!, 'utf8'));
    expect(sbom.components.some((c: { purl: string }) => c.purl === 'pkg:pypi/flask@2.2.0')).toBe(
      true,
    );
    const exported = await (await request.get('/api/analyses/' + id + '/export')).json();
    expect(exported.analysis.project.ecosystem).toBe('pypi');
    expect(exported.limitations.join(' ')).toContain('transitivas');
    await page.getByRole('link', { name: 'Ejecuciones', exact: true }).click();
    await page.locator(`a[href="#analysis/${id}"]`).click();
    await expect(page.getByRole('heading', { name: 'Requisitos declarados' })).toBeVisible();
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('PyPI detail uses normalized package identity and does not display corrections for another package', async ({
  page,
}) => {
  await mockWorkspace(page, true);
  await page.goto(`/#analysis/${workspaceId}/findings?fixed=true`);
  await page.getByRole('button', { name: 'Evidencias', exact: true }).click();
  const panel = page.getByRole('dialog');
  await expect(panel.locator('.published-fixes')).toContainText('2.0');
  await expect(panel.locator('.published-fixes')).not.toContainText('99.0');
  await expect(panel.locator('.context-chips')).toContainText('Declarada');
});

test('@uat CU-INPUT-01 rejects unsupported Python declarations before publishing an imported project', async ({
  page,
  request,
}) => {
  const folder = await mkdtemp(join(tmpdir(), 'smartsca-ui-invalid-'));
  try {
    await writeFile(join(folder, 'requirements.txt'), 'requests>=2\n');
    const zip = join(folder, 'invalid.zip');
    execFileSync('jar', [
      '--create',
      '--file',
      zip,
      '--no-manifest',
      '-C',
      folder,
      'requirements.txt',
    ]);
    const before = (await (await request.get('/api/projects')).json()).projects.length;
    await page.goto('/');
    await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
    await page.getByLabel('Archivo ZIP del proyecto').setInputFiles(zip);
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('versión exacta');
    await expect(page.getByRole('button', { name: 'Registrar análisis', exact: true })).toHaveCount(
      0,
    );
    expect((await (await request.get('/api/projects')).json()).projects.length).toBe(before);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});
