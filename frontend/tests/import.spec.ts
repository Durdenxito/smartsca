import { test, expect } from './fixtures';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('@uat CU-JAVA-01 imports a real ZIP, confirms its configuration and explores its immutable results', async ({
  page,
  request,
}) => {
  const folder = await mkdtemp(join(tmpdir(), 'smartsca-ui-java-'));
  try {
    await writeFile(join(folder, 'pom.xml'), await readFile('../fixtures/maven-diamond/pom.xml'));
    const zip = join(folder, 'diamond.zip');
    execFileSync('jar', ['--create', '--file', zip, '--no-manifest', '-C', folder, 'pom.xml']);
    await page.goto('/');
    await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
    await page.getByLabel('Archivo ZIP del proyecto').setInputFiles(zip);
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    await expect(page.getByRole('status')).toContainText('Proyecto importado:');
    await page.getByRole('button', { name: 'Revisar configuración', exact: true }).click();
    await page.getByRole('button', { name: 'Registrar análisis', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Finalizado' })).toBeVisible({
      timeout: 120000,
    });
    const id = page.url().split('#analysis/')[1],
      before = await (await request.get('/api/analyses/' + id)).json();
    await page.getByRole('link', { name: 'Dependencias', exact: true }).click();
    await expect(page.locator('.dependency-rows>li').first()).toBeVisible();
    await page
      .getByRole('navigation', { name: 'Navegación principal' })
      .getByRole('link', { name: 'Grafo', exact: true })
      .click();
    await expect(page.getByLabel('Grafo interactivo de dependencias')).toBeVisible();
    await page.reload();
    await expect(page.getByLabel('Grafo interactivo de dependencias')).toBeVisible();
    expect((await (await request.get('/api/analyses/' + id)).json()).dependencyGraph).toEqual(
      before.dependencyGraph,
    );
    await page.getByRole('link', { name: 'Panorama', exact: true }).click();
    const event = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Descargar análisis JSON', exact: true }).click();
    expect(JSON.parse(await readFile((await (await event).path())!, 'utf8')).analysis).toEqual(
      before,
    );
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('nested manifests require exact selection before importing and leave the other root private', async ({
  page,
  request,
}) => {
  const folder = await mkdtemp(join(tmpdir(), 'smartsca-ui-roots-'));
  try {
    for (const name of ['backend', 'examples']) {
      await mkdir(join(folder, name));
      await writeFile(
        join(folder, name, 'pom.xml'),
        `<project><modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>${name}</artifactId><version>1</version></project>`,
      );
    }
    const zip = join(folder, 'roots.zip');
    execFileSync('jar', [
      '--create',
      '--file',
      zip,
      '--no-manifest',
      '-C',
      folder,
      'backend',
      '-C',
      folder,
      'examples',
    ]);
    const before = (await (await request.get('/api/projects')).json()).projects.length;
    await page.goto('/');
    await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
    await page.getByLabel('Archivo ZIP del proyecto').setInputFiles(zip);
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    const choice = page.getByLabel('Manifiesto del proyecto', { exact: true });
    await expect(choice).toBeVisible();
    expect((await (await request.get('/api/projects')).json()).projects.length).toBe(before);
    await choice.selectOption('backend/pom.xml');
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    await expect(page.getByRole('status')).toContainText('Proyecto importado: backend');
    await page.getByText('Origen y huella', { exact: true }).click();
    await expect(page.getByText(/;pom:backend\/pom.xml/)).toBeVisible();
    await page.reload();
    await expect(page.getByRole('button', { name: 'Registrar análisis', exact: true })).toHaveCount(
      0,
    );
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});
