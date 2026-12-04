import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';
import type { Evidence, Vulnerability } from '../src/api/client';

const absent = <T>(value: Evidence<T>): Evidence<T> => ({ ...value, status: 'NO_DISPONIBLE', value: null });
function empty(value: Vulnerability) {
  value.aliases = [];
  value.epssByCve = absent(value.epssByCve);
  value.kevByCve = absent(value.kevByCve);
  for (const record of Object.values(value.advisories)) {
    const advisory = record.value!;
    advisory.summary = ' ';
    advisory.description = '';
    advisory.references = [];
    advisory.rawResponse = '';
    advisory.cvss = absent(advisory.cvss);
    for (const affected of advisory.affected) {
      affected.fixedVersions = [];
      affected.versions = [];
      affected.ranges = '[]';
      affected.cvss = { ...affected.cvss, value: [] };
    }
  }
  return value;
}

test('missing vulnerability fields do not create empty sections', async ({ page }) => {
  await mockWorkspace(page, false, empty);
  await page.goto(`/#analysis/${workspaceId}/findings?severity=unknown`);
  await page.getByRole('button', { name: 'Evidencias', exact: true }).click();
  const panel = page.getByRole('dialog');
  await expect(panel.locator('.advisory-evidence')).toHaveCount(1);
  await expect(panel.locator('.fix-summary, .severity-badge, .evidence-fold, .finding-signal')).toHaveCount(0);
  await expect(panel).not.toContainText('No publicadas');
  await expect(panel.getByText('Fuente y registro', { exact: true })).toHaveCount(1);
});

test('zero probability and false KEV remain visible', async ({ page }) => {
  await mockWorkspace(page, false, (value) => {
    for (const record of Object.values(value.epssByCve.value!)) {
      record.value = { probability: 0, percentile: 0 };
    }
    for (const record of Object.values(value.kevByCve.value!)) record.value = false;
    return value;
  });
  await page.goto(`/#analysis/${workspaceId}/findings?severity=none`);
  await page.getByRole('button', { name: 'Evidencias', exact: true }).click();
  const panel = page.getByRole('dialog');
  await expect(panel.locator('.severity-badge')).toContainText('0');
  await expect(panel.getByLabel('EPSS por CVE')).toContainText('0.0000 %');
  await expect(panel.getByLabel('CISA KEV por CVE')).toContainText('Ausente del catálogo consultado');
});

test('failed evidence queries retain their diagnostics', async ({ page }) => {
  await mockWorkspace(page, false, (original) => {
    const value = empty(original);
    value.epssByCve = { ...value.epssByCve, status: 'ERROR', diagnostic: 'EPSS agotó el tiempo de consulta' };
    const advisory = Object.values(value.advisories)[0].value!;
    advisory.cvss = { ...advisory.cvss, status: 'ERROR', diagnostic: 'Vector CVSS no interpretable' };
    return value;
  });
  await page.goto(`/#analysis/${workspaceId}/findings?severity=unknown`);
  await page.getByRole('button', { name: 'Evidencias', exact: true }).click();
  const panel = page.getByRole('dialog');
  await expect(panel.getByLabel('EPSS por CVE')).toContainText('EPSS agotó el tiempo de consulta');
  await panel.getByText('CVSS global del aviso', { exact: true }).click();
  await expect(panel).toContainText('Vector CVSS no interpretable');
});
