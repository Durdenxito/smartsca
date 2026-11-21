import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('evidence panel keeps exact-package corrections, escaped text and source dates', async ({
  page,
}) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/findings?fixed=true`);
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  await page.getByRole('button', { name: 'Evidencias', exact: true }).click();
  const panel = page.getByRole('dialog');
  await expect(panel).toContainText('<script>Resumen conservado</script>');
  await expect(panel.locator('.fix-summary')).toContainText('2.0');
  await expect(panel.locator('.fix-summary')).not.toContainText('99.0');
  await panel.getByText('Identificadores relacionados', { exact: true }).click();
  await expect(panel).toContainText('CVE-2026-11111');
  await expect(page.locator('script').filter({ hasText: 'Resumen conservado' })).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Evidencias', exact: true })).toBeFocused();
});

test('zero CVSS is a published value and unknown CVSS has its own filter', async ({ page }) => {
  await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}/findings?severity=none`);
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  await expect(page.locator('.finding-rows')).toContainText('0.0');
  await page.getByLabel('Severidad', { exact: true }).selectOption('unknown');
  await expect(page.locator('.finding-rows>li')).toHaveCount(1);
  await expect(page.locator('.finding-rows')).toContainText('Sin CVSS 3.1');
});
