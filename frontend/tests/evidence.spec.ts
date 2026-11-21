import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('saved evidence is progressively revealed locally with an accessible alternative to scrolling', async ({
  page,
}) => {
  const data = await mockWorkspace(page);
  await page.goto(`/#analysis/${workspaceId}`);
  await page.getByText('Explorar evidencias', { exact: true }).click();
  const source = page
    .locator('.evidence-source')
    .filter({ has: page.locator('summary').filter({ hasText: /^OSV/ }) });
  await source.locator('summary').first().click();
  await expect(source.locator('.lazy-list li')).toHaveCount(10);
  const before = data.requests.filter((r) => r.endsWith('/sources')).length;
  await source.getByRole('region', { name: 'Registros de OSV' }).focus();
  await page.keyboard.press('End');
  await expect.poll(() => source.locator('.lazy-list li').count()).toBeGreaterThanOrEqual(20);
  await source.locator('summary').first().click();
  await source.locator('summary').first().click();
  await expect(source.locator('.lazy-list li')).toHaveCount(10);
  expect(data.requests.filter((r) => r.endsWith('/sources')).length).toBe(before);
});
