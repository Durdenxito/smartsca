import { test, expect } from './fixtures';
import { mockWorkspace, workspaceId } from './workspace-fixture';

test('new workspace maintains keyboard navigation and readable graphs at 320, 768 and 1440 pixels', async ({
  page,
}, info) => {
  await mockWorkspace(page);
  for (const width of [320, 768, 1440]) {
    await page.setViewportSize({ width, height: 1000 });
    await page.goto(`/#analysis/${workspaceId}/graph?module=lib`);
    await expect(page.getByRole('heading', { name: 'Grafo de dependencias' })).toBeVisible();
    const node = page.getByRole('button', { name: 'Explorar demo:library-00 @ 1.0', exact: true });
    await node.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('.graph-detail>h2')).toHaveText('demo:library-00');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath(`graph-${width}.png`), fullPage: true });
  }
});
