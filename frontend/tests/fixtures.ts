import { test as base, expect } from '@playwright/test';
import type { APIRequestContext, BrowserContext, Page } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { AnalysisConfiguration } from '../src/api/client';

type StoredSession = Awaited<ReturnType<BrowserContext['storageState']>>;
export async function startFixtureAnalysis(request: APIRequestContext, projectId: string, configuration?: AnalysisConfiguration) {
  const csrf = await (await request.get('/api/auth/csrf')).json();
  const response = await request.post('/api/analyses', { data: { projectId, configuration }, headers: { [csrf.headerName]: csrf.token } });
  expect(response.status(), await response.text()).toBe(202);
  return (await response.json()).id as string;
}

export async function importFixtureZip(page: Page, fixtureId: string) {
  expect(fixtureId).toMatch(/^maven-[a-z0-9-]+$/);
  const root = await mkdtemp(join(tmpdir(), 'smartsca-ui-fixture-'));
  try {
    const file = join(root, 'project.zip');
    const fixture = resolve('../fixtures', fixtureId);
    execFileSync('jar', ['--create', '--file', file, '--no-manifest', '-C', fixture, 'pom.xml', '-C', fixture, 'src']);
    await page.goto('/');
    await page.getByRole('button', { name: 'Archivo ZIP', exact: true }).click();
    await page.getByLabel('Archivo ZIP del proyecto').setInputFiles(file);
    const pending = page.waitForResponse(response => response.url().includes('/api/projects/import/zip') && response.request().method() === 'POST');
    await page.getByRole('button', { name: 'Importar proyecto', exact: true }).click();
    expect((await pending).status()).toBe(201);
    await expect(page.getByRole('status')).toContainText('Proyecto importado:');
  } finally { await rm(root, { recursive: true, force: true }); }
}

export async function registerAndLogin(request: APIRequestContext, username = `e2e-${randomUUID().replaceAll('-', '').slice(0, 20)}`) {
  const password = `${randomUUID()} secure phrase`;
  async function token() { const response = await request.get('/api/auth/csrf'); expect(response.ok()).toBe(true); return await response.json() as { headerName: string; token: string }; }
  let csrf = await token();
  const registered = await request.post('/api/auth/register', { data: { username, password }, headers: { [csrf.headerName]: csrf.token } });
  expect(registered.status(), await registered.text()).toBe(201);
  csrf = await token();
  const logged = await request.post('/api/auth/login', { form: { username, password }, headers: { [csrf.headerName]: csrf.token } });
  expect(logged.status(), await logged.text()).toBe(200);
  return { username, password, account: await logged.json() };
}

// One real login per worker avoids consuming the production throttle for every UI test.
export const test = base.extend<{}, { accountSession: StoredSession }>({
  accountSession: [async ({ playwright }, use, workerInfo) => {
    const baseURL = workerInfo.project.use.baseURL;
    if (!baseURL) throw new Error('Configure the test baseURL before registering an account.');
    const request = await playwright.request.newContext({ baseURL });
    await registerAndLogin(request);
    await use(await request.storageState());
    await request.dispose();
  }, { scope: 'worker' }],
  storageState: async ({ accountSession }, use) => { await use(accountSession); },
  request: async ({ context }, use) => { await use(context.request); },
});
export { expect };
