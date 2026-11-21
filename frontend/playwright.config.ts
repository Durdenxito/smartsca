import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';

const backendPort = Number(process.env.SMARTSCA_TEST_BACKEND_PORT || 18080);
const frontendPort = Number(process.env.SMARTSCA_TEST_FRONTEND_PORT || 15173);
const suite = process.env.SMARTSCA_TEST_SUITE || 'all';
if (!['all', 'ui', 'acceptance'].includes(suite)) throw new Error('Unknown test suite.');
for (const port of [backendPort, frontendPort]) {
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid test port.');
}
const jar = resolve(process.env.SMARTSCA_TEST_JAR || '../.codex/runtime/smartsca-testing.jar');
if (/["\r\n]/.test(jar)) throw new Error('Invalid test JAR path.');
const reports = resolve(process.env.SMARTSCA_TEST_REPORT_DIR || './test-results', suite);

export default defineConfig({
  testDir: './tests',
  workers: 1,
  retries: 0,
  timeout: 150_000,
  outputDir: resolve(reports, 'artifacts'),
  reporter: [
    ['list'],
    ['html', { outputFolder: resolve(reports, 'html'), open: 'never' }],
    ['json', { outputFile: resolve(reports, 'results.json') }],
    ['junit', { outputFile: resolve(reports, 'junit.xml') }],
  ],
  projects: [
    { name: 'ui', grepInvert: /@uat/ },
    { name: 'acceptance', grep: /@uat/, use: { trace: 'on', screenshot: 'on' } },
  ],
  use: { baseURL: `http://127.0.0.1:${frontendPort}`, trace: 'retain-on-failure' },
  webServer: [
    {
      command: `java -jar "${jar}" --server.port=${backendPort} --management.server.port=-1 --debug=false --logging.level.root=WARN`,
      env: { SMARTSCA_ENRICHMENT_ENABLED: 'false' },
      url: `http://127.0.0.1:${backendPort}/api/auth/me`,
      timeout: 120_000,
      reuseExistingServer: false,
    },
    {
      command: `npm run dev -- --host 127.0.0.1 --port ${frontendPort} --strictPort`,
      env: { SMARTSCA_API_TARGET: `http://127.0.0.1:${backendPort}` },
      url: `http://127.0.0.1:${frontendPort}`,
      reuseExistingServer: false,
    },
  ],
});
