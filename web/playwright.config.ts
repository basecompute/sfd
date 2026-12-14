import { mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defineConfig, devices } from '@playwright/test';

const firefoxHome = join(tmpdir(), 'sfd-playwright-firefox-home');
mkdirSync(join(firefoxHome, 'Library', 'Application Support'), { recursive: true });

const gatewayPort = Number(process.env.GATEWAY_PORT ?? 4310);
const apiPort = Number(process.env.MOCK_API_PORT ?? 4311);
const backend = process.env.E2E_BACKEND ?? 'mock';
const apiUrl = process.env.API_URL ?? `http://127.0.0.1:${String(apiPort)}`;

type Server = { command: string; url: string; reuseExistingServer: boolean; env: Record<string, string>; stdout: 'ignore'; stderr: 'pipe' };
const servers: Server[] = [
  {
    command: `exec node e2e/support/gateway.mjs`,
    url: `http://127.0.0.1:${String(gatewayPort)}/__csp/reports`,
    reuseExistingServer: false,
    env: { EXIT_WITH_PARENT: '1', GATEWAY_PORT: String(gatewayPort), API_URL: apiUrl, UPSTREAM_SERVES_UI: backend === 'mock' || process.env.E2E_LOCAL_DIST === '1' ? '0' : '1' },
    stdout: 'ignore',
    stderr: 'pipe',
  },
];
if (backend === 'mock') {
  servers.unshift({
    command: `exec node e2e/support/mock-api.mjs`,
    url: `http://127.0.0.1:${String(apiPort)}/__test/ready`,
    reuseExistingServer: false,
    env: { EXIT_WITH_PARENT: '1', MOCK_API_PORT: String(apiPort), GATEWAY_PORT: String(gatewayPort), API_URL: apiUrl },
    stdout: 'ignore',
    stderr: 'pipe',
  });
}

const desktop = { width: 1440, height: 900 };
const tablet = { width: 820, height: 1180 };

export default defineConfig({
  testDir: './e2e',
  testMatch: backend === 'demo' ? /demo\.spec\.ts/ : /.*\.spec\.ts/,
  testIgnore: backend === 'demo' ? [] : [/demo\.spec\.ts/],
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list']],
  use: {
    baseURL: `http://127.0.0.1:${String(gatewayPort)}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: desktop } },
    {
      name: 'firefox',
      use: { ...devices['Desktop Firefox'], viewport: desktop, launchOptions: { env: { ...process.env, CFFIXED_USER_HOME: firefoxHome } } },
    },
    {
      name: 'webkit',
      use: { ...devices['Desktop Safari'], viewport: desktop, screenshot: 'off', trace: { mode: 'retain-on-failure', screenshots: false, snapshots: true } },
    },
    { name: 'tablet', grep: /@tablet/, use: { ...devices['Desktop Chrome'], viewport: tablet, hasTouch: true } },
  ],
  globalSetup: './e2e/support/global-setup.ts',
  globalTeardown: './e2e/support/global-teardown.ts',
  webServer: servers,
});
