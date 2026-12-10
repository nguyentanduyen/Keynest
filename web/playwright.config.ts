import { defineConfig, devices } from '@playwright/test';

const PORT = 18543;

/**
 * End-to-end tests against a real Keynest (built server + built UI).
 * Locally they use the installed Chrome (no browser download); CI installs
 * Playwright's Chromium. Run `npm run build` first.
 */
export default defineConfig({
  testDir: './e2e',
  globalTeardown: './e2e/teardown.ts',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
    ...devices['Desktop Chrome'],
    viewport: { width: 1440, height: 900 },
    channel: process.env.CI ? undefined : (process.env.E2E_CHANNEL ?? 'chrome'),
  },
  webServer: {
    command: 'node e2e/server.mjs',
    url: `http://127.0.0.1:${PORT}/api/status`,
    reuseExistingServer: false,
    stdout: 'pipe',
    timeout: 60_000,
  },
});
