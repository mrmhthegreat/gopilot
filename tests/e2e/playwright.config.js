// Playwright config for the GoPilot end-to-end suite.
//
// Prereq: a REAL master + agent are booted by global-setup.js (binaries are
// built from this repo; the admin is registered via the real setup-token
// flow; the agent enrolls with a one-time token and pins the master CA).
//
// Run:  cd tests/e2e && npx playwright install chromium && npm test
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './specs',
  timeout: 60_000,
  retries: 0,
  workers: 1,
  reporter: 'list',
  use: {
    baseURL: process.env.E2E_BASE_URL || 'https://127.0.0.1:9443',
    ignoreHTTPSErrors: true, // the master runs with its own internal CA
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  globalSetup: './global-setup.js',
  globalTeardown: './global-teardown.js',
});
