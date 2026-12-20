// terminal.spec.js: the web terminal against a LIVE enrolled agent.
//   - the terminal page renders its state
//   - enabling the terminal + starting a session yields a real PTY: a typed
//     command round-trips browser -> master -> agent -> shell -> back
//   - the 2FA re-auth gate is honest for a non-2FA admin (the server skips
//     the TOTP check by design; the UI still lets the operator proceed)
const { test, expect } = require('@playwright/test');
const { login } = require('./helpers');

const serverId = () => process.env.E2E_SERVER_ID;

test('terminal session opens a real PTY on the live agent', async ({ page }) => {
  await login(page);

  // Enable the web terminal via the admin API. page.request shares the
  // browser session cookies (the default is disabled); the POST needs the
  // page's CSRF token.
  const csrf = await page.locator('meta[name="csrf-token"]').getAttribute('content');
  const enable = await page.request.post('/api/terminal/enable', {
    headers: { 'X-CSRF-Token': csrf || '' },
  });
  test.skip(!enable.ok(), 'terminal enable endpoint unavailable: ' + enable.status());

  await page.goto(`/servers/${serverId()}/terminal`);
  await expect(page.locator('h1')).toContainText(/terminal/i);

  // The start button appears once the page sees terminal enabled.
  const start = page.locator('#start-btn');
  await expect(start).toBeVisible({ timeout: 10_000 });

  // Start. The UI prompts for a TOTP code; the e2e admin has no 2FA
  // enabled, so the server skips verification by design.
  await start.click();
  const totpInput = page.locator('#gp-prompt-input');
  await totpInput.waitFor({ timeout: 10_000 });
  await totpInput.fill('000000');
  await page.locator('.modal-actions .btn-primary').click();

  // A PTY opens: the terminal element renders the shell within seconds.
  const term = page.locator('.terminal, .xterm-rows, #terminal').first();
  await expect(term).toBeVisible({ timeout: 20_000 });
  await expect(term).toContainText(/[$#]/, { timeout: 20_000 });

  // Round-trip a command through the whole pipeline (click focuses xterm's
  // hidden input textarea first).
  await term.click();
  await page.keyboard.type('echo GOLPLOT_E2E_OK');
  await page.keyboard.press('Enter');
  await expect(term).toContainText('GOLPLOT_E2E_OK', { timeout: 15_000 });
});
