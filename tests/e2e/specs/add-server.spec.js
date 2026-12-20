// add-server.spec.js: the "add server" page honesty contract.
//   - cloud provider form (Hetzner/DO/Vultr) is visibly NOT IMPLEMENTED:
//     disabled inputs + a badge — never a working-looking button
//   - the SSH-bootstrap form exists and reports the REAL failure when the
//     host is unreachable (no fake success)
const { test, expect } = require('@playwright/test');
const { login } = require('./helpers');

test('cloud provider form is honestly marked not implemented', async ({ page }) => {
  await login(page);
  await page.goto('/servers/add');
  // The provider section is disabled and shows an explicit not-implemented
  // marker (class-agnostic: badge-ni or badge-warning both count).
  const ni = page.locator('.badge-ni, .badge-warning, [title*="Not implemented"]').first();
  await expect(ni).toBeVisible({ timeout: 10_000 });
  await expect(page.locator('fieldset[disabled]').first()).toBeVisible();
  // Every input inside the disabled fieldset must actually be disabled.
  const fieldset = page.locator('fieldset[disabled], .provider-form[disabled], [data-provider-form]').first();
  if (await fieldset.count()) {
    const inputs = fieldset.locator('input,select,button:not([data-action="noop"])');
    const n = await inputs.count();
    for (let i = 0; i < n; i++) {
      await expect(inputs.nth(i)).toBeDisabled();
    }
  }
});

test('SSH bootstrap failure is surfaced honestly (unreachable host)', async ({ page }) => {
  await login(page);
  await page.goto('/servers/add');
  // The existing-server form: name + ip. 127.0.0.1 port 1 refuses instantly.
  const nameInput = page.locator('input[name="name"], #name').first();
  const ipInput = page.locator('input[name="ip"], #ip').first();
  await nameInput.fill('e2e-unreachable');
  await ipInput.fill('127.0.0.1');
  const portInput = page.locator('input[name="ssh_port"], #port');
  if (await portInput.count()) await portInput.fill('1');
  const submit = page.locator('button[type="submit"], .btn-primary').last();
  await submit.click();
  // The honest failure: an error toast naming the problem.
  await expect(page.locator('.toast-error, .toast-warn').first()).toBeVisible({ timeout: 20_000 });
});
