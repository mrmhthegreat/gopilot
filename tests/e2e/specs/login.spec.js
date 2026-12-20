// login.spec.js: the real login flow end to end.
//   - wrong credentials show the server's error, no redirect
//   - the correct credentials land on the dashboard
//   - /?expired=1 shows the session-expired notice (the api() wrapper
//     redirects here when a refresh fails)
const { test, expect } = require('@playwright/test');
const { login } = require('./helpers');

test('wrong credentials are rejected with a visible error', async ({ page }) => {
  await page.goto('/');
  // NOTE: use a BOGUS username, not the real admin - one failed login for
  // the real account starts the 1s exponential-backoff lockout and would
  // 429 the next test's legit login.
  await page.fill('#username', 'no-such-user-e2e');
  await page.fill('#password', 'definitely-wrong-password');
  await page.click('#login-submit');
  // Stay on the login page with an error toast.
  await expect(page).toHaveURL(/\/$/);
  await expect(page.locator('.toast-error')).toBeVisible({ timeout: 10_000 });
});

test('correct credentials reach the dashboard', async ({ page }) => {
  await login(page);
  await expect(page.locator('.sidebar-brand')).toContainText('GoPilot');
});

test('session-expired notice renders when redirected with ?expired=1', async ({ page }) => {
  await page.goto('/?expired=1');
  await expect(page.locator('#session-expired')).toBeVisible();
  await expect(page.locator('#session-expired')).toContainText(/expired/i);
});
