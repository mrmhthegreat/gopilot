// Shared helpers for the GoPilot e2e specs: login through the REAL form
// (the same flow a user takes) and keep the session in the browser context.
const { expect } = require('@playwright/test');

async function login(page) {
  const user = process.env.E2E_ADMIN_USER;
  const pass = process.env.E2E_ADMIN_PASS;
  await page.goto('/');
  await page.fill('#username', user);
  await page.fill('#password', pass);
  await page.click('#login-submit');
  await expect(page).toHaveURL(/dashboard/, { timeout: 15_000 });
}

module.exports = { login };
