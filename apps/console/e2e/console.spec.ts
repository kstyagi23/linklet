import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('Console loads with no credentials and accessible login validation', async ({ page }, testInfo) => {
  await page.goto('http://127.0.0.1:5173');
  await expect(page).toHaveTitle('Linklet Console');
  await expect(page.getByLabel('Email address')).toHaveValue('');
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByText('Enter a valid email address.')).toBeVisible();
  await expect(page.getByLabel('Email address')).toHaveAttribute('aria-invalid', 'true');
  await page.screenshot({ path: testInfo.outputPath('console-login.png'), fullPage: true });
  const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  expect(accessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
});

test('Console login remains usable at a mobile browser viewport without a mobile application', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('http://127.0.0.1:5173');
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.getByRole('button', { name: 'Verify email', exact: true }).click();
  await expect(page.getByLabel('Verification token')).toBeVisible();
});

test('Console authenticated real API smoke', async ({ page }) => {
  test.skip(!process.env.LINKLET_E2E_EMAIL || !process.env.LINKLET_E2E_PASSWORD, 'Explicit test identity and running real control plane required; never substitute fixtures.');
  await page.goto('http://127.0.0.1:5173');
  await page.getByLabel('Email address').fill(process.env.LINKLET_E2E_EMAIL!);
  await page.getByLabel('Password', { exact: true }).fill(process.env.LINKLET_E2E_PASSWORD!);
  if (process.env.LINKLET_E2E_TOTP) await page.getByLabel('Authenticator code').fill(process.env.LINKLET_E2E_TOTP);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Operational Health' })).toBeVisible();
  await expect(page.getByText('Unmeasured', { exact: true })).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'Workers' }).click();
  await expect(page.getByRole('heading', { name: 'Workers', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
});
