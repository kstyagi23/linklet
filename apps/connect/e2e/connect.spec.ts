import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('Browser Connect honestly exposes no native bridge or fake connected state', async ({ page }, testInfo) => {
  const ipcRequests: string[] = [];
  page.on('request', request => { if (request.url().includes(':43129') || request.url().includes('ipc.token')) ipcRequests.push(request.url()); });
  await page.goto('http://127.0.0.1:1420');
  await expect(page).toHaveTitle('Linklet Connect');
  await expect(page.getByRole('heading', { name: 'Desktop bridge unavailable' })).toBeVisible();
  await expect(page.getByText('Native bridge unavailable in browser')).toBeVisible();
  await expect(page.getByRole('checkbox')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toHaveCount(0);
  expect(ipcRequests).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('connect-browser.png'), fullPage: true });
  const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  expect(accessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
});

test('Connect browser layout has readable narrow-screen hierarchy, not a mobile native implementation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('http://127.0.0.1:1420');
  await expect(page.getByRole('heading', { name: 'Desktop bridge unavailable' })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await expect(page.getByRole('heading', { name: 'Your Networks' })).toBeVisible();
});
