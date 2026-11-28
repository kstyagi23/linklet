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
  await expect(page.getByText('Live telemetry unavailable', { exact: true })).toBeVisible();
  await expect(page.locator('.connect-live-flow .flow-node')).toHaveCount(0);
  await expect(page.locator('.connect-live-flow .flow-pulse')).toHaveCount(0);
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

for (const viewport of [{ name: 'desktop', width: 1120, height: 840 }, { name: 'minimum-window', width: 880, height: 680 }, { name: 'mobile-browser', width: 390, height: 844 }]) {
  test(`Explicit Connect preview preserves accessible candidate controls at ${viewport.name}`, async ({ page }, testInfo) => {
    test.skip(!process.env.LINKLET_CONNECT_PREVIEW_URL, 'Requires a separately opted-in development preview; never substitute it for the native bridge tests.');
    await page.setViewportSize(viewport);
    await page.goto(process.env.LINKLET_CONNECT_PREVIEW_URL!);
    await expect(page.getByRole('heading', { name: 'Simulation: no tunnel', exact: true })).toBeVisible();
    await expect(page.getByText('Traffic not measured in simulation', { exact: true })).toBeVisible();
    await expect(page.locator('.connect-live-flow .flow-node')).toHaveCount(0);
    await expect(page.locator('.connect-live-flow .flow-pulse')).toHaveCount(0);
    await expect(page.locator('.connect-live-flow')).not.toContainText(/\b0 B\b/);
    const design = page.getByRole('checkbox', { name: 'Design resources in Preview research', exact: true });
    await expect(design).toBeVisible();
    await design.focus();
    await page.keyboard.press('Space');
    await expect(design).toBeChecked();
    await expect(page.getByText('Unapplied changes', { exact: true })).toBeVisible();
    if (viewport.width <= 760) await page.getByRole('button', { name: 'Preview candidate', exact: true }).scrollIntoViewIfNeeded();
    await expect(page.getByRole('button', { name: 'Preview candidate', exact: true })).toBeInViewport();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(accessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`connect-candidate-${viewport.name}.png`), fullPage: true });
    await page.getByRole('button', { name: 'Reset', exact: true }).click();
    await expect(design).not.toBeChecked();
    await design.check();
    await page.getByRole('button', { name: 'Preview candidate', exact: true }).click();
    await expect(page.getByText('Preview candidate saved. No tunnel has been activated.', { exact: true })).toBeVisible();
    await expect(page.getByText('Preview saved', { exact: true })).toBeVisible();
    await expect(page.locator('.connect-live-flow .flow-node')).toHaveCount(0);
    await expect(page.locator('.connect-live-flow .flow-pulse')).toHaveCount(0);
    await page.getByRole('button', { name: 'View diagnostics', exact: true }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await expect(page.getByText('Not natively verified', { exact: true })).toBeVisible();
    const diagnosticsAccessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(diagnosticsAccessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`connect-diagnostics-${viewport.name}.png`), fullPage: true });
    await page.getByRole('button', { name: 'Close dialog', exact: true }).click();
    await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
    await expect(design).not.toBeChecked();
    await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toHaveCount(0);
  });
}
