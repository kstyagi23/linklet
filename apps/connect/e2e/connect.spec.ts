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
  await expect(page.locator('.connect-identity-figure')).toHaveCount(0);
  await expect(page.locator('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
  await expect(page.getByRole('button', { name: 'Overview', exact: true })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.connect-live-flow .flow-node')).toHaveCount(0);
  await expect(page.locator('.connect-live-flow .flow-pulse')).toHaveCount(0);
  expect(ipcRequests).toEqual([]);
  const activityBox = await page.locator('.connect-activity-slot').boundingBox();
  const graphBox = await page.locator('.connect-live-flow').boundingBox();
  expect(activityBox!.x).toBeGreaterThan(graphBox!.x + graphBox!.width);
  expect(graphBox!.width).toBeGreaterThan(activityBox!.width);
  expect(await page.evaluate(() => document.documentElement.scrollHeight <= window.innerHeight)).toBe(true);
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
  await page.getByRole('button', { name: 'Networks', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Networks', exact: true })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('region', { name: 'Authorized network catalog' })).toBeFocused();
  await expect(page.getByRole('heading', { name: 'Your Networks' })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.getByRole('button', { name: 'Overview', exact: true }).click();
  await expect(page.getByRole('region', { name: 'Connection overview' })).toBeFocused();
  await expect(page.locator('.connect-flow-slot')).toBeVisible();
});

for (const viewport of [{ name: 'desktop', width: 1120, height: 840 }, { name: 'minimum-window', width: 880, height: 680 }, { name: 'mobile-browser', width: 390, height: 844 }]) {
  test(`Explicit Connect preview preserves accessible candidate controls at ${viewport.name}`, async ({ page }, testInfo) => {
    test.skip(!process.env.LINKLET_CONNECT_PREVIEW_URL, 'Requires a separately opted-in development preview; never substitute it for the native bridge tests.');
    await page.setViewportSize(viewport);
    await page.goto(process.env.LINKLET_CONNECT_PREVIEW_URL!);
    await expect(page.getByRole('heading', { name: 'Simulation: no tunnel', exact: true })).toBeVisible();
    await expect(page.locator('.connect-identity-figure')).toHaveCount(0);
    await expect(page.locator('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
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
    await page.getByRole('button', { name: 'Networks', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Authorized network catalog' })).toBeFocused();
    await expect(design).toBeChecked();
    await page.getByRole('button', { name: 'Overview', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Connection overview' })).toBeFocused();
    await expect(page.locator('.connect-flow-slot')).toBeVisible();
    await expect(design).toBeChecked();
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

test('Explicit test-only native invoke fixture renders measured branching peers without IPC or resource attribution', async ({ page }, testInfo) => {
  const ipcRequests: string[] = [];
  page.on('request', request => { if (request.url().includes(':43129') || request.url().includes('ipc.token')) ipcRequests.push(request.url()); });
  // This page-only stub never becomes an application fallback or touches native networking.
  await page.addInitScript(() => {
    const state = { schema_version: 1, state: 'connected', simulation: false, authenticated: true,
      device: { id: 'fixture-desktop', name: 'Measured test desktop', platform: 'windows', status: 'approved' },
      selected_configurations: ['fixture-design', 'fixture-observe'], plan_id: 'a1111111-1111-4111-8111-111111111111', revision: 1,
      expires_at: null, reachability: 'unchecked', error: null, operation_pending: false };
    const catalog = { vpns: [
      { id: 'fixture-research', name: 'Research', country_code: 'DE', city: 'Frankfurt', configurations: [
        { id: 'fixture-design', name: 'Design resources', resources: [{ id: 'fixture-assets', name: 'Assets', destination: '10.50.0.0/24', protocol: 'tcp', port_from: 443, port_to: 443 }] },
      ] },
      { id: 'fixture-operations', name: 'Operations', country_code: 'US', city: 'Ashburn', configurations: [
        { id: 'fixture-observe', name: 'Observability', resources: [{ id: 'fixture-metrics', name: 'Metrics', destination: '10.70.0.0/24', protocol: 'tcp', port_from: 443, port_to: 443 }] },
      ] },
    ] };
    let reads = 0;
    Object.defineProperty(window, '__TAURI_INTERNALS__', { configurable: true, value: { invoke: async (command: string) => {
      if (command === 'linklet_status') return { ...state };
      if (command === 'linklet_catalog') return catalog;
      if (command !== 'linklet_diagnostics') throw { code: 'invalid_input' };
      reads += 1;
      return { status: { ...state }, peers: [], native_verified: false,
        traffic: { schema_version: 1, plan_id: state.plan_id, counter_epoch: 'b1111111-1111-4111-8111-111111111111',
          sampled_at: new Date().toISOString(), sample_tick_ms: reads * 4000, peers: [
            { vpn_id: 'fixture-research', last_handshake_at: null, rx_bytes: String(reads * 4096), tx_bytes: String(reads * 2048) },
            { vpn_id: 'fixture-operations', last_handshake_at: null, rx_bytes: String(reads * 2048), tx_bytes: String(reads * 1024) },
          ] } };
    } } });
  });
  await page.setViewportSize({ width: 1120, height: 840 });
  await page.goto('http://127.0.0.1:1420');
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toBeVisible();
  await expect(page.locator('.connect-live-flow .flow-pulse')).toHaveCount(4, { timeout: 15000 });
  const flow = page.getByRole('region', { name: 'Live network flow' });
  await expect(page.locator('.connect-identity-figure')).toHaveCount(0);
  expect(Number(await page.locator('.connect-activity-slot').getAttribute('data-sample-count'))).toBeGreaterThan(0);
  await expect(flow.getByRole('button', { name: 'Inspect This Desktop' })).toBeVisible();
  await expect(flow.getByRole('button', { name: 'Inspect Research' })).toBeVisible();
  await expect(flow.getByRole('button', { name: 'Inspect Operations' })).toBeVisible();
  await expect(flow.getByRole('button', { name: 'Inspect Assets' })).toHaveCount(0);
  await expect(flow.getByRole('button', { name: 'Inspect Metrics' })).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath('connect-measured-canvas-desktop.png'), fullPage: true });
  await flow.getByRole('button', { name: 'Inspect Research' }).focus();
  await page.keyboard.press('Enter');
  await expect(flow.locator('.flow-inspector')).toContainText('TX 512 B/s');
  await expect(flow.locator('.flow-inspector')).toContainText('RX 1 KB/s');
  for (const viewport of [{ name: 'desktop', width: 1120, height: 840 }, { name: 'minimum-window', width: 880, height: 680 }, { name: 'mobile-browser', width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    if (viewport.width <= 760) await page.getByRole('button', { name: 'Apply candidate', exact: true }).scrollIntoViewIfNeeded();
    else await expect(page.getByRole('button', { name: 'Disconnect', exact: true })).toBeInViewport();
    await expect(page.getByRole('button', { name: 'Apply candidate', exact: true })).toBeInViewport();
    if (viewport.width > 760) {
      const activityBox = await page.locator('.connect-activity-slot').boundingBox();
      const graphBox = await flow.boundingBox();
      const catalogBox = await page.getByRole('region', { name: 'Authorized network catalog' }).boundingBox();
      const candidateBox = await page.getByRole('region', { name: 'Complete candidate' }).boundingBox();
      expect(activityBox!.x).toBeGreaterThan(graphBox!.x + graphBox!.width);
      expect(graphBox!.width).toBeGreaterThan(activityBox!.width);
      expect(catalogBox!.y).toBeGreaterThanOrEqual(activityBox!.y + activityBox!.height);
      expect(candidateBox!.y).toBeGreaterThan(catalogBox!.y);
      expect(await page.evaluate(() => document.documentElement.scrollHeight <= window.innerHeight)).toBe(true);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(accessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`connect-measured-${viewport.name}.png`), fullPage: true });
  }
  expect(ipcRequests).toEqual([]);
});
