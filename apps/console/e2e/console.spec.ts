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

for (const viewport of [{ name: 'desktop', width: 1440, height: 1000 }, { name: 'mobile', width: 390, height: 844 }]) {
  test(`Console fixture-based design and inventory remain accessible on ${viewport.name}`, async ({ page }, testInfo) => {
    await page.setViewportSize(viewport);
    const organizationId = '00000000-0000-4000-8000-000000000012';
    const userId = '00000000-0000-4000-8000-000000000011';
    const identity = { user: { id: userId, email: 'design@example.test', display_name: 'Alex Morgan', email_verified: true, mfa_enabled: false }, memberships: [{ id: 'membership-fixture', organization_id: organizationId, role: 'owner', status: 'approved' }], organization_id: organizationId, role: 'owner' };
    const records: Record<string, unknown[]> = {
      workers: [
        { id: 'worker-amsterdam', name: 'Amsterdam edge', status: 'active', desired_revision: 14, applied_revision: 14, last_seen_at: '2026-11-28T08:40:00Z' },
        { id: 'worker-london', name: 'London gateway', status: 'active', desired_revision: 9, applied_revision: 8, last_seen_at: '2026-11-28T08:39:00Z' },
        { id: 'worker-frankfurt', name: 'Frankfurt edge', status: 'disabled', desired_revision: 4, applied_revision: 4, last_seen_at: null },
      ],
      resources: [{ id: 'resource-fixture', name: 'Internal documentation', vpn_id: 'vpn-fixture', destination: '10.42.0.20/32', protocol: 'tcp', port_from: 443, port_to: 443, status: 'active' }],
      vpns: [{ id: 'vpn-fixture', name: 'Studio network', worker_id: 'worker-amsterdam', status: 'active', endpoint: '192.0.2.1:51820', country_code: 'NL', city: 'Amsterdam', public_key_confirmed: true }],
    };
    // Public UI fixtures verify presentation only; the real-API smoke below remains separate.
    await page.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith('/auth/login')) return route.fulfill({ json: { access_token: 'public-ui-fixture-access', refresh_token: 'public-ui-fixture-refresh', expires_in: 300 } });
      if (path.endsWith('/me')) return route.fulfill({ json: identity });
      if (path.endsWith('/admin/overview')) return route.fulfill({ json: { counts: { users: 24, devices: 18, workers: 3, vpns: 4, configurations: 7, resources: 12 }, pending_memberships: 2, pending_devices: 1, workers_pending: 1, plans_pending: 3 } });
      return route.fulfill({ json: { items: records[path.split('/').pop()!] ?? [] } });
    });
    await page.goto('http://127.0.0.1:5173');
    await page.getByLabel('Email address').fill(identity.user.email);
    await page.getByLabel('Password', { exact: true }).fill('Public-UI-Fixture-Only');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Operational Health' })).toBeVisible();
    await expect(page.getByText('Unmeasured', { exact: true })).toBeVisible();
    await expect(page.getByText(/not a live network topology/)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(accessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`console-overview-${viewport.name}.png`), fullPage: true });
    await page.getByRole('navigation').getByRole('button', { name: 'Workers' }).click();
    await expect(page.getByRole('heading', { name: 'Workers', exact: true })).toBeVisible();
    await page.getByLabel('Search workers').fill('London');
    await expect(page.locator('tbody tr')).toHaveCount(1);
    await expect(page.getByText('Enforcement pending', { exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: testInfo.outputPath(`console-workers-${viewport.name}.png`), fullPage: true });
    await page.getByRole('navigation').getByRole('button', { name: 'Resources' }).click();
    await page.getByRole('button', { name: 'Create resource', exact: true }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    const dialogAccessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
    expect(dialogAccessibility.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) }))).toEqual([]);
    await page.screenshot({ path: testInfo.outputPath(`console-editor-${viewport.name}.png`), fullPage: true });
    await page.getByRole('button', { name: 'Close dialog', exact: true }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
  });
}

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
