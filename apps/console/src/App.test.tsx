import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { ApiError, ControlPlaneClient } from './api';
import { Overview } from './Overview';
import { NetworkActivityPanel } from './NetworkActivityPanel';
import { formatTrafficBytes, LiveNetworkFlow, TrafficActivityChart, trafficRates } from '@linklet/ui';
import type { TrafficSample } from '@linklet/ui';
import type { Entity, Identity, Role } from './types';

const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
const memberId = '00000000-0000-4000-8000-000000000010';
const userId = '00000000-0000-4000-8000-000000000011';
const organizationId = '00000000-0000-4000-8000-000000000012';

function server({ role = 'owner', membership = 'approved', rows = {} }: { role?: Role; membership?: string; rows?: Record<string, Entity[]> } = {}) {
  const identity: Identity = { user: { id: userId, email: 'operator@example.test', display_name: 'Test Operator', email_verified: true, mfa_enabled: true }, memberships: [{ id: memberId, organization_id: organizationId, role, status: membership }], organization_id: organizationId, role };
  const fetch = vi.fn(async (url: string, options: RequestInit) => {
    if (url.endsWith('/auth/login')) return json({ access_token: 'not-rendered-access-token', refresh_token: 'not-rendered-refresh-token', expires_in: 300, user: identity.user });
    if (url.endsWith('/me')) return json(identity);
    if (url.endsWith('/admin/overview')) return json({ counts: { users: 1, workers: 0, devices: 0, vpns: 0, resources: 0, configurations: 0 }, pending_memberships: 0, pending_devices: 0, workers_pending: 0, plans_pending: 0 });
    if (url.endsWith('/admin/network-activity')) return json({ schema_version: 1, generated_at: new Date().toISOString(), poll_after_seconds: 10, traffic_source: 'device_wireguard', reachability: 'unchecked', truncated: false, devices: [], vpns: [], plans: [] });
    if (url.endsWith('/admin/worker-registration-tokens')) return json({ token: 'one-time-registration-secret', expires_at: '2030-01-01T12:00:00Z', organization_id: organizationId });
    if (options.method === 'PATCH') return json({ status: 'approved' });
    if (url.endsWith('/auth/logout')) return json({ status: 'logged_out' });
    return json({ items: rows[url.split('/').pop()!] ?? [] });
  });
  vi.stubGlobal('fetch', fetch); return { fetch, identity };
}

async function signIn() {
  const user = userEvent.setup();
  await screen.findByRole('button', { name: 'Sign in' });
  await user.type(screen.getByLabelText('Email address'), 'operator@example.test');
  await user.type(screen.getByLabelText('Password'), 'Explicit-Test-Password');
  await user.click(screen.getByRole('button', { name: 'Sign in' }));
  return user;
}

async function navigateTo(user: ReturnType<typeof userEvent.setup>, name: 'People' | 'Workers') {
  const navigation = within(screen.getByRole('navigation', { name: 'Console sections' }));
  await user.click(navigation.getByText(name === 'People' ? 'Identity' : 'Network', { selector: 'summary', exact: true }));
  await user.click(navigation.getByRole('button', { name }));
}

afterEach(() => vi.unstubAllGlobals());

it('presents reported counts and waits for real telemetry without drawing fake flows', async () => {
  const onNavigate = vi.fn();
  render(<Overview overview={{ counts: { users: 24, devices: 18, workers: 3, vpns: 4, configurations: 7, resources: 12 }, pending_memberships: 2, pending_devices: 1, workers_pending: 1, plans_pending: 3 }} workers={[]} refreshedAt={null} onNavigate={onNavigate} />);
  const signals = screen.getByLabelText('Control-plane summary');
  expect(signals).toHaveTextContent(/Workers awaiting revision\s*1/);
  expect(signals).toHaveTextContent(/Connection plans pending\s*3/);
  expect(screen.getByText('Unmeasured')).toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Live network flow' })).toBeInTheDocument();
  expect(screen.getByText('No peer activity reported')).toBeInTheDocument();
  expect(document.querySelector('.flow-pulse')).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: /People.*24/ }));
  expect(onNavigate).toHaveBeenCalledWith('users');
  await userEvent.click(screen.getByRole('button', { name: /Device requests/ }));
  expect(onNavigate).toHaveBeenLastCalledWith('devices');
});

const traffic: TrafficSample = { schema_version: 1, plan_id: 'plan-fixture', counter_epoch: '11111111-1111-4111-8111-111111111111', sampled_at: '2026-11-28T09:00:00Z', sample_tick_ms: 1000,
  peers: [{ vpn_id: 'vpn-fixture', last_handshake_at: null, rx_bytes: '9007199254740995', tx_bytes: '2000' }] };

it('derives exact deltas without inventing rates for first, reset, duplicate, stale or malformed samples', () => {
  expect(trafficRates(null, traffic).get('vpn-fixture')).toEqual({ rxRate: null, txRate: null });
  const next = { ...traffic, sample_tick_ms: 2000, peers: [{ ...traffic.peers[0], rx_bytes: '9007199254742019', tx_bytes: '4048' }] };
  expect(trafficRates(traffic, next).get('vpn-fixture')).toEqual({ rxRate: 1024, txRate: 2048 });
  expect(trafficRates(next, next).get('vpn-fixture')).toEqual({ rxRate: null, txRate: null });
  expect(trafficRates(next, { ...next, counter_epoch: '22222222-2222-4222-8222-222222222222', sample_tick_ms: 3000 }).get('vpn-fixture')).toEqual({ rxRate: null, txRate: null });
  expect(trafficRates(next, { ...traffic, sample_tick_ms: 3000 }).get('vpn-fixture')).toEqual({ rxRate: null, txRate: null });
  expect(trafficRates(traffic, { ...next, sample_tick_ms: 32_000 }).get('vpn-fixture')).toEqual({ rxRate: null, txRate: null });
  expect(trafficRates(traffic, { ...next, peers: [{ ...next.peers[0], tx_bytes: '18446744073709551616' }] }).size).toBe(0);
  expect(trafficRates(traffic, { ...next, peers: [next.peers[0], next.peers[0]] }).size).toBe(0);
  expect(formatTrafficBytes('18446744073709551615')).toMatch(/EB$/);
  expect(formatTrafficBytes(null)).toBe('Not measured');
});

it('suppresses simulated traffic even when populated peers and positive rates reach the visualization', () => {
  render(<LiveNetworkFlow nodes={[{ id: 'device', label: 'Desktop', kind: 'device' }, { id: 'vpn', label: 'Gateway', kind: 'vpn' }]} links={[{ id: 'peer', source: 'device', target: 'vpn', state: 'observed', txRate: 2000, rxRate: 1000, txBytes: '2000', rxBytes: '1000', sampledAt: traffic.sampled_at, lastHandshakeAt: traffic.sampled_at }]} availability="simulation" />);
  expect(screen.getByText('Traffic not measured in simulation')).toBeInTheDocument();
  expect(document.querySelector('.flow-pulse')).toBeNull();
  expect(screen.queryByRole('group', { name: 'Device to VPN flow diagram' })).not.toBeInTheDocument();
});

it('draws the activity curve only from supplied measured history and suppresses simulation history', () => {
  const chart = render(<TrafficActivityChart points={[]} availability="waiting" />);
  expect(document.querySelector('.traffic-chart-line')).toBeNull();
  expect(screen.getByText('No measured history yet')).toBeInTheDocument();
  chart.rerender(<TrafficActivityChart points={[{ at: 1000, rx: 1024, tx: 512 }, { at: 2000, rx: 2048, tx: 1024 }]} availability="live" />);
  expect(document.querySelector('.traffic-chart-line')).not.toBeNull();
  expect(screen.getByText('3 KB/s')).toBeInTheDocument();
  chart.rerender(<TrafficActivityChart points={[{ at: 1000, rx: 1024, tx: 512 }]} availability="simulation" />);
  expect(document.querySelector('.traffic-chart-point')).toBeNull();
  expect(screen.getByText('Simulation does not measure traffic')).toBeInTheDocument();
});

it('explains an old backend in an on-demand notice instead of an oversized error panel', async () => {
  const client = { request: vi.fn().mockRejectedValue(new ApiError(404, 'not_found', 'not rendered raw')) } as unknown as ControlPlaneClient;
  render(<NetworkActivityPanel client={client} refreshVersion={0} onPermissionLost={vi.fn()} />);
  await screen.findByText('Updates unavailable');
  expect(document.querySelector('.network-activity-message')).toBeNull();
  expect(screen.queryByText('not rendered raw')).not.toBeInTheDocument();
  const explanation = screen.getByText(/running control plane needs an update/);
  expect(explanation).not.toBeVisible();
  await userEvent.click(screen.getByLabelText('About live traffic'));
  expect(explanation).toBeVisible();
  expect(document.querySelector('.flow-pulse')).toBeNull();
});

it('polls measured admin traffic, supports keyboard inspection, and stops animation on hidden or failed updates', async () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-11-28T09:00:00Z'));
  const snapshot = (tick: number, bytes: string) => ({ schema_version: 1, generated_at: new Date().toISOString(), poll_after_seconds: 10, traffic_source: 'device_wireguard', reachability: 'unchecked', truncated: false,
    devices: [{ id: 'device-fixture', name: 'Studio laptop', platform: 'windows', status: 'approved', last_seen_at: new Date().toISOString(), reported_state: 'connected', traffic: { ...traffic, sample_tick_ms: tick, sampled_at: new Date().toISOString(), received_at: new Date().toISOString(), peers: [{ ...traffic.peers[0], rx_bytes: bytes, tx_bytes: bytes }] } }],
    vpns: [{ id: 'vpn-fixture', name: 'Studio gateway', worker_id: 'worker-fixture', status: 'active', country_code: 'DE', city: 'Berlin' }],
    plans: [{ id: traffic.plan_id, device_id: 'device-fixture', revision: 1, status: 'ready', is_safe: true, lease_until: '2026-11-28T10:00:00Z', selected_configurations: [], vpn_ids: ['vpn-fixture'], previous_plan_id: null }] });
  const request = vi.fn().mockImplementationOnce(async () => snapshot(1000, '1000')).mockImplementationOnce(async () => snapshot(11_000, '11000')).mockRejectedValue(new Error('not displayed raw'));
  const client = { request } as unknown as ControlPlaneClient;
  const denied = vi.fn();
  const mounted = render(<NetworkActivityPanel client={client} refreshVersion={0} onPermissionLost={denied} />);
  try {
    await act(async () => { await Promise.resolve(); });
    expect(document.querySelector('.flow-pulse')).toBeNull();
    await act(async () => { vi.advanceTimersByTime(10_000); await Promise.resolve(); });
    expect(document.querySelectorAll('.flow-pulse')).toHaveLength(2);
    const node = screen.getByRole('button', { name: 'Inspect Studio laptop' });
    await act(async () => { node.focus(); node.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); });
    expect(node).toHaveAttribute('aria-pressed', 'true');
    expect(document.querySelector('.flow-inspector')).toHaveTextContent('1,000 B/s');
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); vi.advanceTimersByTime(20_000); });
    expect(document.querySelector('.flow-pulse')).toBeNull();
    expect(request).toHaveBeenCalledTimes(2);
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); await Promise.resolve(); });
    expect(screen.getByText('Updates unavailable')).toBeInTheDocument();
    expect(screen.queryByText('not displayed raw')).not.toBeInTheDocument();
    expect(document.querySelector('.flow-pulse')).toBeNull();
    expect(denied).not.toHaveBeenCalled();
  } finally { mounted.unmount(); vi.restoreAllMocks(); vi.useRealTimers(); }
});

describe('Console identity and authorization', () => {
  it('starts with empty credentials and validates accessible login errors without making a request', async () => {
    const { fetch } = server(); render(<App client={new ControlPlaneClient()} />);
    const button = await screen.findByRole('button', { name: 'Sign in' });
    expect(screen.getByLabelText('Email address')).toHaveValue(''); expect(screen.getByLabelText('Password')).toHaveValue('');
    await userEvent.click(button);
    expect(screen.getByLabelText('Email address')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('Enter a valid email address.')).toHaveAttribute('role', 'alert');
    expect(fetch).not.toHaveBeenCalled();
  });

  it('handles unverified login without exposing a server body or credentials', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json({ error: { code: 'email_verification_required', message: 'untrusted-password-secret' } }, 403)));
    render(<App client={new ControlPlaneClient()} />); await signIn();
    expect(await screen.findByRole('alert')).toHaveTextContent('Verify your email before signing in');
    expect(screen.queryByText('untrusted-password-secret')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Verify your email to continue' })).toBeInTheDocument();
  });

  it('shows membership approval separately and never fetches administrative data while pending', async () => {
    const { fetch } = server({ membership: 'pending' }); render(<App client={new ControlPlaneClient()} />); await signIn();
    expect(await screen.findByRole('heading', { name: 'Organization approval pending' })).toBeInTheDocument();
    expect(fetch.mock.calls.some(([url]) => url.includes('/admin/'))).toBe(false);
    expect(screen.queryByRole('button', { name: 'Issue registration token' })).not.toBeInTheDocument();
  });

  it('keeps approved ordinary members out of administrative inventory', async () => {
    const { fetch } = server({ role: 'member' }); render(<App client={new ControlPlaneClient()} />); await signIn();
    expect(await screen.findByRole('heading', { name: 'Console permission required' })).toBeInTheDocument();
    expect(screen.getByText(/Use Linklet Connect/)).toBeInTheDocument();
    expect(fetch.mock.calls.some(([url]) => url.includes('/admin/'))).toBe(false);
  });

  it('renders real health distinctions and an auditor has no write controls', async () => {
    server({ role: 'auditor', rows: { users: [{ id: memberId, user_id: userId, display_name: 'Test Member', email: 'member@example.test', email_verified: true, role: 'auditor', status: 'pending' }] } });
    render(<App client={new ControlPlaneClient()} />); const user = await signIn();
    await screen.findByRole('heading', { name: 'Operational Health' });
    expect(screen.getByText('Unmeasured')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/not-rendered-access-token|not-rendered-refresh-token/);
    await navigateTo(user, 'People');
    await screen.findByText('Test Member');
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.getByText(/Auditor role:/)).toBeInTheDocument();
  });

  it('uses the membership id for explicit user approval and waits for confirmation', async () => {
    const { fetch } = server({ rows: { users: [{ id: memberId, user_id: userId, display_name: 'Pending Member', email: 'member@example.test', email_verified: true, role: 'auditor', status: 'pending' }] } });
    render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await navigateTo(user, 'People');
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(fetch.mock.calls.some(([, options]) => options.method === 'PATCH')).toBe(false);
    const dialog = screen.getByRole('dialog'); await user.click(within(dialog).getByRole('button', { name: 'Approve membership' }));
    await waitFor(() => expect(fetch.mock.calls.some(([url, options]) => url.endsWith(`/admin/users/${memberId}`) && options.method === 'PATCH' && options.body === '{"status":"approved"}')).toBe(true));
  });

  it('does not grant operators user approval or token issuance controls', async () => {
    server({ role: 'operator' }); render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await navigateTo(user, 'Workers');
    expect(screen.queryByRole('button', { name: 'Issue registration token' })).not.toBeInTheDocument();
    await navigateTo(user, 'People');
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('shows issued worker tokens once and clears the view on close', async () => {
    server(); render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await navigateTo(user, 'Workers');
    await user.click(screen.getByRole('button', { name: 'Issue registration token' }));
    await user.type(screen.getByLabelText('Enrollment name'), 'Test Worker');
    await user.click(screen.getByRole('button', { name: 'Issue token' }));
    expect(await screen.findByLabelText('One-time registration token')).toHaveValue('one-time-registration-secret');
    await user.click(screen.getByRole('button', { name: 'Close and clear' }));
    expect(screen.queryByLabelText('One-time registration token')).not.toBeInTheDocument();
    expect(sessionStorage.getItem('one-time-registration-secret')).toBeNull();
  });
});
