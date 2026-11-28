import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { ControlPlaneClient } from './api';
import { Overview } from './Overview';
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

afterEach(() => vi.unstubAllGlobals());

it('presents reported overview counts without treating the access illustration as live topology', async () => {
  const onNavigate = vi.fn();
  render(<Overview overview={{ counts: { users: 24, devices: 18, workers: 3, vpns: 4, configurations: 7, resources: 12 }, pending_memberships: 2, pending_devices: 1, workers_pending: 1, plans_pending: 3 }} workers={[]} refreshedAt={null} onNavigate={onNavigate} />);
  const signals = screen.getByLabelText('Control-plane summary');
  expect(signals).toHaveTextContent(/Workers awaiting revision\s*1/);
  expect(signals).toHaveTextContent(/Connection plans pending\s*3/);
  expect(screen.getByText('Unmeasured')).toBeInTheDocument();
  expect(screen.getByText(/not a live network topology/)).toBeInTheDocument();
  expect(screen.getByLabelText('Illustrated access model').querySelector('svg.mesh-illustration')).toHaveAttribute('aria-hidden', 'true');
  await userEvent.click(screen.getByRole('button', { name: /People.*24/ }));
  expect(onNavigate).toHaveBeenCalledWith('users');
  await userEvent.click(screen.getByRole('button', { name: /Device requests/ }));
  expect(onNavigate).toHaveBeenLastCalledWith('devices');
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
    await user.click(within(screen.getByRole('navigation')).getByRole('button', { name: 'People' }));
    await screen.findByText('Test Member');
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.getByText(/Auditor role:/)).toBeInTheDocument();
  });

  it('uses the membership id for explicit user approval and waits for confirmation', async () => {
    const { fetch } = server({ rows: { users: [{ id: memberId, user_id: userId, display_name: 'Pending Member', email: 'member@example.test', email_verified: true, role: 'auditor', status: 'pending' }] } });
    render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await user.click(within(screen.getByRole('navigation')).getByRole('button', { name: 'People' }));
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(fetch.mock.calls.some(([, options]) => options.method === 'PATCH')).toBe(false);
    const dialog = screen.getByRole('dialog'); await user.click(within(dialog).getByRole('button', { name: 'Approve membership' }));
    await waitFor(() => expect(fetch.mock.calls.some(([url, options]) => url.endsWith(`/admin/users/${memberId}`) && options.method === 'PATCH' && options.body === '{"status":"approved"}')).toBe(true));
  });

  it('does not grant operators user approval or token issuance controls', async () => {
    server({ role: 'operator' }); render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await user.click(within(screen.getByRole('navigation')).getByRole('button', { name: 'Workers' }));
    expect(screen.queryByRole('button', { name: 'Issue registration token' })).not.toBeInTheDocument();
    await user.click(within(screen.getByRole('navigation')).getByRole('button', { name: 'People' }));
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('shows issued worker tokens once and clears the view on close', async () => {
    server(); render(<App client={new ControlPlaneClient()} />); const user = await signIn(); await screen.findByRole('heading', { name: 'Operational Health' });
    await user.click(within(screen.getByRole('navigation')).getByRole('button', { name: 'Workers' }));
    await user.click(screen.getByRole('button', { name: 'Issue registration token' }));
    await user.type(screen.getByLabelText('Enrollment name'), 'Test Worker');
    await user.click(screen.getByRole('button', { name: 'Issue token' }));
    expect(await screen.findByLabelText('One-time registration token')).toHaveValue('one-time-registration-secret');
    await user.click(screen.getByRole('button', { name: 'Close and clear' }));
    expect(screen.queryByLabelText('One-time registration token')).not.toBeInTheDocument();
    expect(sessionStorage.getItem('one-time-registration-secret')).toBeNull();
  });
});
