import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { BridgeError } from './bridge';
import { selectionConflicts } from './selection';
import type { Catalog, ConnectBridge, Status } from './types';

const status: Status = { schema_version: 1, state: 'disconnected', simulation: false, authenticated: true, device: { id: 'device-one', name: 'Test Desktop', platform: 'windows', status: 'approved' }, selected_configurations: [], plan_id: null, revision: null, expires_at: null, reachability: 'unchecked', error: null, operation_pending: false };
const catalog: Catalog = { vpns: [
  { id: 'vpn-one', name: 'Research', country_code: 'DE', city: 'Frankfurt', configurations: [{ id: 'configuration-one', name: 'Research tools', resources: [{ id: 'resource-one', name: 'Assets', destination: '10.50.0.0/16', protocol: 'tcp', port_from: 443, port_to: 443 }] }] },
  { id: 'vpn-two', name: 'Operations', country_code: 'US', city: 'Ashburn', configurations: [{ id: 'configuration-two', name: 'Operations tools', resources: [{ id: 'resource-two', name: 'Metrics', destination: '10.70.0.0/16', protocol: 'tcp', port_from: 443, port_to: 443 }] }] },
] };

function bridge(overrides: Partial<ConnectBridge> = {}, state = status): ConnectBridge {
  return { available: true, preview: false, status: vi.fn().mockResolvedValue(state), login: vi.fn().mockResolvedValue(state), logout: vi.fn().mockResolvedValue({ ...state, authenticated: false, selected_configurations: [], state: 'disconnected' }), enroll: vi.fn().mockResolvedValue(state), catalog: vi.fn().mockResolvedValue(catalog), select: vi.fn().mockResolvedValue({ ...state, state: 'provisioning', operation_pending: true }), disconnect: vi.fn().mockResolvedValue({ ...state, state: 'disconnected', selected_configurations: [] }), diagnostics: vi.fn().mockResolvedValue({ status: state, peers: [], native_verified: false }), ...overrides };
}

describe('Connect trust and selection', () => {
  it('honestly reports an unavailable browser bridge without calling IPC or showing simulated networks', async () => {
    const native = bridge({ available: false }); render(<App bridge={native} />);
    expect(screen.getByRole('heading', { name: 'Desktop bridge unavailable' })).toBeInTheDocument();
    expect(screen.getByText(/this browser never fetches the IPC credential/i)).toBeInTheDocument();
    expect(native.status).not.toHaveBeenCalled(); expect(native.catalog).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Connect selection' })).not.toBeInTheDocument();
  });

  it('labels the architectural centerpiece as illustration rather than reported topology', () => {
    const { container } = render(<App bridge={bridge({ available: false })} />);
    expect(screen.getByText('Architectural illustration')).toBeInTheDocument();
    expect(screen.getByText('Not live topology')).toBeInTheDocument();
    expect(container.querySelector('figure svg')).toHaveAttribute('aria-hidden', 'true');
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
  });

  it('validates login and never exposes service tokens, keys, or raw plans', async () => {
    const login = vi.fn().mockRejectedValue(new BridgeError('invalid_credentials'));
    const native = bridge({ login }, { ...status, authenticated: false, device: null, ...{ access_token: 'forbidden-token', private_key: 'forbidden-key', signed_plan: 'forbidden-plan' } });
    render(<App bridge={native} />);
    const submit = await screen.findByRole('button', { name: 'Sign in' }); await userEvent.click(submit);
    expect(screen.getByText('Enter your password.')).toHaveAttribute('role', 'alert'); expect(login).not.toHaveBeenCalled();
    const user = userEvent.setup(); await user.type(screen.getByLabelText('Email address'), 'test@example.test'); await user.type(screen.getByLabelText('Password'), 'Explicit-Test-Password'); await user.click(submit);
    expect(await screen.findByText('The email, password, or authenticator code is incorrect.')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/forbidden-token|forbidden-key|forbidden-plan/);
    expect(native.catalog).not.toHaveBeenCalled();
  });

  it('keeps pending device approval separate from authentication and loads no catalog', async () => {
    const native = bridge({}, { ...status, device: { ...status.device!, status: 'pending' } }); render(<App bridge={native} />);
    expect(await screen.findByText('Device Approval Pending')).toBeInTheDocument();
    expect(native.catalog).not.toHaveBeenCalled(); expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
  });

  it('permits owner-local disconnect even after control-plane authorization expires', async () => {
    const native = bridge({}, { ...status, authenticated: false, state: 'authorization_expired', selected_configurations: ['configuration-one'] });
    render(<App bridge={native} />); const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Disconnect' }));
    expect(native.disconnect).toHaveBeenCalledOnce(); expect(native.catalog).not.toHaveBeenCalled();
    expect(await screen.findByRole('heading', { name: 'Disconnected' })).toBeInTheDocument();
  });

  it('permits local cleanup of a pending candidate without activating any selection', async () => {
    const native = bridge({}, { ...status, state: 'provisioning', operation_pending: true }); render(<App bridge={native} />);
    const disconnect = await screen.findByRole('button', { name: 'Disconnect' }); expect(disconnect).toBeEnabled();
    await userEvent.click(disconnect); expect(native.disconnect).toHaveBeenCalledOnce(); expect(native.select).not.toHaveBeenCalled();
  });

  it('submits the complete candidate only on Apply and never optimistically claims connection', async () => {
    const native = bridge(); render(<App bridge={native} />); const user = userEvent.setup();
    const toggles = await screen.findAllByRole('checkbox'); await user.click(toggles[0]); await user.click(toggles[1]);
    expect(native.select).not.toHaveBeenCalled();
    expect(screen.getByText('Unapplied changes')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Connect selection' }));
    expect(native.select).toHaveBeenCalledWith(['configuration-one', 'configuration-two']);
    expect(await screen.findByRole('heading', { name: 'Provisioning' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Connected' })).not.toBeInTheDocument();
    expect(screen.getByText('Applied configurations').nextElementSibling).toHaveTextContent('0');
  });

  it('keeps keyboard checkbox edits draft-only and Reset restores the complete applied selection', async () => {
    const native = bridge({}, { ...status, selected_configurations: ['configuration-one'] });
    render(<App bridge={native} />); const user = userEvent.setup();
    const research = await screen.findByRole('checkbox', { name: 'Research tools in Research' });
    const operations = screen.getByRole('checkbox', { name: 'Operations tools in Operations' });
    expect(research).toBeChecked(); expect(operations).not.toBeChecked();
    operations.focus(); await user.keyboard('[Space]');
    expect(operations).toHaveFocus(); expect(operations).toBeChecked();
    expect(screen.getByText('Unapplied changes')).toBeInTheDocument();
    expect(native.select).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Reset' }));
    expect(research).toBeChecked(); expect(operations).not.toBeChecked();
    expect(screen.getByText('Matches applied selection')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reset' })).toBeDisabled();
    expect(native.select).not.toHaveBeenCalled(); expect(native.disconnect).not.toHaveBeenCalled();
  });

  it('blocks cross-VPN overlapping destinations but allows same-VPN merged profiles', async () => {
    const overlap: Catalog = { vpns: [catalog.vpns[0], { ...catalog.vpns[1], configurations: [{ ...catalog.vpns[1].configurations[0], resources: [{ id: 'overlap', name: 'Overlap', destination: '10.50.20.0/24', protocol: 'tcp' }] }] }] };
    const native = bridge({ catalog: vi.fn().mockResolvedValue(overlap) }); render(<App bridge={native} />); const user = userEvent.setup();
    const toggles = await screen.findAllByRole('checkbox'); await user.click(toggles[0]); await user.click(toggles[1]);
    expect(screen.getByText('Overlapping Network Destinations')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Connect selection' })).toBeDisabled(); expect(native.select).not.toHaveBeenCalled();
    expect(selectionConflicts({ vpns: [{ ...catalog.vpns[0], configurations: [...catalog.vpns[0].configurations, { ...catalog.vpns[0].configurations[0], id: 'same-vpn-profile' }] }] }, ['configuration-one', 'same-vpn-profile'])).toEqual([]);
  });

  it('retains the applied selection when the service rejects a candidate', async () => {
    const native = bridge({ select: vi.fn().mockRejectedValue(new BridgeError('route_conflict', ['10.70.0.0/16'])) }, { ...status, selected_configurations: ['configuration-one'], revision: 1 }); render(<App bridge={native} />); const user = userEvent.setup();
    const toggles = await screen.findAllByRole('checkbox'); await user.click(toggles[1]); await user.click(screen.getByRole('button', { name: 'Apply candidate' }));
    expect(await screen.findByText(/No partial selection has been applied/)).toBeInTheDocument();
    expect(screen.getByText('Applied configurations').nextElementSibling).toHaveTextContent('1');
    expect(screen.getByText('Unapplied changes')).toBeInTheDocument();
  });

  it('never reports a simulated service as connected or invents latency', async () => {
    render(<App bridge={bridge({}, { ...status, simulation: true, state: 'connected' })} />);
    expect(await screen.findByRole('heading', { name: 'Simulation: no tunnel' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Connected' })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\b\d+\s?ms\b/);
  });

  it('does not invent diagnostic peers or native verification and invokes disconnect explicitly', async () => {
    const native = bridge({}, { ...status, selected_configurations: ['configuration-one'], state: 'connected' }); render(<App bridge={native} />); const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'View diagnostics' }));
    expect(await screen.findByText('Not natively verified')).toBeInTheDocument();
    expect(screen.getByText(/No peer handshake or traffic counters were reported/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Close diagnostics' }));
    await user.click(screen.getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(native.disconnect).toHaveBeenCalledOnce());
    expect(await screen.findByRole('heading', { name: 'Disconnected' })).toBeInTheDocument();
  });
});
