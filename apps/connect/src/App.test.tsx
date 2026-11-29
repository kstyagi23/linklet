import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { TrafficSample } from '@linklet/ui';
import { App } from './App';
import { BridgeError } from './bridge';
import { Diagnostics } from './Diagnostics';
import { selectionConflicts } from './selection';
import type { Catalog, ConnectBridge, Diagnostics as DiagnosticsData, Status } from './types';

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
    expect(native.status).not.toHaveBeenCalled(); expect(native.catalog).not.toHaveBeenCalled(); expect(native.diagnostics).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Connect selection' })).not.toBeInTheDocument();
  });

  it('shows unavailable live telemetry without invented native peer connections', () => {
    render(<App bridge={bridge({ available: false })} />);
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(within(flow).getByText('Live telemetry unavailable')).toBeInTheDocument();
    expect(within(flow).queryByRole('button', { name: /^Inspect / })).not.toBeInTheDocument();
    expect(flow.querySelector('.flow-pulse')).not.toBeInTheDocument();
    expect(screen.queryByText('Architectural illustration')).not.toBeInTheDocument();
  });

  it('composes a dominant live flow on the left and activity with compact real network widgets on the right', async () => {
    const { container } = render(<App bridge={bridge()} />);
    await screen.findByRole('checkbox', { name: 'Research tools in Research' });
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(flow.closest('.flow-overview')).not.toBeNull();
    expect(flow.closest('.connect-widgets')).toBeNull();
    expect(container.querySelector('.connect-identity-figure')).not.toBeInTheDocument();
    expect(container.querySelector('.identity-panel')).not.toBeInTheDocument();
    expect(container.querySelector('.connection-facts')).not.toBeInTheDocument();
    expect(container.querySelector('.fact-card')).not.toBeInTheDocument();
    expect(container.querySelector('.connect-widgets > .connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    expect(container.querySelector('.connect-widgets > .connection-account')).toBeInTheDocument();
    expect(container.querySelector('.connect-widgets > .catalog-panel .candidate-panel')).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Overview' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('uses the pill navigation without remounting draft selections or search state', async () => {
    const native = bridge({}, { ...status, selected_configurations: ['configuration-one'] });
    render(<App bridge={native} />); const user = userEvent.setup();
    const operations = await screen.findByRole('checkbox', { name: 'Operations tools in Operations' });
    await user.click(operations);
    await user.click(screen.getByRole('button', { name: 'Networks' }));
    expect(screen.getByRole('button', { name: 'Networks' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('region', { name: 'Authorized network catalog' })).toHaveFocus();
    expect(screen.getByRole('region', { name: 'Live network flow' })).toBeInTheDocument();
    expect(operations).toBeChecked();
    await user.click(screen.getByLabelText('Search networks and configurations', { selector: 'summary' }));
    await user.type(screen.getByRole('searchbox'), 'Operations');
    await user.click(screen.getByRole('button', { name: 'Overview' }));
    expect(screen.getByRole('region', { name: 'Connection overview' })).toHaveFocus();
    expect(screen.getByRole('region', { name: 'Live network flow' })).toBeInTheDocument();
    expect(screen.getByRole('searchbox')).toHaveValue('Operations');
    expect(screen.getByRole('checkbox', { name: 'Operations tools in Operations' })).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Reset' }));
    expect(screen.getByRole('checkbox', { name: 'Operations tools in Operations' })).not.toBeChecked();
    expect(native.select).not.toHaveBeenCalled(); expect(native.disconnect).not.toHaveBeenCalled();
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

  it('rejects unsafe legacy numeric diagnostic counters rather than rounding them', () => {
    render(<Diagnostics data={{ status, native_verified: false, peers: [{ vpn_id: 'vpn-one', last_handshake_at: null, rx_bytes: Number.MAX_SAFE_INTEGER + 1, tx_bytes: 1.5 }] }} catalog={catalog} onClose={() => {}} />);
    const table = screen.getByRole('table');
    expect(within(table).getAllByText('Not measured')).toHaveLength(2);
    expect(table).not.toHaveTextContent('PB');
  });
});

const connectedStatus: Status = { ...status, state: 'connected', plan_id: 'a1111111-1111-4111-8111-111111111111', revision: 1, selected_configurations: ['configuration-one'] };
const epoch = 'b1111111-1111-4111-8111-111111111111';

function measuredSample(tick: number, rx = '4096', tx = '2048', counterEpoch = epoch): TrafficSample {
  return { schema_version: 1, plan_id: connectedStatus.plan_id!, counter_epoch: counterEpoch, sampled_at: new Date(Date.now()).toISOString(), sample_tick_ms: tick,
    peers: [{ vpn_id: 'vpn-one', last_handshake_at: null, rx_bytes: rx, tx_bytes: tx }] };
}

function snapshot(traffic: TrafficSample | null, state = connectedStatus): DiagnosticsData {
  return { status: state, native_verified: false, peers: [], traffic };
}

describe('Connect passive measured traffic', () => {
  let hidden = false;
  beforeEach(() => {
    hidden = false; vi.useFakeTimers(); vi.setSystemTime(new Date('2026-11-28T09:00:00Z'));
    vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hidden);
  });
  afterEach(() => { cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); });

  async function mount(native: ConnectBridge) { await act(async () => { render(<App bridge={native} />); }); }
  async function advance(milliseconds: number) { await act(async () => { await vi.advanceTimersByTimeAsync(milliseconds); }); }

  it('uses one native peer for same-VPN applied configurations, not draft selections, and animates only after positive measured deltas', async () => {
    const applied = { ...connectedStatus, selected_configurations: ['configuration-one', 'configuration-three'] };
    const expandedCatalog = { vpns: [{ ...catalog.vpns[0], configurations: [...catalog.vpns[0].configurations, { ...catalog.vpns[0].configurations[0], id: 'configuration-three', name: 'More research' }] }, catalog.vpns[1]] };
    const diagnostics = vi.fn().mockImplementationOnce(async () => snapshot(measuredSample(4000), applied))
      .mockImplementationOnce(async () => snapshot(measuredSample(8000, '8192', '4096'), applied));
    const native = bridge({ catalog: vi.fn().mockResolvedValue(expandedCatalog), diagnostics }, applied);
    await mount(native);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Operations tools in Operations' }));
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(within(flow).queryByRole('button', { name: 'Inspect Operations' })).not.toBeInTheDocument();
    await advance(4000);
    expect(native.status).toHaveBeenCalledOnce(); expect(diagnostics).toHaveBeenCalledOnce();
    expect(flow.querySelectorAll('.flow-node')).toHaveLength(2);
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(flow.querySelector('.flow-throughput')).not.toBeInTheDocument();
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    fireEvent.click(within(flow).getByRole('button', { name: 'Inspect Research' }));
    expect(flow).toHaveTextContent('Sent 2 KB / received 4 KB');
    await advance(4000);
    expect(diagnostics).toHaveBeenCalledTimes(2); expect(native.status).toHaveBeenCalledOnce();
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(2);
    expect(flow).toHaveTextContent('TX 512 B/s'); expect(flow).toHaveTextContent('RX 1 KB/s');
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '1');
    expect(native.select).not.toHaveBeenCalled();
    expect(screen.getByText('Applied configurations').nextElementSibling).toHaveTextContent('2');
  });

  it.each([
    ['counter epoch reset', () => measuredSample(12000, '20', '10', 'c1111111-1111-4111-8111-111111111111')],
    ['duplicate sample tick', () => measuredSample(8000, '12288', '8192')],
    ['decreased counter', () => measuredSample(12000, '20', '10')],
  ] as const)('stops motion and returns rates to unmeasured after %s', async (name, next) => {
    const diagnostics = vi.fn().mockImplementationOnce(async () => snapshot(measuredSample(4000)))
      .mockImplementationOnce(async () => snapshot(measuredSample(8000, '8192', '4096')))
      .mockImplementationOnce(async () => snapshot(next()));
    await mount(bridge({ diagnostics }, connectedStatus));
    await advance(8000);
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(2);
    await advance(4000);
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(flow.querySelector('.flow-throughput')).not.toBeInTheDocument();
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', name === 'counter epoch reset' ? '0' : '1');
  });

  it.each([{ name: 'simulation', simulation: true, preview: false }, { name: 'development preview', simulation: false, preview: true }])('ignores populated native counters and peers in $name', async mode => {
    const state = { ...connectedStatus, simulation: mode.simulation };
    const diagnostics = vi.fn().mockImplementation(async () => ({ ...snapshot(measuredSample(4000), state), native_verified: true,
      peers: [{ vpn_id: 'vpn-one', last_handshake_at: null, rx_bytes: 4096, tx_bytes: 2048 }] }));
    const native = bridge({ preview: mode.preview, diagnostics }, state);
    await mount(native); await advance(8000);
    expect(diagnostics).not.toHaveBeenCalled();
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(within(flow).getByText('Traffic not measured in simulation', { exact: true })).toBeInTheDocument();
    expect(flow.querySelectorAll('.flow-node')).toHaveLength(0); expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(flow).not.toHaveTextContent(/\b0 B\b/);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'View diagnostics' })); });
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();
    expect(within(dialog).getByText('Not natively verified')).toBeInTheDocument();
    expect(dialog).toHaveTextContent('Traffic not measured in simulation');
  });

  it('pauses hidden reads and motion, then resumes one diagnostics read when visible', async () => {
    const started = Date.now(); let reads = 0;
    const diagnostics = vi.fn().mockImplementation(async () => snapshot(measuredSample(Date.now() - started, String(++reads * 4096), String(reads * 2048))));
    await mount(bridge({ diagnostics }, connectedStatus)); await advance(8000);
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(2);
    hidden = true; act(() => { document.dispatchEvent(new Event('visibilitychange')); });
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    await advance(16000); expect(diagnostics).toHaveBeenCalledTimes(2);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '1');
    hidden = false; await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });
    expect(diagnostics).toHaveBeenCalledTimes(3); expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(2);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '2');
  });

  it('expires animation after 30s even when the next diagnostics read hangs, without blocking Disconnect', async () => {
    const diagnostics = vi.fn().mockImplementationOnce(async () => snapshot(measuredSample(4000)))
      .mockImplementationOnce(async () => snapshot(measuredSample(8000, '8192', '4096')))
      .mockImplementationOnce(() => new Promise<DiagnosticsData>(() => {}));
    const native = bridge({ diagnostics }, connectedStatus);
    await mount(native); await advance(8000);
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(2);
    await advance(35000);
    expect(diagnostics).toHaveBeenCalledTimes(3); expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(flow).toHaveTextContent('Traffic sample is stale');
    expect(screen.getByRole('heading', { name: 'Connected' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Disconnect' })).toBeEnabled();
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '1');
  });

  it('does not refresh stale reported receipt times merely by receiving the sample again', async () => {
    const diagnostics = vi.fn().mockImplementationOnce(async () => snapshot(measuredSample(4000)))
      .mockImplementationOnce(async () => snapshot({ ...measuredSample(8000, '8192', '4096'), received_at: new Date(Date.now() - 31000).toISOString() }));
    await mount(bridge({ diagnostics }, connectedStatus)); await advance(8000);
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(flow).toHaveTextContent('Traffic sample is stale');
    expect(flow.querySelector('.flow-throughput')).not.toBeInTheDocument();
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
  });

  it('keeps telemetry failures separate from native status and backs off diagnostics reads', async () => {
    const diagnostics = vi.fn().mockRejectedValueOnce(new Error('Native traffic sampling failed.'))
      .mockImplementationOnce(async () => snapshot(measuredSample(12000)));
    const native = bridge({ diagnostics }, connectedStatus);
    await mount(native); await advance(4000);
    expect(screen.getByRole('heading', { name: 'Connected' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Disconnect' })).toBeEnabled();
    expect(screen.getByText('Native traffic sampling failed.')).toBeInTheDocument();
    await advance(4000); expect(diagnostics).toHaveBeenCalledOnce(); expect(native.status).toHaveBeenCalledTimes(2);
    await advance(4000); expect(diagnostics).toHaveBeenCalledTimes(2);
    expect(screen.queryByText('Native traffic sampling failed.')).not.toBeInTheDocument();
  });

  it.each(['Apply candidate', 'Disconnect', 'Sign out'])('discards an in-flight telemetry response after %s', async action => {
    let finish!: (data: DiagnosticsData) => void;
    const pending = new Promise<DiagnosticsData>(resolve => { finish = resolve; });
    const native = bridge({ diagnostics: vi.fn().mockReturnValue(pending) }, connectedStatus);
    await mount(native); await advance(4000);
    expect(screen.getByRole('button', { name: 'Disconnect' })).toBeEnabled();
    if (action === 'Apply candidate') fireEvent.click(screen.getByRole('checkbox', { name: 'Operations tools in Operations' }));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: action })); });
    await act(async () => { finish(snapshot(measuredSample(4000))); });
    const flow = screen.getByRole('region', { name: 'Live network flow' });
    expect(within(flow).queryByText('Live updates')).not.toBeInTheDocument();
    expect(flow.querySelectorAll('.flow-pulse')).toHaveLength(0);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    if (action === 'Apply candidate') {
      expect(native.select).toHaveBeenCalledWith(['configuration-one', 'configuration-two']);
      expect(screen.getByText('Applied configurations').nextElementSibling).toHaveTextContent('1');
      expect(within(flow).queryByRole('button', { name: 'Inspect Operations' })).not.toBeInTheDocument();
    } else {
      expect(action === 'Disconnect' ? native.disconnect : native.logout).toHaveBeenCalledOnce();
      expect(flow.querySelectorAll('.flow-node')).toHaveLength(0);
    }
  });

  it('caps history at 24 actual new samples and clears it when applied context changes', async () => {
    let reads = 0;
    const diagnostics = vi.fn().mockImplementation(async () => snapshot(measuredSample(++reads * 4000, String(reads * 4096), String(reads * 2048))));
    const native = bridge({ diagnostics }, connectedStatus);
    await mount(native);
    await advance(4000);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    await advance(4000);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '1');
    await advance(96000);
    expect(diagnostics).toHaveBeenCalledTimes(26);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '24');
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Disconnect' })); });
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    expect(native.disconnect).toHaveBeenCalledOnce();
  });

  it('does not invent aggregate activity while a native peer has no previous rate sample', async () => {
    const applied = { ...connectedStatus, selected_configurations: ['configuration-one', 'configuration-two'] };
    const second = () => ({ ...measuredSample(8000, '8192', '4096'), peers: [measuredSample(8000, '8192', '4096').peers[0], { vpn_id: 'vpn-two', last_handshake_at: null, rx_bytes: '2048', tx_bytes: '1024' }] });
    const third = () => ({ ...measuredSample(12000, '12288', '6144'), peers: [measuredSample(12000, '12288', '6144').peers[0], { vpn_id: 'vpn-two', last_handshake_at: null, rx_bytes: '3072', tx_bytes: '2048' }] });
    const diagnostics = vi.fn().mockImplementationOnce(async () => snapshot(measuredSample(4000), applied))
      .mockImplementationOnce(async () => snapshot(second(), applied)).mockImplementationOnce(async () => snapshot(third(), applied));
    await mount(bridge({ diagnostics }, applied)); await advance(8000);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '0');
    await advance(4000);
    expect(document.querySelector('.connect-activity-slot')).toHaveAttribute('data-sample-count', '1');
  });
});
