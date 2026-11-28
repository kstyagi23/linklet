import { useId, useState } from 'react';
import { Badge, Icon } from './index';

export interface TrafficSample {
  schema_version: 1;
  plan_id: string;
  counter_epoch: string;
  sampled_at: string;
  sample_tick_ms: number;
  received_at?: string;
  peers: { vpn_id: string; last_handshake_at: string | null; rx_bytes: string; tx_bytes: string }[];
}

export interface FlowNode { id: string; label: string; detail?: string; kind: 'device' | 'vpn' }
export interface FlowLink {
  id: string;
  source: string;
  target: string;
  state: 'observed' | 'pending' | 'safe' | 'stale';
  rxRate: number | null;
  txRate: number | null;
  rxBytes: string | null;
  txBytes: string | null;
  lastHandshakeAt: string | null;
  sampledAt: string | null;
  detail?: string;
}

const u64 = (value: unknown): value is string => typeof value === 'string' && /^(0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n;
const timestamp = (value: unknown): value is string => typeof value === 'string' && /(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value));

export function isTrafficSample(value: unknown): value is TrafficSample {
  if (!value || typeof value !== 'object') return false;
  const sample = value as TrafficSample;
  return sample.schema_version === 1 && typeof sample.plan_id === 'string' && sample.plan_id.length > 0 && sample.plan_id.length <= 128
    && typeof sample.counter_epoch === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(sample.counter_epoch)
    && timestamp(sample.sampled_at) && Number.isSafeInteger(sample.sample_tick_ms) && sample.sample_tick_ms >= 0
    && (sample.received_at === undefined || timestamp(sample.received_at))
    && Array.isArray(sample.peers) && sample.peers.length <= 16 && new Set(sample.peers.map(peer => peer?.vpn_id)).size === sample.peers.length
    && sample.peers.every(peer => !!peer && typeof peer.vpn_id === 'string' && peer.vpn_id.length > 0 && peer.vpn_id.length <= 128
      && (peer.last_handshake_at === null || timestamp(peer.last_handshake_at)) && u64(peer.rx_bytes) && u64(peer.tx_bytes));
}

export function trafficRates(previous: TrafficSample | null, current: TrafficSample): Map<string, { rxRate: number | null; txRate: number | null }> {
  const rates = new Map<string, { rxRate: number | null; txRate: number | null }>();
  if (!isTrafficSample(current)) return rates;
  const elapsed = previous && isTrafficSample(previous) && previous.counter_epoch === current.counter_epoch ? current.sample_tick_ms - previous.sample_tick_ms : 0;
  for (const peer of current.peers) {
    const before = elapsed > 0 && elapsed <= 30_000 ? previous?.peers.find(item => item.vpn_id === peer.vpn_id) : undefined;
    const increasing = before && BigInt(peer.rx_bytes) >= BigInt(before.rx_bytes) && BigInt(peer.tx_bytes) >= BigInt(before.tx_bytes);
    rates.set(peer.vpn_id, increasing ? {
      rxRate: Number(BigInt(peer.rx_bytes) - BigInt(before.rx_bytes)) * 1000 / elapsed,
      txRate: Number(BigInt(peer.tx_bytes) - BigInt(before.tx_bytes)) * 1000 / elapsed,
    } : { rxRate: null, txRate: null });
  }
  return rates;
}

export function formatTrafficBytes(value: string | number | null): string {
  if (typeof value === 'string' && !u64(value)) return 'Not measured';
  const bytes = typeof value === 'string' ? Number(BigInt(value)) : value;
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return 'Not measured';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  const unit = bytes > 0 ? Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024))) : 0;
  return `${(bytes / 1024 ** unit).toLocaleString(undefined, { maximumFractionDigits: unit ? 1 : 0 })} ${units[unit]}`;
}

export function LiveNetworkFlow({ nodes, links, availability, description, sampleLabel, compact = false, className = '' }: {
  nodes: FlowNode[];
  links: FlowLink[];
  availability: 'live' | 'waiting' | 'unavailable' | 'simulation';
  description?: string;
  sampleLabel?: string;
  compact?: boolean;
  className?: string;
}) {
  const id = useId();
  const [selected, setSelected] = useState('');
  const [hovered, setHovered] = useState('');
  const [inspectOpen, setInspectOpen] = useState(false);
  // Simulations never become measured diagrams, even if their caller supplies peers.
  const availableNodes = availability === 'simulation' ? [] : nodes;
  const availableLinks = availability === 'simulation' ? [] : links;
  const inspected = availableNodes.find(node => node.id === (selected || hovered));
  const sources = availableNodes.filter(node => node.kind === 'device');
  const targets = availableNodes.filter(node => node.kind === 'vpn');
  function visible(items: FlowNode[], limit: number) {
    const result = items.slice(0, limit);
    if (inspected && items.includes(inspected) && !result.includes(inspected)) result[result.length - 1] = inspected;
    return result;
  }
  const shownSources = visible(sources, 16);
  const shownTargets = visible(targets, 12);
  const plotWidth = 720;
  const colors = ['#7d9ba9', '#bb918b', '#b4a879', '#91a894'];
  const positions = new Map<string, { x: number; y: number }>([...shownSources.map((node, index) => [node.id, { x: shownSources.length === 1 ? 300 : 64 + index * 592 / (shownSources.length - 1), y: 86 }] as const),
    ...shownTargets.map((node, index) => [node.id, { x: shownTargets.length === 1 ? 438 : 76 + index * 568 / (shownTargets.length - 1), y: 470 + [40, 130, 5, 90, 65, 145][index % 6] }] as const)]);
  const measured = availableLinks.filter(link => link.state === 'observed' && link.sampledAt && availability === 'live');
  const total = (direction: 'rxRate' | 'txRate') => measured.length && measured.every(link => link[direction] !== null) ? measured.reduce((sum, link) => sum + link[direction]!, 0) : null;
  const rateLabel = (rate: number | null) => rate === null ? '--' : `${formatTrafficBytes(rate)}/s`;
  const tone = (key: string) => [...key].reduce((sum, char) => sum + char.charCodeAt(0), 0) % 4;
  const inspectLinks = inspected ? availableLinks.filter(link => link.source === inspected.id || link.target === inspected.id) : [];
  const labels = { live: 'Live updates', waiting: 'Awaiting samples', unavailable: 'Updates unavailable', simulation: 'Simulation' };
  const states = { observed: 'Sampled WireGuard peer', pending: 'Pending connection plan', safe: 'Last safe selection; traffic unmeasured', stale: 'Last reported sample; stale' };
  const emptyTitle = availability === 'simulation' ? 'Traffic not measured in simulation' : availability === 'unavailable' ? 'Live telemetry unavailable' : 'No peer activity reported';

  return <section className={`live-network-flow ${compact ? 'live-flow-compact' : ''} ${className}`} aria-label="Live network flow">
    <header className="live-flow-header"><h2 className="sr-only">Live network flow</h2><Badge tone={availability === 'live' ? 'good' : availability === 'waiting' ? 'neutral' : 'warning'}>{labels[availability]}</Badge>
      {availableNodes.length > 0 && <button className="flow-inspect-trigger" aria-expanded={inspectOpen} onClick={() => setInspectOpen(value => !value)}><Icon name="search" width="14" height="14" />Inspect</button>}
      <details className="flow-about"><summary aria-label="About live traffic">i</summary><div><strong>Live network flow</strong><p>{description ?? 'Measured device-to-VPN peer traffic.'}</p><p>Rates need two fresh samples. Motion reflects measured activity between samples, not individual packets. Resource reachability is a separate check.</p><small>{sampleLabel ?? 'No current sample.'}</small>{(sources.length > shownSources.length || targets.length > shownTargets.length) && <p>Showing {shownSources.length} of {sources.length} devices and {shownTargets.length} of {targets.length} VPNs. Use Inspect to focus another node.</p>}</div></details>
    </header>
    <dl className="live-flow-totals"><div className="flow-stat-transmit"><dt>Upload</dt><dd aria-label={total('txRate') === null ? 'Not measured' : undefined}>{rateLabel(total('txRate'))}</dd></div><div className="flow-stat-receive"><dt>Download</dt><dd aria-label={total('rxRate') === null ? 'Not measured' : undefined}>{rateLabel(total('rxRate'))}</dd></div><div className="flow-stat-peers"><dt>Measured peers</dt><dd aria-label={!measured.length ? 'Not measured' : undefined}>{measured.length || '--'}</dd></div></dl>
    <div className="flow-canvas">
      {availableLinks.length > 0 && <svg viewBox={`0 0 ${plotWidth} 680`} role="group" aria-label="Device to VPN flow diagram">
        <defs>{colors.map((color, index) => <linearGradient key={color} id={`${id}-strand-${index}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={color} stopOpacity=".9" /><stop offset=".7" stopColor={color} stopOpacity=".6" /><stop offset="1" stopColor={color} stopOpacity=".15" /></linearGradient>)}</defs>
        {availableLinks.length > 0 && <><text x="64" y="48" className="flow-axis-label">DEVICES</text><text x="64" y="656" className="flow-axis-label">PRIVATE VPN GATEWAYS</text><path d="M54 86h612" className="flow-guide" /></>}
        {availableLinks.map(link => {
          const source = positions.get(link.source); const target = positions.get(link.target);
          if (!source || !target) return null;
          const shift = (tone(link.id) - 1.5) * 18;
          const txPath = `M${source.x - 1} ${source.y} C${source.x - 1} 255 ${target.x + shift - 1} ${target.y - 170} ${target.x - 1} ${target.y}`;
          const rxPath = `M${target.x + 1} ${target.y} C${target.x + shift + 1} ${target.y - 170} ${source.x + 1} 255 ${source.x + 1} ${source.y}`;
          const colorIndex = tone(sources.length === 1 ? link.target : link.source);
          const color = colors[colorIndex];
          const dim = inspected && link.source !== inspected.id && link.target !== inspected.id ? 'flow-dimmed' : '';
          const observed = availability === 'live' && link.state === 'observed';
          const width = (rate: number | null) => observed && rate !== null ? Math.max(.5, Math.min(1.5, Math.log2(rate + 1) / 12)) : .65;
          return <g key={link.id} className={dim}>
            <path d={txPath} className="flow-strand-soft" stroke={color} strokeWidth={width(link.txRate) + 3} /><path d={rxPath} className="flow-strand-soft" stroke={color} strokeWidth={width(link.rxRate) + 3} />
            <path d={txPath} className={`flow-strand flow-state-${link.state}`} stroke={`url(#${id}-strand-${colorIndex})`} strokeWidth={width(link.txRate)} /><path d={rxPath} className={`flow-strand flow-state-${link.state}`} stroke={`url(#${id}-strand-${colorIndex})`} strokeWidth={width(link.rxRate)} />
            {observed && link.txRate !== null && link.txRate > 0 && <path d={txPath} pathLength="100" className="flow-pulse" stroke={color} strokeWidth={width(link.txRate) + .5} />}
            {observed && link.rxRate !== null && link.rxRate > 0 && <path d={rxPath} pathLength="100" className="flow-pulse" stroke={color} strokeWidth={width(link.rxRate) + .5} />}
          </g>;
        })}
        {[...shownSources, ...shownTargets].map(node => {
          const point = positions.get(node.id)!;
          const source = node.kind === 'device';
          return <g key={node.id} className={`flow-node flow-tone-${tone(node.id)} ${inspected?.id === node.id ? 'flow-node-selected' : ''}`} role="button" tabIndex={0} aria-label={`Inspect ${node.label}`} aria-pressed={selected === node.id}
            onMouseEnter={() => setHovered(node.id)} onMouseLeave={() => setHovered('')} onFocus={() => setHovered(node.id)} onBlur={() => setHovered('')}
            onClick={() => setSelected(current => current === node.id ? '' : node.id)} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(current => current === node.id ? '' : node.id); } }}>
            <title>{node.label}{node.detail ? ` / ${node.detail}` : ''}</title><rect x={point.x - 17} y={point.y - 17} width="34" height="34" rx="8" className="flow-node-hit" />
            <rect x={point.x - 3} y={point.y - (source ? 7 : 3)} width="6" height={source ? '14' : '6'} rx="1" className="flow-node-mark" />
            {(source ? shownSources.length : shownTargets.length) <= 8 && <text x={point.x} y={point.y + (source ? -20 : 22)} textAnchor="middle" className="flow-node-label">{node.label.length > 24 ? `${node.label.slice(0, 22)}...` : node.label}</text>}
          </g>;
        })}
      </svg>}
    </div>
    {!availableLinks.length && <div className="flow-empty"><strong>{emptyTitle}</strong><span>Measured connections will appear here.</span></div>}
    {inspectOpen && availableNodes.length > 0 && <div className="flow-inspect-control"><label htmlFor={`${id}-inspect`}>Inspect a connection</label><select id={`${id}-inspect`} value={selected} onChange={event => { setSelected(event.target.value); setInspectOpen(false); }}><option value="">All connections</option>{availableNodes.map(node => <option key={node.id} value={node.id}>{node.kind === 'device' ? 'Device' : 'VPN'}: {node.label}</option>)}</select></div>}
    {inspected && <div className="flow-inspector" role="region" aria-label={`Connection details for ${inspected.label}`} tabIndex={0} aria-live="polite"><div className="flow-inspector-heading"><strong>{inspected.label}</strong><button className="icon-button" aria-label="Close connection details" onClick={() => { setSelected(''); setHovered(''); }}><Icon name="close" width="13" height="13" /></button></div>{inspectLinks.slice(0, 6).map(link => <div className="flow-inspector-row" key={link.id}><div><strong>{availableNodes.find(node => node.id === (inspected.kind === 'device' ? link.target : link.source))?.label ?? 'Reported peer'}</strong><small>{availability === 'live' || link.state === 'safe' || link.state === 'pending' ? link.detail ?? states[link.state] : states.stale}</small></div><div><span>TX {rateLabel(availability === 'live' ? link.txRate : null)}</span><span>RX {rateLabel(availability === 'live' ? link.rxRate : null)}</span></div><small>Sent {formatTrafficBytes(link.txBytes)} / received {formatTrafficBytes(link.rxBytes)}{link.lastHandshakeAt ? ` / handshake ${new Date(link.lastHandshakeAt).toLocaleTimeString()}` : ' / no handshake reported'}</small></div>)}{inspectLinks.length > 6 && <p className="flow-coverage">Showing 6 of {inspectLinks.length} connections for this node.</p>}</div>}
    <footer className="live-flow-footer"><span className={`flow-feed-dot ${availability === 'live' ? 'flow-feed-live' : ''}`} />{availability === 'live' ? 'Live peer activity' : availability === 'simulation' ? 'Simulation. No native traffic.' : 'Waiting for native traffic'}</footer>
  </section>;
}
