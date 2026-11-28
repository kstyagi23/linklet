import { Badge, Button, formatTime, Modal, Notice } from '@linklet/ui';
import type { Catalog, Diagnostics as DiagnosticsData } from './types';

export function Diagnostics({ data, catalog, onClose }: { data: DiagnosticsData; catalog: Catalog; onClose: () => void }) {
  return <Modal title="Connection Diagnostics" onClose={onClose} wide><div className="form-stack">
    <Notice title="Reported Signals Only">A service state or worker heartbeat is not proof of resource reachability. Native acceptance and resource probes are separate checks. No raw networking plans, private keys, or credentials are shown.</Notice>
    <div className="diagnostic-summary"><div><span className="eyebrow">Native Acceptance</span><Badge tone={data.native_verified && !data.status.simulation ? 'good' : 'neutral'}>{data.native_verified && !data.status.simulation ? 'Service reports verified' : 'Not natively verified'}</Badge></div><div><span className="eyebrow">Reachability</span><Badge>{data.status.reachability === 'unchecked' ? 'Unchecked' : 'See service diagnostics'}</Badge></div></div>
    {data.peers.length ? <div className="diagnostic-table-scroll" role="region" aria-label="Public peer diagnostics table" tabIndex={0}><table className="diagnostic-table"><caption className="sr-only">Public peer diagnostics reported by the service</caption><thead><tr><th scope="col">VPN</th><th scope="col">Last handshake</th><th scope="col">Received</th><th scope="col">Sent</th></tr></thead><tbody>{data.peers.map(peer => <tr key={peer.vpn_id}><td>{catalog.vpns.find(vpn => vpn.id === peer.vpn_id)?.name ?? peer.vpn_id.slice(0, 8)}</td><td>{formatTime(peer.last_handshake_at)}</td><td className="mono">{bytes(peer.rx_bytes)}</td><td className="mono">{bytes(peer.tx_bytes)}</td></tr>)}</tbody></table></div> : <p className="muted diagnostics-empty">No peer handshake or traffic counters were reported. This is not a successful connectivity test.</p>}
    <div className="form-actions"><Button onClick={onClose}>Close diagnostics</Button></div>
  </div></Modal>;
}

function bytes(value: number | null) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 'Not reported';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / 1024 / 1024).toFixed(1)} MiB`;
}
