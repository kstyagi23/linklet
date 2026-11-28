import { Badge, Button, formatTime, formatTrafficBytes, isTrafficSample, Modal, Notice } from '@linklet/ui';
import type { Catalog, Diagnostics as DiagnosticsData } from './types';

export function Diagnostics({ data, catalog, simulation = false, onClose }: { data: DiagnosticsData; catalog: Catalog; simulation?: boolean; onClose: () => void }) {
  const simulated = simulation || data.status.simulation;
  const traffic = !simulated && isTrafficSample(data.traffic) && data.traffic.plan_id === data.status.plan_id ? data.traffic : null;
  const peers = simulated ? [] : traffic?.peers ?? data.peers;
  return <Modal title="Connection Diagnostics" onClose={onClose} wide><div className="form-stack">
    <Notice title="Reported Signals Only">A service state or worker heartbeat is not proof of resource reachability. Native acceptance and resource probes are separate checks. No raw networking plans, private keys, or credentials are shown.</Notice>
    <div className="diagnostic-summary"><div><span className="eyebrow">Native Acceptance</span><Badge tone={data.native_verified && !simulated ? 'good' : 'neutral'}>{data.native_verified && !simulated ? 'Service reports verified' : 'Not natively verified'}</Badge></div><div><span className="eyebrow">Reachability</span><Badge>{data.status.reachability === 'unchecked' ? 'Unchecked' : 'See service diagnostics'}</Badge></div></div>
    {traffic && <p className="muted diagnostics-empty">Cumulative native peer counters sampled {formatTime(traffic.sampled_at)}. These measurements do not verify resource reachability.</p>}
    {peers.length ? <div className="diagnostic-table-scroll" role="region" aria-label="Public peer diagnostics table" tabIndex={0}><table className="diagnostic-table"><caption className="sr-only">Public peer diagnostics reported by the service</caption><thead><tr><th scope="col">VPN</th><th scope="col">Last handshake</th><th scope="col">Received</th><th scope="col">Sent</th></tr></thead><tbody>{peers.map(peer => <tr key={peer.vpn_id}><td>{catalog.vpns.find(vpn => vpn.id === peer.vpn_id)?.name ?? peer.vpn_id.slice(0, 8)}</td><td>{formatTime(peer.last_handshake_at)}</td><td className="mono">{bytes(peer.rx_bytes)}</td><td className="mono">{bytes(peer.tx_bytes)}</td></tr>)}</tbody></table></div> : <p className="muted diagnostics-empty">{simulated ? 'Traffic not measured in simulation. No native peers or counters are shown.' : 'No peer handshake or traffic counters were reported. This is not a successful connectivity test.'}</p>}
    <div className="form-actions"><Button onClick={onClose}>Close diagnostics</Button></div>
  </div></Modal>;
}

function bytes(value: string | number | null) {
  return formatTrafficBytes(typeof value === 'number' && !Number.isSafeInteger(value) ? null : value);
}
