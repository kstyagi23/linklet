import { Badge, Button, EmptyState, formatTime, Icon } from '@linklet/ui';
import type { Entity, Overview as OverviewData, Section } from './types';
import { StateBadge, WorkerRevision } from './Inventory';

export function Overview({ overview, workers, refreshedAt, onNavigate }: { overview: OverviewData; workers: Entity[]; refreshedAt: Date | null; onNavigate: (section: Section) => void }) {
  const metrics = [
    { title: 'People', key: 'users', icon: 'users', note: `${overview.pending_memberships} awaiting approval` },
    { title: 'Devices', key: 'devices', icon: 'devices', note: `${overview.pending_devices} awaiting approval` },
    { title: 'Workers', key: 'workers', icon: 'workers', note: `${overview.workers_pending} with desired-state lag` },
    { title: 'VPNs', key: 'vpns', icon: 'network', note: 'Configured gateway inventory' },
  ];
  return <div className="overview-layout">
    <div className="metrics-grid">{metrics.map(metric => <button key={metric.key} className="metric" onClick={() => onNavigate(metric.key as Section)}><span className="metric-label"><Icon name={metric.icon} />{metric.title}<Icon name="arrow" /></span><strong>{overview.counts[metric.key] ?? 0}</strong><small>{metric.note}</small></button>)}</div>
    <section className="health-panel"><div className="panel-heading"><div><span className="eyebrow">Signals, Not Assumptions</span><h2>Operational Health</h2></div><Badge>Data plane not measured</Badge></div><div className="health-lanes">
      <div className="health-lane"><Icon name="overview" /><div><strong>Console API</strong><p>Records fetched {refreshedAt ? formatTime(refreshedAt.toISOString()) : 'in this session'}.</p></div><Badge tone="good">Responding</Badge></div>
      <div className="health-lane"><Icon name="workers" /><div><strong>Worker reconciliation</strong><p>{overview.workers_pending} workers awaiting their desired revision. A heartbeat is a control-plane signal only.</p></div><Badge tone={overview.workers_pending ? 'warning' : 'neutral'}>{overview.workers_pending ? 'Pending' : 'No reported lag'}</Badge></div>
      <div className="health-lane"><Icon name="network" /><div><strong>Tunnel reachability</strong><p>No resource probe or native peer verification is supplied by this overview.</p></div><Badge>Unmeasured</Badge></div>
    </div></section>
    <div className="overview-middle"><section className="review-panel"><span className="eyebrow">Human Decisions</span><h2>Approval Queue</h2><p>Verification identifies an email owner. Approval permits organization or device access.</p><button className="review-row" onClick={() => onNavigate('users')}><span><Icon name="users" />Membership requests</span><strong>{overview.pending_memberships}</strong><Icon name="arrow" /></button><button className="review-row" onClick={() => onNavigate('devices')}><span><Icon name="devices" />Device requests</span><strong>{overview.pending_devices}</strong><Icon name="arrow" /></button></section>
      <section className="review-panel policy-summary"><span className="eyebrow">Access Model</span><h2>Small, Explicit Boundaries</h2><div><span className="policy-number">{overview.counts.configurations ?? 0}</span><span>configurations</span><span className="policy-number">{overview.counts.resources ?? 0}</span><span>resources</span></div><p>Profile attachments allow only named resources. Matching policy denies take precedence, and all other traffic is denied.</p><Button variant="secondary" onClick={() => onNavigate('policies')}>Review policies<Icon name="arrow" /></Button></section>
    </div>
    <section className="worker-panel"><div className="panel-heading"><div><span className="eyebrow">Desired Versus Applied</span><h2>Worker Reconciliation</h2></div><Button variant="ghost" onClick={() => onNavigate('workers')}>All workers<Icon name="arrow" /></Button></div>
      {workers.length ? <div className="table-scroll"><table className="inventory-table"><caption className="sr-only">Worker reconciliation summary</caption><thead><tr><th scope="col">Worker</th><th scope="col">Credential</th><th scope="col">Control-plane contact</th><th scope="col">Applied / Desired</th></tr></thead><tbody>{workers.slice(0, 6).map(worker => <tr key={worker.id}><td><strong>{worker.name}</strong></td><td><StateBadge status={worker.status} /></td><td>{formatTime(worker.last_seen_at)}</td><td><WorkerRevision worker={worker} /></td></tr>)}</tbody></table></div> : <EmptyState title="No enrolled workers" icon="workers">Issue a one-time registration token, then enroll a Linklet Node. Heartbeats will appear here after enrollment.</EmptyState>}
      <footer className="panel-footer"><Icon name="shield" />{overview.plans_pending} connection plans pending. Revocation is not enforced until the worker acknowledges it or the bounded lease expires.</footer>
    </section>
  </div>;
}
