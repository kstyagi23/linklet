import { Badge, Button, EmptyState, formatTime, Icon, MeshIllustration } from '@linklet/ui';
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
    <div className="overview-hero">
      <section className="architecture-panel" aria-label="Illustrated access model">
        <div className="panel-heading"><div><span className="eyebrow">The Network, Deliberately</span><h2>Access, in perspective.</h2></div><span className="concept-label">Conceptual view <Icon name="resources" /></span></div>
        <div className="architecture-stage">
          <div className="architecture-stat architecture-stat-top"><span className="eyebrow">Configurations</span><strong>{overview.counts.configurations ?? 0}</strong><span className="architecture-stat-note"><Icon name="shield" />Explicit scope</span></div>
          <MeshIllustration />
          <div className="architecture-stat architecture-stat-bottom"><strong>{overview.counts.resources ?? 0}</strong><span>named resources</span></div>
        </div>
        <div className="access-path" aria-label="Access model"><span><Icon name="users" />Identity</span><Icon name="arrow" /><span><Icon name="shield" />Grant</span><Icon name="arrow" /><span><Icon name="resources" />Resource</span></div>
        <p className="architecture-caption">An illustration of explicit access, not a live network topology.</p>
      </section>
      <section className="health-panel"><div className="panel-heading"><div><span className="eyebrow">Signals, Not Assumptions</span><h2>Operational Health</h2></div><span className="health-panel-icon"><Icon name="configurations" /></span></div>
        <dl className="health-summary" aria-label="Control-plane summary"><div><dt>Workers awaiting revision</dt><dd>{overview.workers_pending}</dd></div><div><dt>Connection plans pending</dt><dd>{overview.plans_pending}</dd></div></dl>
        <div className="health-lanes">
          <div className="health-lane"><Icon name="overview" /><div><strong>Console API</strong><p>Records fetched {refreshedAt ? formatTime(refreshedAt.toISOString()) : 'in this session'}.</p></div><Badge tone="good">Responding</Badge></div>
          <div className="health-lane"><Icon name="workers" /><div><strong>Worker reconciliation</strong><p>{overview.workers_pending} workers awaiting their desired revision. A heartbeat is a control-plane signal only.</p></div><Badge tone={overview.workers_pending ? 'warning' : 'neutral'}>{overview.workers_pending ? 'Pending' : 'No reported lag'}</Badge></div>
          <div className="health-lane"><Icon name="network" /><div><strong>Tunnel reachability</strong><p>No resource probe or native peer verification is supplied by this overview.</p></div><Badge>Unmeasured</Badge></div>
        </div>
        <div className="health-footnote"><Icon name="shield" />Control-plane contact is not proof of connectivity.</div>
      </section>
    </div>
    <div className="metrics-grid">{metrics.map(metric => <button key={metric.key} className="metric" onClick={() => onNavigate(metric.key as Section)}><span className="metric-label"><span className="metric-icon"><Icon name={metric.icon} /></span>{metric.title}<Icon name="arrow" /></span><strong>{overview.counts[metric.key] ?? 0}</strong><small>{metric.note}</small></button>)}</div>
    <div className="overview-middle">
      <section className="review-panel approval-queue"><div className="review-heading"><div><span className="eyebrow">Human Decisions</span><h2>Approval Queue</h2></div><span className="review-heading-icon"><Icon name="users" /></span></div><p>Verification identifies an email owner. Approval permits organization or device access.</p><button className="review-row" onClick={() => onNavigate('users')}><span><Icon name="users" />Membership requests</span><strong>{overview.pending_memberships}</strong><Icon name="arrow" /></button><button className="review-row" onClick={() => onNavigate('devices')}><span><Icon name="devices" />Device requests</span><strong>{overview.pending_devices}</strong><Icon name="arrow" /></button></section>
      <section className="review-panel policy-summary"><span className="eyebrow">Less Exposure, More Intention</span><h2>Small, Explicit Boundaries</h2><div className="policy-counts"><div><span className="policy-number">{overview.counts.configurations ?? 0}</span><span>configurations</span></div><span className="policy-connector"><Icon name="arrow" /></span><div><span className="policy-number">{overview.counts.resources ?? 0}</span><span>resources</span></div><span className="policy-symbol"><Icon name="shield" width="32" height="32" /></span></div><p>Profile attachments allow only named resources. Matching policy denies take precedence, and all other traffic is denied.</p><Button variant="secondary" onClick={() => onNavigate('policies')}>Review policies<Icon name="arrow" /></Button></section>
    </div>
    <section className="worker-panel"><div className="panel-heading"><div><span className="eyebrow">Desired Versus Applied</span><h2>Worker Reconciliation</h2></div><Button variant="ghost" onClick={() => onNavigate('workers')}>All workers<Icon name="arrow" /></Button></div>
      {workers.length ? <div className="table-scroll" role="region" aria-label="Worker reconciliation table" tabIndex={0}><table className="inventory-table"><caption className="sr-only">Worker reconciliation summary</caption><thead><tr><th scope="col">Worker</th><th scope="col">Credential</th><th scope="col">Control-plane contact</th><th scope="col">Applied / Desired</th></tr></thead><tbody>{workers.slice(0, 6).map(worker => <tr key={worker.id}><td><strong>{worker.name}</strong></td><td><StateBadge status={worker.status} /></td><td>{formatTime(worker.last_seen_at)}</td><td><WorkerRevision worker={worker} /></td></tr>)}</tbody></table></div> : <EmptyState title="No enrolled workers" icon="workers">Issue a one-time registration token, then enroll a Linklet Node. Heartbeats will appear here after enrollment.</EmptyState>}
      <footer className="panel-footer"><Icon name="shield" />{overview.plans_pending} connection plans pending. Revocation is not enforced until the worker acknowledges it or the bounded lease expires.</footer>
    </section>
  </div>;
}
