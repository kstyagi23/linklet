import { useState } from 'react';
import type { ReactNode } from 'react';
import { Badge, Button, EmptyState, formatTime, Icon, LiveNetworkFlow, TrafficActivityChart } from '@linklet/ui';
import type { Entity, Overview as OverviewData, Section } from './types';
import { StateBadge, WorkerRevision } from './Inventory';
import type { NetworkFlowView } from './NetworkActivityPanel';

export function Overview({ overview, workers, refreshedAt, onNavigate, activity, accountName = 'there' }: {
  overview: OverviewData; workers: Entity[]; refreshedAt: Date | null; onNavigate: (section: Section) => void;
  activity?: (render: (view: NetworkFlowView) => ReactNode) => ReactNode; accountName?: string;
}) {
  const [reviewScope, setReviewScope] = useState<Section>('policies');
  const metrics = [
    { title: 'People', key: 'users', icon: 'users' },
    { title: 'Devices', key: 'devices', icon: 'devices' },
    { title: 'Workers', key: 'workers', icon: 'workers' },
    { title: 'VPNs', key: 'vpns', icon: 'network' },
  ];
  function render(view: NetworkFlowView) {
    return <div className="overview-canvas">
      <section className="overview-visual" aria-label="Network workspace">
        <div className="overview-greeting"><span className="eyebrow">Your workspace</span><h1>Hi, {accountName}.</h1><p>Your network,<br />in perspective.</p></div>
        <div className="overview-flow-stage"><LiveNetworkFlow nodes={view.nodes} links={view.links} availability={view.availability} sampleLabel={view.sampleLabel} description={view.description} /></div>
        <section className="overview-scope-dock" aria-label="Access scope"><div className="scope-dock-counts"><div><span>Configurations</span><strong>{overview.counts.configurations ?? 0}</strong></div><div><span>Resources</span><strong>{overview.counts.resources ?? 0}</strong></div><div><span>Default policy</span><strong className="scope-dock-policy">Deny</strong></div></div><div className="scope-dock-review"><label htmlFor="overview-review-scope">Review access</label><select id="overview-review-scope" value={reviewScope} onChange={event => setReviewScope(event.target.value as Section)}><option value="policies">Policies</option><option value="configurations">Configurations</option><option value="resources">Resources</option></select><Button onClick={() => onNavigate(reviewScope)}>Open review<Icon name="arrow" width="14" height="14" /></Button></div></section>
      </section>
      <aside className="overview-rail" aria-label="Workspace signals">
        <TrafficActivityChart points={view.history} availability={view.availability} className="overview-activity-chart" />
        <section className="overview-health-mini"><div className="overview-mini-heading"><h2>Operational Health</h2><details className="overview-help"><summary aria-label="About operational health">i</summary><div>API contact and worker revisions are control-plane signals, not proof of resource reachability. Records fetched {refreshedAt ? formatTime(refreshedAt.toISOString()) : 'in this session'}.</div></details></div><dl className="health-summary" aria-label="Control-plane summary"><div><dt>Workers awaiting revision</dt><dd>{overview.workers_pending}</dd></div><div><dt>Connection plans pending</dt><dd>{overview.plans_pending}</dd></div></dl><div className="overview-inventory-strip">{metrics.map(metric => <button key={metric.key} aria-label={`${metric.title} ${overview.counts[metric.key] ?? 0}`} title={`${metric.title}: ${overview.counts[metric.key] ?? 0}`} onClick={() => onNavigate(metric.key as Section)}><Icon name={metric.icon} width="13" height="13" /><span>{overview.counts[metric.key] ?? 0}</span></button>)}</div></section>
        <section className="overview-queue-mini"><span className="eyebrow">Awaiting review</span><h2>Access requests</h2><button onClick={() => onNavigate('users')}><span>Membership requests</span><strong>{overview.pending_memberships}</strong></button><button onClick={() => onNavigate('devices')}><span>Device requests</span><strong>{overview.pending_devices}</strong></button><div className="overview-account-line"><span className="overview-account-avatar" aria-hidden="true">{accountName.slice(0, 1).toUpperCase()}</span><div><strong>{accountName}</strong><small>Organization workspace</small></div></div></section>
        <section className="overview-access-card"><div className="overview-mini-heading"><div><span className="eyebrow">Today</span><h2>Access path</h2></div><Icon name="shield" width="20" height="20" /></div><div className="overview-access-tracks"><button onClick={() => onNavigate('vpns')}><span>VPN gateways</span><strong>{overview.counts.vpns ?? 0}</strong></button><button onClick={() => onNavigate('configurations')}><span>Configurations</span><strong>{overview.counts.configurations ?? 0}</strong></button><button onClick={() => onNavigate('resources')}><span>Named resources</span><strong>{overview.counts.resources ?? 0}</strong></button></div><div className="overview-reachability"><Icon name="network" width="14" height="14" /><span>Resource reachability</span><Badge>Unmeasured</Badge></div></section>
      </aside>
    </div>;
  }
  const empty: NetworkFlowView = { nodes: [], links: [], availability: 'waiting', sampleLabel: 'Waiting for measured native peer samples.', description: 'Measured connections appear when an approved desktop reports native peer telemetry.', history: [], issue: '', truncated: false };
  return <div className="overview-layout">{activity ? activity(render) : render(empty)}
    <details className="overview-details"><summary><Icon name="audit" width="14" height="14" />Operational details<Icon name="plus" width="14" height="14" /></summary><div className="overview-details-body"><p>Verification and organization approval remain separate. Profile attachments allow named resources; matching denies take precedence. Control-plane contact is not proof of connectivity.</p>
      <section className="worker-panel"><div className="panel-heading"><div><span className="eyebrow">Desired Versus Applied</span><h2>Worker Reconciliation</h2></div><Button variant="ghost" onClick={() => onNavigate('workers')}>All workers<Icon name="arrow" /></Button></div>
      {workers.length ? <div className="table-scroll" role="region" aria-label="Worker reconciliation table" tabIndex={0}><table className="inventory-table"><caption className="sr-only">Worker reconciliation summary</caption><thead><tr><th scope="col">Worker</th><th scope="col">Credential</th><th scope="col">Control-plane contact</th><th scope="col">Applied / Desired</th></tr></thead><tbody>{workers.slice(0, 6).map(worker => <tr key={worker.id}><td><strong>{worker.name}</strong></td><td><StateBadge status={worker.status} /></td><td>{formatTime(worker.last_seen_at)}</td><td><WorkerRevision worker={worker} /></td></tr>)}</tbody></table></div> : <EmptyState title="No enrolled workers" icon="workers">Issue a one-time registration token, then enroll a Linklet Node. Heartbeats will appear here after enrollment.</EmptyState>}
      <footer className="panel-footer"><Icon name="shield" />{overview.plans_pending} connection plans pending. Revocation is not enforced until the worker acknowledges it or the bounded lease expires.</footer>
      </section></div></details>
  </div>;
}
