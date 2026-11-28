import type { ReactNode } from 'react';
import { Badge, Button, countryName, EmptyState, formatTime, Icon } from '@linklet/ui';
import { canWrite, entityName, sections } from './entities';
import type { Collection, Entity, Role } from './types';

export function StateBadge({ status }: { status?: string }) {
  const good = ['active', 'approved', 'ready'].includes(status ?? '');
  const danger = ['revoked', 'denied', 'failed', 'suspended'].includes(status ?? '');
  const warning = ['pending', 'provisioning', 'disabled', 'disconnecting'].includes(status ?? '');
  return <Badge tone={good ? 'good' : danger ? 'danger' : warning ? 'warning' : 'neutral'}>{status ?? 'Not reported'}</Badge>;
}

export function WorkerRevision({ worker }: { worker: Entity }) {
  if (typeof worker.desired_revision !== 'number' || typeof worker.applied_revision !== 'number') return <span className="muted">Not reported</span>;
  const pending = worker.desired_revision > worker.applied_revision;
  const revoked = worker.status === 'revoked';
  const label = revoked ? worker.reconciliation_status === 'leases_expired' ? 'Server reports leases expired' : worker.reconciliation_status === 'lease_expiry_pending' ? 'Lease expiry pending' : 'Revocation enforcement unconfirmed' : pending ? 'Enforcement pending' : 'Revision acknowledged';
  return <div className="revision-cell"><span className="mono">{worker.applied_revision} <span className="muted">/ {worker.desired_revision}</span></span><Badge tone={pending || (revoked && worker.reconciliation_status !== 'leases_expired') ? 'warning' : 'neutral'}>{label}</Badge>{revoked && worker.enforcement_deadline && <small className="muted">Lease bound: {formatTime(worker.enforcement_deadline)}</small>}</div>;
}

export function Inventory({ collection, rows, records, role, onEdit, onState }: {
  collection: Collection; rows: Entity[]; records: Partial<Record<Collection, Entity[]>>; role: Role | null;
  onEdit: (entity: Entity) => void; onState: (entity: Entity, status: string, label: string) => void;
}) {
  const write = canWrite(role, collection);
  function nameFor(type: Collection, id?: string) {
    const found = records[type]?.find(item => item.id === id || (type === 'users' && item.user_id === id));
    return found ? entityName(found) : id ? <span className="mono identifier" title={id}>{id.slice(0, 8)}</span> : <span className="muted">Not specified</span>;
  }
  const columns: { label: string; cell: (row: Entity) => ReactNode }[] = {
    users: [
      { label: 'Person', cell: (r: Entity) => <div className="primary-cell"><strong>{r.display_name ?? r.email}</strong><small>{r.email}</small></div> },
      { label: 'Email', cell: (r: Entity) => <Badge tone={r.email_verified ? 'good' : 'warning'}>{r.email_verified ? 'Verified' : 'Unverified'}</Badge> },
      { label: 'Role', cell: (r: Entity) => <span className="capitalize">{r.role ?? 'Not reported'}</span> },
      { label: 'Membership', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    groups: [
      { label: 'Group', cell: (r: Entity) => <strong>{r.name}</strong> },
      { label: 'Members', cell: (r: Entity) => <span>{r.user_ids?.length ?? 0} people</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    devices: [
      { label: 'Device', cell: (r: Entity) => <div className="primary-cell"><strong>{r.name}</strong><small className="mono">{r.id.slice(0, 8)}</small></div> },
      { label: 'Owner', cell: (r: Entity) => nameFor('users', r.user_id) },
      { label: 'Platform', cell: (r: Entity) => <span className="capitalize">{r.platform}</span> },
      { label: 'Tunnel address', cell: (r: Entity) => <span className="mono">{r.tunnel_address ?? 'Not allocated'}</span> },
      { label: 'Approval', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    workers: [
      { label: 'Worker', cell: (r: Entity) => <div className="primary-cell"><strong>{r.name}</strong><small className="mono">{r.id.slice(0, 8)}</small></div> },
      { label: 'Credential', cell: (r: Entity) => <StateBadge status={r.status} /> },
      { label: 'Last control-plane contact', cell: (r: Entity) => <div className="primary-cell"><span>{formatTime(r.last_seen_at)}</span><small>Heartbeat only; reachability unmeasured</small></div> },
      { label: 'Applied / Desired', cell: (r: Entity) => <WorkerRevision worker={r} /> },
      { label: 'Error', cell: (r: Entity) => <span className={r.error_code ? 'error-code mono' : 'muted'}>{r.error_code ? safeErrorCode(r.error_code) : 'None reported'}</span> },
    ],
    vpns: [
      { label: 'VPN', cell: (r: Entity) => <div className="primary-cell"><strong>{r.name}</strong><small>{r.public_key_confirmed ? 'Node public key confirmed' : 'Awaiting Node public key confirmation'}</small></div> },
      { label: 'Location', cell: (r: Entity) => <div className="primary-cell"><span>{countryName(r.country_code)}</span><small>{r.city}</small></div> },
      { label: 'Worker', cell: (r: Entity) => nameFor('workers', r.worker_id) },
      { label: 'Endpoint', cell: (r: Entity) => <span className="mono">{r.endpoint}</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    configurations: [
      { label: 'Configuration', cell: (r: Entity) => <strong>{r.name}</strong> },
      { label: 'VPN', cell: (r: Entity) => nameFor('vpns', r.vpn_id) },
      { label: 'Resources', cell: (r: Entity) => <span>{r.resource_ids?.length ?? 0} attached</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    resources: [
      { label: 'Resource', cell: (r: Entity) => <strong>{r.name}</strong> },
      { label: 'VPN', cell: (r: Entity) => nameFor('vpns', r.vpn_id) },
      { label: 'Destination', cell: (r: Entity) => <span className="mono">{r.destination}</span> },
      { label: 'Protocol / Ports', cell: (r: Entity) => <span className="mono">{r.protocol?.toUpperCase()} {portScope(r)}</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    grants: [
      { label: 'Subject', cell: (r: Entity) => <div className="primary-cell"><strong>{nameFor(subjectCollection(r), r.subject_id)}</strong><small className="capitalize">{r.subject_type}</small></div> },
      { label: 'Configuration', cell: (r: Entity) => nameFor('configurations', r.configuration_id) },
      { label: 'Valid from', cell: (r: Entity) => r.valid_from ? formatTime(r.valid_from) : 'Immediately' },
      { label: 'Expiry', cell: (r: Entity) => r.valid_until ? formatTime(r.valid_until) : <span className="muted">No explicit expiry</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    policies: [
      { label: 'Subject', cell: (r: Entity) => <div className="primary-cell"><strong>{nameFor(subjectCollection(r), r.subject_id)}</strong><small className="capitalize">{r.subject_type}</small></div> },
      { label: 'Resource', cell: (r: Entity) => nameFor('resources', r.resource_id) },
      { label: 'Action', cell: (r: Entity) => <Badge tone={r.action === 'deny' ? 'danger' : 'good'}>{r.action}</Badge> },
      { label: 'Scope', cell: (r: Entity) => <span className="mono">{r.protocol?.toUpperCase()} {portScope(r)}</span> },
      { label: 'Status', cell: (r: Entity) => <StateBadge status={r.status} /> },
    ],
    'audit-events': [
      { label: 'Time', cell: (r: Entity) => formatTime(r.created_at) },
      { label: 'Action', cell: (r: Entity) => <strong>{typeof r.action === 'string' ? r.action : 'Recorded action'}</strong> },
      { label: 'Actor', cell: (r: Entity) => r.actor_user_id ? nameFor('users', String(r.actor_user_id)) : r.actor_worker_id ? nameFor('workers', String(r.actor_worker_id)) : 'System' },
      { label: 'Object', cell: (r: Entity) => <div className="primary-cell"><span>{typeof r.object_type === 'string' ? r.object_type : 'Not reported'}</span><small className="mono">{typeof r.object_id === 'string' ? r.object_id.slice(0, 8) : ''}</small></div> },
    ],
  }[collection];

  if (!rows.length) return <EmptyState title={`No ${sections.find(section => section.id === collection)?.title.toLowerCase()} to show`} icon={sections.find(section => section.id === collection)?.icon}>No matching server records. Adjust your search or create the required records first.{collection === 'workers' ? ' A worker appears only after using an issued registration token.' : ''}{collection === 'devices' ? ' Register a desktop in Linklet Connect; private keys never enter Console.' : ''}</EmptyState>;
  return <div className="table-scroll" role="region" aria-label={`${sections.find(section => section.id === collection)?.title} inventory table`} tabIndex={0}><table className="inventory-table"><caption className="sr-only">{sections.find(section => section.id === collection)?.title} inventory</caption><thead><tr>{columns.map(column => <th key={column.label} scope="col">{column.label}</th>)}{write && <th scope="col" className="actions-heading">Actions</th>}</tr></thead><tbody>
    {rows.map(row => <tr key={row.id}>{columns.map(column => <td key={column.label}>{column.cell(row)}</td>)}{write && <td><div className="row-actions">
      {collection === 'users' ? <>
        {row.status === 'pending' && <><Button variant="secondary" disabled={!row.email_verified} title={!row.email_verified ? 'Email must be verified first.' : undefined} onClick={() => onState(row, 'approved', 'Approve membership')}>Approve</Button><Button variant="ghost" onClick={() => onState(row, 'denied', 'Deny membership')}>Deny</Button></>}
        {row.status === 'approved' && <Button variant="danger" onClick={() => onState(row, 'suspended', 'Suspend membership')}>Suspend</Button>}
        {(row.status === 'suspended' || row.status === 'denied') && <Button variant="secondary" disabled={!row.email_verified} onClick={() => onState(row, 'approved', 'Approve membership')}>Approve</Button>}
        {role === 'owner' && <Button variant="ghost" onClick={() => onEdit(row)}>Role</Button>}
      </> : <>
        {collection !== 'grants' && <Button variant="ghost" onClick={() => onEdit(row)}>Edit</Button>}
        {collection === 'devices' && row.status === 'pending' && <Button variant="secondary" onClick={() => onState(row, 'approved', 'Approve device')}>Approve</Button>}
        {['devices', 'workers', 'grants'].includes(collection) ? row.status !== 'revoked' && <Button variant="danger" onClick={() => onState(row, 'revoked', `Revoke ${collection === 'devices' ? 'device' : collection === 'workers' ? 'worker' : 'grant'}`)}>Revoke</Button> : row.status === 'active' ? <Button variant="ghost" onClick={() => onState(row, 'disabled', 'Disable record')}>Disable</Button> : row.status === 'disabled' ? <Button variant="secondary" onClick={() => onState(row, 'active', 'Enable record')}>Enable</Button> : null}
      </>}
    </div></td>}</tr>)}
  </tbody></table></div>;
}

export function TableLoading() {
  return <div className="table-loading" role="status"><span className="spinner" />Loading server records<span className="skeleton-row" /><span className="skeleton-row" /><span className="skeleton-row" /></div>;
}

function subjectCollection(entity: Entity): Collection { return entity.subject_type === 'group' ? 'groups' : entity.subject_type === 'device' ? 'devices' : 'users'; }
function portScope(entity: Entity) { return entity.protocol === 'icmp' ? '' : entity.port_from == null ? 'all ports' : entity.port_from === entity.port_to ? String(entity.port_from) : `${entity.port_from}-${entity.port_to}`; }
function safeErrorCode(code: string) { return /^[a-z0-9_]{1,80}$/.test(code) ? code.replace(/_/g, ' ') : 'Service error'; }

export function CountHeader({ count, children }: { count: number; children: ReactNode }) { return <span className="table-count"><Icon name="resources" />{count} {children}</span>; }
