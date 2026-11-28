import type { Collection, Entity, Role } from './types';

export const sections: { id: 'overview' | Collection; title: string; icon: string; group: string; description: string; singular?: string }[] = [
  { id: 'overview', title: 'Overview', icon: 'overview', group: 'Workspace', description: 'Identity, infrastructure, and enforcement at a glance.' },
  { id: 'users', title: 'People', icon: 'users', group: 'Identity', singular: 'person', description: 'Email verification is not organization approval. Review each membership explicitly.' },
  { id: 'groups', title: 'Groups', icon: 'groups', group: 'Identity', singular: 'group', description: 'Organize people into deliberate, reusable access boundaries.' },
  { id: 'devices', title: 'Devices', icon: 'devices', group: 'Identity', singular: 'device', description: 'Approve registered desktop devices before granting network access.' },
  { id: 'workers', title: 'Workers', icon: 'workers', group: 'Network', singular: 'worker', description: 'Enrollment, control-plane contact, and desired-state reconciliation.' },
  { id: 'vpns', title: 'VPNs', icon: 'network', group: 'Network', singular: 'VPN', description: 'A gateway, an owner worker, and an explicitly configured location.' },
  { id: 'configurations', title: 'Configurations', icon: 'configurations', group: 'Access', singular: 'configuration', description: 'Profiles bundle approved resources within one VPN.' },
  { id: 'resources', title: 'Resources', icon: 'resources', group: 'Access', singular: 'resource', description: 'Define precise IPv4 destinations, protocols, and port scopes.' },
  { id: 'grants', title: 'Grants', icon: 'shield', group: 'Access', singular: 'grant', description: 'Authorize a person, group, or device to use a configuration.' },
  { id: 'policies', title: 'Policies', icon: 'shield', group: 'Access', singular: 'policy', description: 'Explicit denies override profile resource allows. Access is default-deny.' },
  { id: 'audit-events', title: 'Audit Log', icon: 'audit', group: 'Governance', description: 'Server-recorded actions, identities, and timestamps. Read-only.' },
];

export type FormValues = Record<string, string | string[]>;
export type FieldSpec = { key: string; label: string; kind?: 'text' | 'number' | 'select' | 'multi' | 'datetime-local'; required?: boolean; options?: { value: string; label: string }[]; relation?: Collection; hint?: string; placeholder?: string };
const subjectFields: FieldSpec[] = [
  { key: 'subject_type', label: 'Subject type', kind: 'select', required: true, options: ['user', 'group', 'device'].map(value => ({ value, label: value[0].toUpperCase() + value.slice(1) })) },
  { key: 'subject_id', label: 'Subject', kind: 'select', required: true },
];
const portFields: FieldSpec[] = [
  { key: 'port_from', label: 'First port', kind: 'number', placeholder: '443', hint: 'TCP/UDP require an explicit range. Use 1-65535 only if all ports are intended.' },
  { key: 'port_to', label: 'Last port', kind: 'number', placeholder: '443' },
];
const protocolField: FieldSpec = { key: 'protocol', label: 'Protocol', kind: 'select', required: true, options: ['tcp', 'udp', 'icmp'].map(value => ({ value, label: value.toUpperCase() })) };

export const fields: Record<Exclude<Collection, 'audit-events'>, FieldSpec[]> = {
  users: [{ key: 'role', label: 'Organization role', kind: 'select', required: true, options: ['member', 'owner', 'admin', 'operator', 'auditor'].map(value => ({ value, label: value[0].toUpperCase() + value.slice(1) })), hint: 'Only an owner can change roles. Member has no Console access; auditor has privileged read-only access.' }],
  groups: [{ key: 'name', label: 'Group name', required: true }, { key: 'user_ids', label: 'Group members', kind: 'multi', relation: 'users', hint: 'Saving replaces membership atomically. Grants apply only while each membership remains approved.' }],
  devices: [{ key: 'name', label: 'Device name', required: true }],
  workers: [{ key: 'name', label: 'Worker name', required: true }],
  vpns: [
    { key: 'name', label: 'VPN name', required: true, placeholder: 'Research network' },
    { key: 'worker_id', label: 'Owner worker', kind: 'select', required: true, relation: 'workers' },
    { key: 'country_code', label: 'Country code', required: true, placeholder: 'DE', hint: 'ISO 3166-1 alpha-2 code. Location is metadata, not a latency measurement.' },
    { key: 'city', label: 'City', required: true, placeholder: 'Frankfurt' },
    { key: 'endpoint', label: 'Public UDP endpoint', required: true, placeholder: 'gateway.example.com:51820', hint: 'Hostname or IPv4 address, followed by :port.' },
    { key: 'interface_name', label: 'Worker interface name', required: true, placeholder: 'llwg0', hint: 'Reserved llwg prefix, followed by 1-11 letters, digits or underscores; 15 characters maximum.' },
    { key: 'listen_port', label: 'UDP listen port', kind: 'number', required: true },
    { key: 'server_address', label: 'Gateway IPv4 /32', required: true, placeholder: '10.254.0.1/32', hint: "Must be outside the organization's client pool (default 100.96.0.0/16)." },
    { key: 'server_public_key', label: 'Server public key (optional)', hint: 'Public material only. The Node reports its locally generated key before any plan can activate.' },
  ],
  configurations: [
    { key: 'name', label: 'Configuration name', required: true },
    { key: 'vpn_id', label: 'VPN', kind: 'select', relation: 'vpns', required: true },
    { key: 'resource_ids', label: 'Included resources', kind: 'multi', relation: 'resources', required: true, hint: 'Only resources belonging to this VPN can be attached.' },
  ],
  resources: [
    { key: 'name', label: 'Resource name', required: true },
    { key: 'vpn_id', label: 'VPN', kind: 'select', relation: 'vpns', required: true },
    { key: 'destination', label: 'Destination IPv4 / CIDR', required: true, placeholder: '10.50.0.0/16', hint: 'Use a canonical network prefix or a single IPv4 address. No default routes or IPv6 in this MVP.' },
    protocolField, ...portFields,
  ],
  grants: [
    ...subjectFields,
    { key: 'configuration_id', label: 'Configuration', kind: 'select', relation: 'configurations', required: true },
    { key: 'valid_from', label: 'Valid from', kind: 'datetime-local', hint: 'Your local time. Sent to the server as UTC.' },
    { key: 'valid_until', label: 'Expires at', kind: 'datetime-local', hint: 'Leave blank only when no explicit grant expiry is intended.' },
  ],
  policies: [
    ...subjectFields,
    { key: 'resource_id', label: 'Resource', kind: 'select', relation: 'resources', required: true },
    { key: 'action', label: 'Action', kind: 'select', required: true, options: [{ value: 'deny', label: 'Deny (overrides allows)' }, { value: 'allow', label: 'Allow' }] },
    protocolField, ...portFields,
  ],
};

export function entityName(entity: Entity) { return entity.name ?? entity.display_name ?? entity.email ?? entity.id; }

export function canWrite(role: Role | null, collection: Collection) {
  return collection !== 'audit-events' && (role === 'owner' || role === 'admin' || (role === 'operator' && collection !== 'users'));
}

export function fieldsFor(collection: Exclude<Collection, 'audit-events'>, editing: boolean) {
  if (!editing) return fields[collection];
  const allowed: Record<Exclude<Collection, 'audit-events'>, string[]> = {
    users: ['role'], groups: ['name', 'user_ids'], devices: ['name'], workers: ['name'],
    vpns: ['name', 'country_code', 'city', 'endpoint'], configurations: ['name', 'resource_ids'],
    resources: ['name'], grants: [], policies: ['action'],
  };
  return fields[collection].filter(field => allowed[collection].includes(field.key));
}
export function entityId(collection: Collection, entity: Entity) { return collection === 'users' ? entity.user_id ?? entity.id : entity.id; }
export function relationFor(field: FieldSpec, values: FormValues): Collection | undefined {
  return field.key === 'subject_id' ? ({ user: 'users', group: 'groups', device: 'devices' } as const)[String(values.subject_type) as 'user' | 'group' | 'device'] : field.relation;
}

export function initialValues(collection: Exclude<Collection, 'audit-events'>, entity?: Entity): FormValues {
  const values: FormValues = {};
  for (const field of fields[collection]) {
    const value = entity?.[field.key];
    if (field.kind === 'multi') values[field.key] = Array.isArray(value) ? value as string[] : [];
    else if (field.kind === 'datetime-local' && typeof value === 'string') {
      const date = new Date(value);
      values[field.key] = Number.isNaN(date.getTime()) ? '' : new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
    } else values[field.key] = value == null ? '' : String(value);
  }
  if (!entity) { values.subject_type = 'user'; values.protocol = 'tcp'; values.action = 'deny'; values.interface_name = 'llwg0'; values.listen_port = '51820'; }
  return values;
}

export function validateValues(collection: Exclude<Collection, 'audit-events'>, values: FormValues, editing = false) {
  const errors: Record<string, string> = {};
  for (const field of fieldsFor(collection, editing)) {
    const value = values[field.key];
    if (field.required && (!value || (Array.isArray(value) ? value.length === 0 : value.trim() === ''))) errors[field.key] = `Choose or enter ${field.label.toLowerCase()}.`;
    if (typeof value === 'string' && value.length > (field.key === 'endpoint' ? 259 : ['name', 'city'].includes(field.key) ? 80 : 200)) errors[field.key] = field.key === 'name' || field.key === 'city' ? 'Use at most 80 characters.' : 'This value is too long.';
    if (typeof value === 'string' && /[\u0000-\u001f\u007f]/.test(value)) errors[field.key] = 'Control characters are not permitted.';
    if (Array.isArray(value) && value.length > (field.key === 'user_ids' ? 1000 : 128)) errors[field.key] = 'Too many records are selected.';
  }
  if (collection === 'vpns') {
    if (!/^[A-Z]{2}$/.test(String(values.country_code))) errors.country_code = 'Use a two-letter uppercase country code.';
    if (!validEndpoint(String(values.endpoint))) errors.endpoint = 'Use hostname:port or IPv4:port with a UDP port from 1 to 65535.';
    if (!editing) {
      if (!/^llwg[A-Za-z0-9_]{1,11}$/.test(String(values.interface_name))) errors.interface_name = 'Use llwg followed by 1-11 letters, digits or underscores.';
      if (!validPort(String(values.listen_port))) errors.listen_port = 'Enter a port from 1 to 65535.';
      if (!validIPv4(String(values.server_address).replace(/\/32$/, '')) || !String(values.server_address).endsWith('/32')) errors.server_address = 'Enter a valid IPv4 address with a /32 prefix.';
      if (values.server_public_key && !/^[A-Za-z0-9+/]{43}=$/.test(String(values.server_public_key))) errors.server_public_key = 'Enter a base64-encoded 32-byte public key.';
    }
  }
  if (!editing && collection === 'resources' && !validDestination(String(values.destination))) errors.destination = 'Enter a canonical IPv4 CIDR (not /0) or a single IPv4 address.';
  if (!editing && (collection === 'resources' || collection === 'policies')) {
    const from = String(values.port_from ?? ''); const to = String(values.port_to ?? '');
    if (values.protocol === 'icmp' && (from || to)) errors.port_from = 'ICMP does not have ports. Clear both port fields.';
    else if (values.protocol !== 'icmp') {
      if (!validPort(from)) errors.port_from = 'TCP/UDP require an explicit first port from 1 to 65535.';
      if (!validPort(to)) errors.port_to = 'TCP/UDP require an explicit last port from 1 to 65535.';
      else if (validPort(from) && Number(to) < Number(from)) errors.port_to = 'The last port must not precede the first port.';
    }
  }
  if (!editing && collection === 'grants') {
    for (const key of ['valid_from', 'valid_until']) if (values[key] && Number.isNaN(new Date(String(values[key])).getTime())) errors[key] = 'Enter a valid date and time.';
    if (values.valid_from && values.valid_until && new Date(String(values.valid_until)) <= new Date(String(values.valid_from))) errors.valid_until = 'Expiry must be after the start time.';
    if (values.valid_until && new Date(String(values.valid_until)) <= new Date()) errors.valid_until = 'Expiry must be in the future.';
  }
  return errors;
}

export function payloadFor(collection: Exclude<Collection, 'audit-events'>, values: FormValues, editing: boolean) {
  const payload: Record<string, unknown> = {};
  for (const field of fieldsFor(collection, editing)) {
    // Initial group creation has no membership field; a separate atomic PATCH follows.
    if (collection === 'groups' && !editing && field.key === 'user_ids') continue;
    const value = values[field.key];
    if (field.kind === 'multi') payload[field.key] = value;
    else if (field.kind === 'datetime-local') payload[field.key] = value ? new Date(String(value)).toISOString() : null;
    else if (field.kind === 'number') payload[field.key] = value ? Number(value) : null;
    else if (field.key === 'server_public_key' && !value) { if (editing) payload[field.key] = null; }
    else payload[field.key] = String(value ?? '').trim();
  }
  return payload;
}

function validPort(value: string) { return /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 65535; }
function validIPv4(value: string) { return /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(value) && value.split('.').every(part => Number(part) <= 255); }
function validEndpoint(value: string) {
  const [host, port, ...extra] = value.split(':');
  return !extra.length && !!host && host.length <= 253 && validPort(port ?? '') && (/^[0-9.]+$/.test(host) ? validIPv4(host) : host.replace(/\.$/, '').split('.').every(part => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(part)));
}
export function validDestination(value: string) {
  const [address, prefix, ...extra] = value.split('/');
  if (!validIPv4(address) || extra.length) return false;
  if (prefix === undefined) return true;
  if (!/^([1-9]|[12]\d|3[0-2])$/.test(prefix)) return false;
  const integer = address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
  return integer % (2 ** (32 - Number(prefix))) === 0;
}
