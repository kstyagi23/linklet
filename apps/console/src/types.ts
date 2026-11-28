import type { TrafficSample } from '@linklet/ui';

export type Role = 'owner' | 'admin' | 'operator' | 'auditor' | 'member';
export interface User { id: string; email: string; display_name: string; email_verified: boolean; mfa_enabled?: boolean }
export interface Membership { id: string; organization_id: string; role: Role; status: string }
export interface Identity { user: User; memberships: Membership[]; organization_id: string | null; role: Role | null }
export interface SessionTokens { access_token: string; refresh_token: string; expires_in: number; user?: User }
export type Collection = 'users' | 'groups' | 'devices' | 'workers' | 'vpns' | 'configurations' | 'resources' | 'grants' | 'policies' | 'audit-events';
export type Section = 'overview' | Collection;
export interface Entity {
  id: string;
  organization_id?: string;
  user_id?: string;
  name?: string;
  display_name?: string;
  email?: string;
  email_verified?: boolean;
  role?: Role;
  status?: string;
  platform?: string;
  assigned_address?: string;
  tunnel_address?: string;
  desired_revision?: number;
  applied_revision?: number;
  last_seen_at?: string | null;
  error_code?: string | null;
  worker_id?: string;
  vpn_id?: string;
  country_code?: string;
  city?: string;
  endpoint?: string;
  interface_name?: string;
  listen_port?: number;
  server_address?: string;
  server_public_key?: string | null;
  public_key_confirmed?: boolean;
  reconciliation_status?: string | null;
  enforcement_deadline?: string | null;
  destination?: string;
  protocol?: string;
  port_from?: number | null;
  port_to?: number | null;
  resource_ids?: string[];
  user_ids?: string[];
  subject_type?: string;
  subject_id?: string;
  configuration_id?: string;
  resource_id?: string;
  valid_from?: string | null;
  valid_until?: string | null;
  action?: string;
  created_at?: string;
  actor_id?: string;
  target_id?: string;
  event_type?: string;
  [key: string]: unknown;
}
export interface Overview { counts: Record<string, number>; pending_memberships: number; pending_devices: number; workers_pending: number; plans_pending: number }
export interface ApiConflict { code?: string; message?: string; destination?: string }
export interface NetworkActivity {
  schema_version: 1;
  generated_at: string;
  poll_after_seconds: number;
  traffic_source: 'device_wireguard';
  reachability: 'unchecked';
  truncated: boolean;
  devices: { id: string; name: string; platform: string; status: string; last_seen_at: string | null; reported_state: string | null; traffic: (TrafficSample & { received_at: string }) | null }[];
  vpns: { id: string; name: string; worker_id: string; status: string; country_code: string | null; city: string | null }[];
  plans: { id: string; device_id: string; revision: number; status: string; is_safe: boolean; lease_until: string | null; selected_configurations: string[]; vpn_ids: string[]; previous_plan_id: string | null }[];
}
