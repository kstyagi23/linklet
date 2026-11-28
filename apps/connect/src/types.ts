import type { TrafficSample } from '@linklet/ui';

export type ConnectionState = 'disconnected' | 'provisioning' | 'connecting' | 'connected' | 'degraded' | 'conflict' | 'authorization_expired' | 'worker_unavailable' | 'failed';
export interface SafeError { code: string; message: string; conflicts?: string[] }
export interface Device { id: string; name: string; platform: 'windows' | 'linux' | 'macos'; status: string }
export interface Status {
  schema_version: 1;
  state: ConnectionState;
  simulation: boolean;
  authenticated: boolean;
  device: Device | null;
  selected_configurations: string[];
  candidate_configurations?: string[];
  plan_id: string | null;
  revision: number | null;
  expires_at: string | null;
  reachability: string;
  error: SafeError | null;
  operation_pending: boolean;
}
export interface Resource { id: string; name: string; destination: string; protocol: 'tcp' | 'udp' | 'icmp'; port_from?: number | null; port_to?: number | null }
export interface Configuration { id: string; name: string; resources: Resource[] }
export interface Vpn { id: string; name: string; country_code: string; city: string; configurations: Configuration[] }
export interface Catalog { vpns: Vpn[] }
export interface Diagnostics { status: Status; peers: { vpn_id: string; last_handshake_at: string | null; rx_bytes: number | null; tx_bytes: number | null }[]; native_verified: boolean; traffic?: TrafficSample | null }
export interface LoginInput { email: string; password: string; totp_code?: string }
export interface ConnectBridge {
  available: boolean;
  preview: boolean;
  status(): Promise<Status>;
  login(input: LoginInput): Promise<Status>;
  logout(): Promise<Status>;
  enroll(name: string): Promise<Status>;
  catalog(): Promise<Catalog>;
  select(selectedConfigurations: string[]): Promise<Status>;
  disconnect(): Promise<Status>;
  diagnostics(): Promise<Diagnostics>;
}
