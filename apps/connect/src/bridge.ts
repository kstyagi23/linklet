import { invoke } from '@tauri-apps/api/core';
import type { Catalog, ConnectBridge, Diagnostics, LoginInput, SafeError, Status } from './types';

export class BridgeError extends Error {
  constructor(public code: string, public conflicts: string[] = []) {
    super(errorMessages[code] ?? 'The local service could not complete the request. Refresh status and try again.');
    this.name = 'BridgeError';
  }
}

export const errorMessages: Record<string, string> = {
  bridge_unavailable: 'The desktop bridge is unavailable in this browser. Open the installed Linklet Connect desktop application.',
  service_unavailable: 'The Linklet background service is unavailable. It must be installed and started separately by an administrator.',
  token_unavailable: 'The local service credential is missing or unreadable. Ask your administrator to repair the service installation.',
  token_permissions: 'The local credential or service certificate is not owner-protected. The desktop bridge refused to read it.',
  pin_unavailable: 'The protected local service certificate is missing or invalid. The bridge will not connect without its service pin.',
  invalid_response: 'The local service returned an unsupported response. Check that the application and service versions match.',
  invalid_input: 'The request contains an invalid value. Review your input.',
  invalid_credentials: 'The email, password, or authenticator code is incorrect.',
  email_not_verified: 'Verify your email in Linklet Console before signing in.',
  email_unverified: 'Verify your email in Linklet Console before signing in.',
  email_verification_required: 'Verify your email in Linklet Console before signing in.',
  membership_pending: 'Your organization membership is awaiting administrator approval.',
  pending_approval: 'Your organization membership is awaiting administrator approval.',
  device_pending: 'This device is awaiting administrator approval. Refresh after it has been approved.',
  device_revoked: 'This device has been revoked. Contact your administrator.',
  unauthorized: 'Sign in again to renew your authorization.',
  authorization_expired: 'Your authorization has expired. Sign in again before connecting.',
  worker_unavailable: 'A required worker is unavailable. Your candidate selection has not been activated.',
  conflict: 'The candidate selection conflicts with another network. The previous safe selection is retained.',
  selection_conflict: 'The candidate selection conflicts with another network. The previous safe selection is retained.',
  route_conflict: 'The candidate selection overlaps an existing network. No partial selection has been applied.',
  operation_pending: 'Another operation is still pending. Wait for the current operation to finish.',
  unsupported_platform: 'The background service cannot apply this plan on this platform.',
  native_unavailable: 'Native networking is unavailable. No tunnel has been activated.',
  backend_unavailable: 'The control plane is unavailable. Existing access is still limited by its lease.',
  mfa_required: 'Enter the six-digit code from your authenticator.',
  invalid_totp: 'This authentication code is incorrect, expired, or already used. Enter a new code.',
};

export function publicErrorMessage(error: SafeError) { return errorMessages[error.code] ?? 'The service reported an error. Refresh status or contact your administrator.'; }

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try { return await invoke<T>(command, args); }
  catch (error) {
    // Only allowlisted bridge error metadata reaches React, never an arbitrary Rust/backend body.
    const safe = typeof error === 'object' && error !== null ? error as Partial<SafeError> : {};
    throw new BridgeError(typeof safe.code === 'string' ? safe.code : 'service_unavailable', Array.isArray(safe.conflicts) ? safe.conflicts.filter(value => typeof value === 'string' && value.length <= 160).slice(0, 20) : []);
  }
}

export function createDesktopBridge(): ConnectBridge {
  const available = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
  function requireBridge<T>(command: string, args?: Record<string, unknown>) {
    return available ? call<T>(command, args) : Promise.reject(new BridgeError('bridge_unavailable'));
  }
  return {
    available, preview: false,
    status: () => requireBridge<Status>('linklet_status'),
    login: (request: LoginInput) => requireBridge<Status>('linklet_login', { request }),
    logout: () => requireBridge<Status>('linklet_logout'),
    enroll: (name: string) => requireBridge<Status>('linklet_enroll', { request: { name } }),
    catalog: () => requireBridge<Catalog>('linklet_catalog'),
    select: (selected_configurations: string[]) => requireBridge<Status>('linklet_select', { request: { selected_configurations } }),
    disconnect: () => requireBridge<Status>('linklet_disconnect'),
    diagnostics: () => requireBridge<Diagnostics>('linklet_diagnostics'),
  };
}
