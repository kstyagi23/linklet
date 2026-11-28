import type { ConnectBridge, Status } from './types';

// Opt-in design preview only. This is never a fallback for a failed native request.
export function createPreviewBridge(): ConnectBridge {
  let status: Status = {
    schema_version: 1, state: 'disconnected', simulation: true, authenticated: true,
    device: { id: 'preview-device', name: 'Preview desktop', platform: 'windows', status: 'approved' },
    selected_configurations: [], plan_id: null, revision: null, expires_at: null,
    reachability: 'unchecked', error: null, operation_pending: false,
  };
  const catalog = { vpns: [
    { id: 'preview-vpn-one', name: 'Preview research', country_code: 'DE', city: 'Frankfurt', configurations: [
      { id: 'preview-design', name: 'Design resources', resources: [{ id: 'preview-resource-one', name: 'Preview assets', destination: '10.50.0.0/24', protocol: 'tcp' as const, port_from: 443, port_to: 443 }] },
      { id: 'preview-build', name: 'Build tools', resources: [{ id: 'preview-resource-two', name: 'Preview build', destination: '10.51.0.0/24', protocol: 'tcp' as const, port_from: 443, port_to: 443 }] },
    ] },
    { id: 'preview-vpn-two', name: 'Preview operations', country_code: 'US', city: 'Ashburn', configurations: [
      { id: 'preview-observe', name: 'Observability', resources: [{ id: 'preview-resource-three', name: 'Preview metrics', destination: '10.70.0.0/24', protocol: 'tcp' as const, port_from: 443, port_to: 443 }] },
    ] },
  ] };
  return {
    available: true, preview: true,
    status: async () => ({ ...status }), catalog: async () => catalog,
    login: async () => (status = { ...status, authenticated: true }),
    logout: async () => (status = { ...status, authenticated: false, selected_configurations: [], state: 'disconnected' }),
    enroll: async name => (status = { ...status, device: { id: 'preview-device', name, platform: 'windows', status: 'approved' } }),
    select: async selected_configurations => (status = { ...status, state: 'disconnected', selected_configurations, simulation: true }),
    disconnect: async () => (status = { ...status, state: 'disconnected', selected_configurations: [] }),
    diagnostics: async () => ({ status, peers: [], native_verified: false }),
  };
}
