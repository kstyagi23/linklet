import { useEffect, useEffectEvent, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { isTrafficSample, LiveNetworkFlow, trafficRates } from '@linklet/ui';
import type { FlowLink, FlowNode, TrafficActivityPoint, TrafficSample } from '@linklet/ui';
import { ApiError, ControlPlaneClient } from './api';
import type { NetworkActivity } from './types';

function validActivity(value: NetworkActivity) {
  const text = (item: unknown): item is string => typeof item === 'string' && item.length > 0 && item.length <= 200;
  const date = (item: unknown) => item === null || typeof item === 'string' && Number.isFinite(Date.parse(item));
  if (!value || value.schema_version !== 1 || value.traffic_source !== 'device_wireguard' || value.reachability !== 'unchecked' || typeof value.truncated !== 'boolean'
    || typeof value.generated_at !== 'string' || !date(value.generated_at) || !Number.isSafeInteger(value.poll_after_seconds) || value.poll_after_seconds < 5 || value.poll_after_seconds > 60
    || !Array.isArray(value.devices) || value.devices.length > 200 || !Array.isArray(value.vpns) || value.vpns.length > 512 || !Array.isArray(value.plans) || value.plans.length > 400) return false;
  const devices = new Set(value.devices.map(device => device?.id));
  const vpns = new Set(value.vpns.map(vpn => vpn?.id));
  if (devices.size !== value.devices.length || vpns.size !== value.vpns.length || new Set(value.plans.map(plan => plan?.id)).size !== value.plans.length) return false;
  return value.vpns.every(vpn => vpn && text(vpn.id) && text(vpn.name) && text(vpn.worker_id) && text(vpn.status)
      && (vpn.country_code === null || typeof vpn.country_code === 'string' && vpn.country_code.length <= 80)
      && (vpn.city === null || typeof vpn.city === 'string' && vpn.city.length <= 200))
    && value.plans.every(plan => plan && text(plan.id) && devices.has(plan.device_id) && Number.isSafeInteger(plan.revision) && plan.revision >= 0 && text(plan.status)
      && typeof plan.is_safe === 'boolean' && date(plan.lease_until) && Array.isArray(plan.vpn_ids) && plan.vpn_ids.length <= 16 && plan.vpn_ids.every(id => vpns.has(id))
      && Array.isArray(plan.selected_configurations) && plan.selected_configurations.length <= 64 && plan.selected_configurations.every(text))
    && value.devices.every(device => device && text(device.id) && text(device.name) && text(device.platform) && text(device.status) && date(device.last_seen_at)
      && (device.reported_state === null || text(device.reported_state)) && (device.traffic === null || isTrafficSample(device.traffic) && typeof device.traffic.received_at === 'string'
        && value.plans.some(plan => plan.id === device.traffic!.plan_id && plan.device_id === device.id && device.traffic!.peers.every(peer => plan.vpn_ids.includes(peer.vpn_id)))));
}

type View = { data: NetworkActivity | null; rates: Map<string, { rxRate: number | null; txRate: number | null }>; receivedAt: number; error: string };
export interface NetworkFlowView {
  nodes: FlowNode[];
  links: FlowLink[];
  availability: 'live' | 'waiting' | 'unavailable';
  sampleLabel: string;
  description: string;
  history: TrafficActivityPoint[];
  issue: string;
  truncated: boolean;
}

export function NetworkActivityPanel({ client, refreshVersion, onPermissionLost, children }: { client: ControlPlaneClient; refreshVersion: number; onPermissionLost: () => void; children?: (view: NetworkFlowView) => ReactNode }) {
  const [view, setView] = useState<View>({ data: null, rates: new Map(), receivedAt: 0, error: '' });
  const [clock, setClock] = useState(Date.now);
  const [visible, setVisible] = useState(() => !document.hidden);
  const previousSamples = useRef(new Map<string, TrafficSample>());
  const historyEpoch = useRef('');
  const [history, setHistory] = useState<TrafficActivityPoint[]>([]);
  const permissionLost = useEffectEvent(onPermissionLost);

  useEffect(() => {
    const timer = window.setInterval(() => { if (!document.hidden) setClock(Date.now()); }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    let running = false;
    let resumeImmediately = false;
    let delay = 10_000;
    let timer: number | undefined;
    let controller: AbortController | null = null;
    async function poll() {
      if (!active || document.hidden || running) return;
      running = true;
      resumeImmediately = false;
      const request = new AbortController();
      controller = request;
      try {
        const data = await client.request<NetworkActivity>('/admin/network-activity', 'GET', undefined, request.signal);
        if (!active || request.signal.aborted) return;
        if (!validActivity(data)) throw new ApiError(502, 'invalid_response', 'Invalid live telemetry.');
        const next = new Map<string, TrafficSample>();
        const rates = new Map<string, { rxRate: number | null; txRate: number | null }>();
        for (const device of data.devices) if (device.traffic) {
          for (const [vpnId, rate] of trafficRates(previousSamples.current.get(device.id) ?? null, device.traffic)) rates.set(`${device.id}:${vpnId}`, rate);
          next.set(device.id, device.traffic);
        }
        const epoch = [...next].map(([deviceId, sample]) => `${deviceId}:${sample.counter_epoch}`).sort().join('|');
        const changedEpoch = epoch !== historyEpoch.current;
        let rx = 0; let tx = 0; let at = 0; let measured = 0; let complete = true;
        for (const device of data.devices) if (device.traffic) {
          const sample = device.traffic;
          const plan = data.plans.find(item => item.id === sample.plan_id && item.device_id === device.id);
          const sampleAge = Date.parse(data.generated_at) - Date.parse(sample.received_at);
          if (!plan?.lease_until || Date.parse(plan.lease_until) <= Date.parse(data.generated_at) || sampleAge < -5000 || sampleAge > 30_000) continue;
          for (const peer of sample.peers) {
            measured += 1;
            const rate = rates.get(`${device.id}:${peer.vpn_id}`);
            if (rate?.rxRate == null || rate.txRate == null) complete = false;
            else { rx += rate.rxRate; tx += rate.txRate; at = Math.max(at, Date.parse(sample.sampled_at)); }
          }
        }
        const point = measured && complete ? { at, rx, tx } : null;
        setHistory(previous => {
          if (changedEpoch) return point ? [point] : [];
          if (!point || (previous.at(-1)?.at ?? 0) >= point.at) return previous;
          return [...previous.slice(-23), point];
        });
        historyEpoch.current = epoch;
        previousSamples.current = next;
        const receivedAt = Date.now();
        setView({ data, rates, receivedAt, error: '' });
        setClock(receivedAt);
        delay = data.poll_after_seconds * 1000;
      } catch (error) {
        if (!active || request.signal.aborted) return;
        const denied = error instanceof ApiError && [401, 403].includes(error.status);
        if (denied) { previousSamples.current.clear(); historyEpoch.current = ''; setHistory([]); }
        const message = denied ? 'Authorization changed. Live telemetry has been cleared.'
          : error instanceof ApiError && error.status === 404 ? 'The running control plane needs an update. Apply its migrations and restart the updated backend to enable live telemetry.'
          : 'Live telemetry is temporarily unavailable. Sampling will retry automatically.';
        setView(previous => ({ ...previous, ...(denied ? { data: null, rates: new Map() } : {}), error: message }));
        delay = Math.min(60_000, delay * 2);
        if (error instanceof ApiError && error.status === 403) permissionLost();
      } finally {
        running = false;
        controller = null;
        if (active && !document.hidden) timer = window.setTimeout(() => void poll(), resumeImmediately ? 0 : delay);
      }
    }
    function visibilityChanged() {
      window.clearTimeout(timer);
      setVisible(!document.hidden);
      if (document.hidden) controller?.abort();
      else { resumeImmediately = true; setClock(Date.now()); void poll(); }
    }
    document.addEventListener('visibilitychange', visibilityChanged);
    void poll();
    return () => { active = false; window.clearTimeout(timer); controller?.abort(); document.removeEventListener('visibilitychange', visibilityChanged); };
  }, [client, refreshVersion]);

  const data = view.data;
  const age = Math.max(0, clock - view.receivedAt);
  const current = !!data && !view.error && age <= 30_000 && visible;
  const serverNow = data ? Date.parse(data.generated_at) + age : clock;
  const nodes: FlowNode[] = [];
  const links: FlowLink[] = [];
  if (data) {
    const deviceIds = new Set(data.plans.map(plan => plan.device_id));
    const vpnIds = new Set(data.plans.flatMap(plan => plan.vpn_ids));
    nodes.push(...data.devices.filter(device => deviceIds.has(device.id)).map(device => ({ id: `device:${device.id}`, label: device.name, detail: `${device.platform} / ${device.reported_state ?? 'No client state reported'}`, kind: 'device' as const })),
      ...data.vpns.filter(vpn => vpnIds.has(vpn.id)).map(vpn => ({ id: `vpn:${vpn.id}`, label: vpn.name, detail: [vpn.city, vpn.country_code].filter(Boolean).join(', ') || 'VPN gateway', kind: 'vpn' as const })));
    for (const plan of data.plans) {
      const device = data.devices.find(item => item.id === plan.device_id)!;
      const sample = device.traffic?.plan_id === plan.id ? device.traffic : null;
      const sampleAge = sample ? serverNow - Date.parse(sample.received_at) : Infinity;
      const sampleCurrent = current && sampleAge >= -5000 && sampleAge <= 30_000 && !!plan.lease_until && Date.parse(plan.lease_until) > serverNow;
      for (const vpnId of plan.vpn_ids) {
        const peer = sample?.peers.find(item => item.vpn_id === vpnId);
        const rate = sampleCurrent && peer ? view.rates.get(`${device.id}:${vpnId}`) : undefined;
        links.push({ id: `${plan.id}:${vpnId}`, source: `device:${device.id}`, target: `vpn:${vpnId}`, state: peer ? sampleCurrent ? 'observed' : 'stale' : plan.is_safe ? 'safe' : 'pending',
          rxRate: rate?.rxRate ?? null, txRate: rate?.txRate ?? null, rxBytes: peer?.rx_bytes ?? null, txBytes: peer?.tx_bytes ?? null, lastHandshakeAt: peer?.last_handshake_at ?? null, sampledAt: sample?.sampled_at ?? null,
          detail: peer ? `Device-reported peer / ${device.reported_state ?? 'state unknown'}` : `${plan.status.replace(/_/g, ' ')} plan; traffic unmeasured` });
      }
    }
  }
  const sampleLabel = data ? `${current ? 'Feed refreshed' : 'Last feed snapshot'} ${new Date(data.generated_at).toLocaleTimeString()} / ${data.poll_after_seconds}s refresh` : 'Waiting for the authenticated telemetry feed.';
  const flow: NetworkFlowView = { nodes, links, availability: current ? 'live' : view.error || data ? 'unavailable' : 'waiting', sampleLabel,
    description: view.error || 'Device-reported WireGuard traffic. Dashed lines are unmeasured plans; resource reachability is separate.', history, issue: view.error, truncated: !!data?.truncated };
  if (children) return <>{children(flow)}</>;
  return <LiveNetworkFlow nodes={nodes} links={links} availability={flow.availability} sampleLabel={sampleLabel} description={flow.description} />;
}
